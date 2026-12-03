"""Consola libre: control del objetivo, lista negra y evidencia de cada comando (RF-07)."""
import hashlib
import json
import os

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

import app.models  # noqa: F401
from app.models.auditoria import EventoAuditoria, TipoEvento
from app.models.base import Base
from app.services import caso_service, consola_service
from app.services.consola_service import direcciones_en, validar_objetivo

OBJ = "192.168.1.2"


@pytest.fixture
def db(monkeypatch):
    eng = create_engine("sqlite://")
    Base.metadata.create_all(eng)
    s = sessionmaker(bind=eng)()
    caso_service.crear_caso(s, {"numero_causa": "EXP-C", "numero_oficio": "OF-C", "caratula": "",
                                "juzgado_interviniente": "", "fiscalia_interviniente": None,
                                "descripcion": None}, creado_por="secre")
    s.commit()
    # los comandos de prueba no leen del teclado
    monkeypatch.setattr(consola_service.sys, "stdin", open(os.devnull))
    yield s
    s.close()


def _eventos(db, tipo):
    return db.query(EventoAuditoria).filter_by(tipo_evento=tipo).order_by(EventoAuditoria.secuencia).all()


@pytest.mark.parametrize("comando", [
    f"nmap -sV {OBJ}", f"curl http://{OBJ}/", f"curl http://{OBJ}:8080/index.html",
    f"nc -v {OBJ} 22", f"nmap -p 1-1000,8080 {OBJ}", f"nmap -oN salida.2026.12.03.txt {OBJ}",
    f"ping -c 1 {OBJ}.",
])
def test_comandos_que_apuntan_solo_al_objetivo(comando):
    assert validar_objetivo(comando, OBJ) == (None, False)


@pytest.mark.parametrize("comando, esperado", [
    (f"nmap {OBJ}/24", f"{OBJ}/24"),
    (f"nmap {OBJ}-254", f"{OBJ}-254"),
    (f"nmap {OBJ},3,4", f"{OBJ},3,4"),
    ("nmap 192.168.1.*", "192.168.1.*"),
    ("nmap 192.168.1-3.2", "192.168.1-3.2"),
    (f"nmap {OBJ} 192.168.1.20", "192.168.1.20"),
])
def test_rangos_y_otras_direcciones_se_rechazan(comando, esperado):
    assert esperado in direcciones_en(comando)
    motivo, registrar = validar_objetivo(comando, OBJ)
    assert motivo and registrar and esperado in motivo


def test_sin_el_objetivo_no_se_ejecuta_pero_no_es_un_rechazo():
    motivo, registrar = validar_objetivo("nmap -h", OBJ)
    assert "debe incluir el objetivo" in motivo and not registrar


def test_rango_queda_en_la_cadena_y_no_se_ejecuta(db):
    res = consola_service.ejecutar_comando_consola(db, 1, "op1", OBJ, f"echo {OBJ}/24")
    assert not res.ejecutado and res.status == "target_invalido" and "rango" in res.motivo_rechazo
    rechazo, = _eventos(db, TipoEvento.ACCION_RECHAZADA_GATING)
    assert f"{OBJ}/24" in rechazo.detalle_json


def test_lista_negra_compara_el_nombre_aunque_tenga_ruta(db):
    res = consola_service.ejecutar_comando_consola(db, 1, "op1", OBJ, f"/usr/bin/mv --version {OBJ}")
    assert not res.ejecutado and res.status == "comando_prohibido"
    assert "'mv'" in _eventos(db, TipoEvento.ACCION_RECHAZADA_GATING)[0].descripcion


def test_comando_con_ruta_se_registra_con_su_evidencia(db):
    res = consola_service.ejecutar_comando_consola(db, 1, "op1", OBJ, f"/bin/echo hola {OBJ}")
    assert res.ejecutado and res.status == "ok" and res.stdout == f"hola {OBJ}\n"
    evento, = _eventos(db, TipoEvento.ACCION_AUTORIZADA)
    detalle = json.loads(evento.detalle_json)
    assert detalle["ruta_evidencia"] == res.ruta_evidencia and os.path.basename(res.ruta_evidencia).startswith("consola_echo_")
    # el archivo es exactamente lo que se hasheó: se comprueba con sha256sum
    with open(res.ruta_evidencia, "rb") as fh:
        assert hashlib.sha256(fh.read()).hexdigest() == detalle["evidencia_hash"] == res.evidencia_hash


def test_dos_comandos_en_el_mismo_segundo_no_se_pisan(db):
    a = consola_service.ejecutar_comando_consola(db, 1, "op1", OBJ, f"echo uno {OBJ}")
    b = consola_service.ejecutar_comando_consola(db, 1, "op1", OBJ, f"echo dos {OBJ}")
    assert a.ruta_evidencia != b.ruta_evidencia
    assert open(a.ruta_evidencia).read() == f"uno {OBJ}\n" and open(b.ruta_evidencia).read() == f"dos {OBJ}\n"


def test_si_no_se_puede_guardar_la_evidencia_el_comando_igual_queda_en_la_cadena(db, monkeypatch, tmp_path):
    bloqueada = tmp_path / "solo_lectura"
    bloqueada.write_text("es un archivo, no una carpeta")
    monkeypatch.setattr(consola_service.evidencia_service, "carpeta_del_caso", lambda caso_id: str(bloqueada / "x"))
    res = consola_service.ejecutar_comando_consola(db, 1, "op1", OBJ, f"echo hola {OBJ}")
    assert res.ejecutado and res.ruta_evidencia is None
    detalle = json.loads(_eventos(db, TipoEvento.ACCION_AUTORIZADA)[0].detalle_json)
    assert detalle["evidencia_hash"] == hashlib.sha256(f"hola {OBJ}\n".encode()).hexdigest()
    assert detalle["error_evidencia"]


# ── Caso cerrado y consola abierta ──────────────────────────────────
def test_comando_que_termina_despues_del_cierre_no_entra_en_la_cadena(db, monkeypatch):
    from app.models.caso import Caso
    real = consola_service.subprocess.Popen

    def cierra_mientras_corre(*a, **k):    # el operador cierra el caso en la web mientras corre el comando
        otra = sessionmaker(bind=db.get_bind())()
        caso_service.cerrar_caso(otra, otra.get(Caso, 1), "Fin del procedimiento", "op1")
        otra.commit()
        otra.close()
        return real(*a, **k)
    monkeypatch.setattr(consola_service.subprocess, "Popen", cierra_mientras_corre)
    res = consola_service.ejecutar_comando_consola(db, 1, "op1", OBJ, f"echo tarde {OBJ}")
    db.commit()
    assert res.status == "caso_cerrado" and open(res.ruta_evidencia).read() == f"tarde {OBJ}\n"
    caso = db.get(Caso, 1)
    db.refresh(caso)
    assert db.query(EventoAuditoria).order_by(EventoAuditoria.secuencia.desc()).first().tipo_evento == \
        TipoEvento.CASO_CERRADO_MANUAL
    assert caso_service.recalcular_hash_final(db, caso) == caso.hash_reporte_final


def test_consola_abierta_deja_marca_y_la_borra_al_salir(monkeypatch):
    monkeypatch.setattr(consola_service, "_es_consola_viva", lambda pid: pid == os.getpid())
    assert not consola_service.consola_abierta(7)
    with consola_service.consola_en_uso(7):
        assert consola_service.consola_abierta(7) and not consola_service.consola_abierta(8)
    assert not consola_service.consola_abierta(7)


def test_marca_de_una_consola_que_ya_no_existe_se_ignora_y_se_borra():
    os.makedirs(consola_service._carpeta_marcas(), exist_ok=True)
    marca = os.path.join(consola_service._carpeta_marcas(), "caso_7_999999999.abierta")
    open(marca, "w").close()
    assert not consola_service.consola_abierta(7) and not os.path.exists(marca)
