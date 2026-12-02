"""Alta de caso: caso, orden y operador se guardan juntos o no se guarda nada."""

import builtins
from datetime import date, timedelta

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

import app.models  # noqa: F401
from app.cli import sesion
from app.models.auditoria import EventoAuditoria, TipoEvento
from app.models.base import Base
from app.models.caso import Caso
from app.models.orden import Orden
from app.models.usuario import CasoOperador, RolUsuario, Usuario
from app.services import auditoria_service, orden_service

HOY = date.today()


@pytest.fixture
def db():
    eng = create_engine("sqlite://")
    Base.metadata.create_all(eng)
    s = sessionmaker(bind=eng)()
    s.add_all([
        Usuario(id=1, username="secre", password_hash="x", rol=RolUsuario.SECRETARIO),
        Usuario(id=2, username="opera", password_hash="x", rol=RolUsuario.OPERADOR),
        Usuario(id=3, username="baja", password_hash="x", rol=RolUsuario.OPERADOR, activo=False),
    ])
    s.commit()
    yield s
    s.close()


def _caso(exp="EXP-1", of="OF-1"):
    return {"numero_causa": exp, "numero_oficio": of, "caratula": "", "juzgado_interviniente": "",
            "fiscalia_interviniente": None, "descripcion": None}


def _orden(**cambios):
    datos = {"numero_orden": "O-1", "juez_firmante": "Juez", "alcance": "Domicilio",
             "imputado_identificacion": "Imputado", "fundamento": "Fundamento",
             "vigente_desde": (HOY - timedelta(days=1)).isoformat(),
             "vigente_hasta": (HOY + timedelta(days=30)).isoformat()}
    datos.update(cambios)
    return datos


def _nada_guardado(db):
    return db.query(Caso).count() == 0 and db.query(Orden).count() == 0 and db.query(CasoOperador).count() == 0


# ── Servicio ────────────────────────────────────────────────────────
def test_alta_completa_en_una_transaccion(db):
    caso = orden_service.crear_caso_con_orden(db, _caso(), _orden(), 2, creado_por="secre")
    assert db.query(Orden).filter_by(caso_id=caso.id).count() == 1
    assert db.query(CasoOperador).filter_by(caso_id=caso.id, usuario_id=2).count() == 1
    tipos = [e.tipo_evento for e in db.query(EventoAuditoria).filter_by(caso_id=caso.id)
             .order_by(EventoAuditoria.secuencia)]
    assert tipos == [TipoEvento.CASO_CREADO, TipoEvento.ORDEN_CARGADA]
    orden_ev = db.query(EventoAuditoria).filter_by(caso_id=caso.id, tipo_evento=TipoEvento.ORDEN_CARGADA).one()
    assert orden_ev.actor_username == "secre" and '"operador_asignado": "opera"' in orden_ev.detalle_json
    assert auditoria_service.verificar_cadena(db, caso.id)["integra"]


def test_fechas_invertidas_no_guardan_nada(db):
    with pytest.raises(ValueError, match="antes de empezar"):
        orden_service.crear_caso_con_orden(
            db, _caso(), _orden(vigente_desde="2026-12-31", vigente_hasta="2026-12-01"), 2, "secre")
    assert _nada_guardado(db)


def test_misma_fecha_de_inicio_y_fin_es_valida(db):
    dia = HOY.isoformat()
    assert orden_service.crear_caso_con_orden(db, _caso(), _orden(vigente_desde=dia, vigente_hasta=dia), 2, "secre")


@pytest.mark.parametrize("operador,mensaje", [
    (999, "No existe"), ("abc", "tiene que ser un número"), (1, "no tiene rol de operador"), (3, "dado de baja"),
])
def test_operador_invalido_no_guarda_nada(db, operador, mensaje):
    with pytest.raises(ValueError, match=mensaje):
        orden_service.crear_caso_con_orden(db, _caso(), _orden(), operador, "secre")
    assert _nada_guardado(db)


@pytest.mark.parametrize("campo", ["numero_orden", "juez_firmante", "alcance", "imputado_identificacion", "fundamento"])
def test_campo_obligatorio_vacio_no_guarda_nada(db, campo):
    with pytest.raises(ValueError, match="La orden debe incluir"):
        orden_service.crear_caso_con_orden(db, _caso(), _orden(**{campo: "  "}), 2, "secre")
    assert _nada_guardado(db)


def test_expediente_repetido_no_deja_restos(db):
    orden_service.crear_caso_con_orden(db, _caso(), _orden(), 2, "secre")
    with pytest.raises(ValueError, match="expediente"):
        orden_service.crear_caso_con_orden(db, _caso(of="OF-2"), _orden(numero_orden="O-2"), 2, "secre")
    assert db.query(Caso).count() == 1 and db.query(Orden).count() == 1 and db.query(CasoOperador).count() == 1


def test_no_se_puede_reasignar(db):
    caso = orden_service.crear_caso_con_orden(db, _caso(), _orden(), 2, "secre")
    with pytest.raises(ValueError, match="No se permite reasignar"):
        orden_service.asignar_operador(db, caso.id, 2, "secre")


# ── Pantalla del secretario ─────────────────────────────────────────
def _responder(monkeypatch, respuestas):
    it = iter(respuestas)
    monkeypatch.setattr(builtins, "input", lambda prompt="": next(it))


def test_pantalla_corrige_fechas_e_id_antes_de_guardar(db, monkeypatch, capsys):
    _responder(monkeypatch, [
        "EXP-1", "OF-1",                               # expediente y oficio
        "O-1", "Juez", "Domicilio", "Imputado", "Fund",  # orden
        "2026-12-31", "2026-12-01",                    # fechas invertidas -> se vuelven a pedir
        (HOY - timedelta(days=1)).isoformat(), (HOY + timedelta(days=5)).isoformat(),
        "abc", "999", "1", "2",                        # IDs inválidos -> se vuelve a pedir
        "s",                                           # confirmar
    ])
    caso = sesion.crear_caso(db, db.get(Usuario, 1))
    salida = capsys.readouterr().out
    assert caso is not None and "antes de empezar" in salida and "Elegí uno de los IDs" in salida
    assert db.query(CasoOperador).filter_by(caso_id=caso.id).one().usuario_id == 2


def test_pantalla_avisa_expediente_repetido_antes_de_pedir_la_orden(db, monkeypatch, capsys):
    orden_service.crear_caso_con_orden(db, _caso(), _orden(), 2, "secre")
    _responder(monkeypatch, ["EXP-1", "EXP-2", "OF-1", "OF-2", "O-2", "J", "D", "I", "F",
                             HOY.isoformat(), HOY.isoformat(), "2", "s"])
    caso = sesion.crear_caso(db, db.get(Usuario, 1))
    salida = capsys.readouterr().out
    assert caso.numero_causa == "EXP-2" and caso.numero_oficio == "OF-2"
    assert "Ya existe un caso con el expediente 'EXP-1'" in salida


def test_pantalla_sin_confirmar_no_guarda_nada(db, monkeypatch):
    _responder(monkeypatch, ["EXP-1", "OF-1", "O-1", "J", "D", "I", "F", HOY.isoformat(), HOY.isoformat(), "2", "n"])
    assert sesion.crear_caso(db, db.get(Usuario, 1)) is None
    assert _nada_guardado(db)


def test_pantalla_sin_operadores_no_empieza_el_alta(db, monkeypatch, capsys):
    db.get(Usuario, 2).activo = False
    db.commit()
    monkeypatch.setattr(builtins, "input", lambda prompt="": pytest.fail("no debería pedir datos"))
    assert sesion.crear_caso(db, db.get(Usuario, 1)) is None
    assert "No hay operadores activos" in capsys.readouterr().out
