"""Triage de la red por reglas fijas: lectura, clasificacion, registro y gating."""

from datetime import date, timedelta

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

import app.models  # noqa: F401
from app.models.auditoria import EventoAuditoria, TipoEvento
from app.models.base import Base
from app.models.dispositivo import EstadoDispositivo
from app.models.orden import Orden
from app.models.usuario import CasoOperador, RolUsuario, Usuario
from app.services import auditoria_service, caso_service, gating_service, triage_service as t
from app.services.triage_service import EquipoDetectado

ARP = (
    "Interface: eth0, type: EN10MB, MAC: 00:0c:29:00:00:01, IPv4: 192.168.1.31\n"
    "192.168.1.36\t94:3c:96:00:00:36\tSagemcom Broadband SAS\n"
    "192.168.1.1\t84:c6:65:00:00:01\t(Unknown)\n"
    "192.168.1.2\t52:74:45:00:00:02\t(Unknown: locally administered)\n"
    "192.168.1.31\t00:0c:29:00:00:31\tVMware, Inc.\n"
    "192.168.1.37\t94:3c:96:00:00:37\tSagemcom Broadband SAS\n"
    "192.168.1.37\t94:3c:96:00:00:37\tSagemcom Broadband SAS (DUP: 2)\n"
    "192.168.1.5\tfc:b0:de:00:00:05\tEMPRESA DESCONOCIDA S.A.\n"
)

NMAP = (
    "Nmap scan report for 192.168.1.1\n"
    "PORT     STATE  SERVICE\n"
    "80/tcp   open   http\n"
    "62078/tcp closed iphone-sync\n"
    "\n"
    "Nmap scan report for 192.168.1.2\n"
    "62078/tcp open   iphone-sync\n"
    "\n"
    "Nmap scan report for sagemcom.local (192.168.1.36)\n"
    "8008/tcp open   http\n"
    "8009/tcp open   ajp13\n"
    "\n"
    "Nmap scan report for 192.168.1.37\n"
    "8008/tcp open   http\n"
    "8009/tcp open   ajp13\n"
)


# ── Lectura de las herramientas ─────────────────────────────────────
def test_arp_scan_un_equipo_por_ip_ordenado():
    equipos = t.parsear_arp_scan(ARP)
    assert [e.ip for e in equipos] == ["192.168.1.1", "192.168.1.2", "192.168.1.5",
                                       "192.168.1.31", "192.168.1.36", "192.168.1.37"]
    assert equipos[-1].fabricante == "Sagemcom Broadband SAS"   # sin el "(DUP: 2)"


def test_puertos_separados_por_equipo():
    """Cada equipo recibe sólo sus puertos abiertos (antes recibía los de toda la red)."""
    p = t.puertos_por_host(NMAP)
    assert p["192.168.1.1"] == [(80, "http")]          # el 62078 está cerrado: no cuenta
    assert p["192.168.1.2"] == [(62078, "iphone-sync")]
    assert p["192.168.1.36"] == [(8008, "http"), (8009, "ajp13")]
    assert "192.168.1.5" not in p


def test_puerta_de_enlace_desde_la_tabla_de_rutas(tmp_path):
    tabla = tmp_path / "route"
    tabla.write_text(
        "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\n"
        "eth0\t0001A8C0\t00000000\t0001\t0\t0\t0\t00FFFFFF\n"
        "eth0\t00000000\t0101A8C0\t0003\t0\t0\t0\t00000000\n"
    )
    assert t.gateway_por_defecto(str(tabla)) == "192.168.1.1"
    assert t.gateway_por_defecto(str(tmp_path / "no_existe")) is None


@pytest.mark.parametrize("mac,fabricante,esperado", [
    ("52:74:45:d5:1e:03", "(Unknown: locally administered)", True),
    ("8e:49:46:b2:24:88", "(Unknown)", True),
    ("da:00:00:00:00:00", "", True),
    ("00:0c:29:c4:9d:a2", "VMware, Inc.", False),
    ("84:c6:65:13:78:4c", "(Unknown)", False),
])
def test_mac_aleatoria(mac, fabricante, esperado):
    assert t.es_mac_aleatoria(mac, fabricante) is esperado


# ── Clasificacion ───────────────────────────────────────────────────
def _clasificar_red(gateway="192.168.1.1"):
    p = t.puertos_por_host(NMAP)
    return {e.ip: t.clasificar(e, p.get(e.ip, []), gateway) for e in t.parsear_arp_scan(ARP)}


def test_clasificacion_de_una_red_de_ejemplo():
    c = _clasificar_red()
    assert (c["192.168.1.1"].tipo, c["192.168.1.1"].confianza) == (t.ROUTER, "alta")
    assert (c["192.168.1.2"].tipo, c["192.168.1.2"].confianza) == (t.IPHONE, "alta")
    assert (c["192.168.1.31"].tipo, c["192.168.1.31"].confianza) == (t.VM, "alta")
    assert (c["192.168.1.36"].tipo, c["192.168.1.36"].confianza) == (t.GOOGLE_CAST, "alta")
    assert (c["192.168.1.5"].tipo, c["192.168.1.5"].confianza) == (t.SIN_CLASIFICAR, "baja")


def test_mismos_datos_misma_clasificacion():
    """Los dos Sagemcom tienen los mismos datos: tienen que salir iguales (la IA los diferenciaba)."""
    c = _clasificar_red()
    a, b = c["192.168.1.36"], c["192.168.1.37"]
    assert (a.tipo, a.confianza, a.senales) == (b.tipo, b.confianza, b.senales)
    assert _clasificar_red()["192.168.1.36"] == a   # reproducible entre corridas


def test_cada_clasificacion_lista_sus_senales():
    c = _clasificar_red()["192.168.1.2"]
    assert any("62078" in s for s in c.senales)
    assert any("MAC aleatoria" in s for s in c.senales)


def test_mac_aleatoria_sin_puertos_es_celular_o_tablet():
    eq = EquipoDetectado("192.168.1.3", "8e:49:46:b2:24:88", "(Unknown: locally administered)")
    assert (t.clasificar(eq, []).tipo, t.clasificar(eq, []).confianza) == (t.MOVIL, "media")


def test_fabricante_intelbras_no_se_confunde_con_intel():
    eq = EquipoDetectado("192.168.1.9", "00:1a:3f:00:00:09", "Intelbras")
    assert t.clasificar(eq, []).tipo == t.ROUTER


def test_sin_puerta_de_enlace_el_router_se_clasifica_por_otras_senales():
    eq = EquipoDetectado("192.168.1.1", "84:c6:65:13:78:4c", "(Unknown)")
    assert t.clasificar(eq, [(80, "http")], gateway=None).tipo == t.SIN_CLASIFICAR


# ── Registro y decision, con la cadena y el gating ──────────────────
@pytest.fixture
def entorno():
    eng = create_engine("sqlite://")
    Base.metadata.create_all(eng)
    db = sessionmaker(bind=eng)()
    operador = Usuario(username="op", password_hash="x", rol=RolUsuario.OPERADOR)
    db.add(operador)
    caso = caso_service.crear_caso(db, {
        "numero_causa": "EXP-T", "numero_oficio": "OF-T", "caratula": "",
        "juzgado_interviniente": "", "fiscalia_interviniente": None, "descripcion": None,
    }, creado_por="secre")
    db.flush()
    orden = Orden(caso_id=caso.id, numero_orden="O-1", juez_firmante="J", alcance="Domicilio",
                  imputado_identificacion="I", fundamento="F",
                  vigente_desde=date.today() - timedelta(days=1), vigente_hasta=date.today() + timedelta(days=1))
    db.add_all([orden, CasoOperador(caso_id=caso.id, usuario_id=operador.id, asignado_por="secre")])
    db.commit()
    p = t.puertos_por_host(NMAP)
    clasificados = [(e, t.clasificar(e, p.get(e.ip, []), "192.168.1.1")) for e in t.parsear_arp_scan(ARP)]
    yield db, caso, orden, operador, clasificados
    db.close()


def _eventos(db, caso_id, tipo):
    return db.query(EventoAuditoria).filter_by(caso_id=caso_id, tipo_evento=tipo).all()


def test_inventario_queda_pendiente_y_en_la_cadena(entorno):
    db, caso, orden, op, clasificados = entorno
    pendientes = t.registrar_inventario(db, caso.id, orden.id, "op", clasificados)
    db.commit()
    assert len(pendientes) == 6 and all(d.estado == EstadoDispositivo.PENDIENTE for d in pendientes)
    eventos = _eventos(db, caso.id, TipoEvento.DISPOSITIVO_AGREGADO)
    assert len(eventos) == 6 and all(e.dispositivo_id for e in eventos)
    assert '"metodo": "reglas-v1"' in eventos[0].detalle_json
    # Volver a detectar no duplica equipos ni eventos.
    t.registrar_inventario(db, caso.id, orden.id, "op", clasificados)
    db.commit()
    assert len(_eventos(db, caso.id, TipoEvento.DISPOSITIVO_AGREGADO)) == 6


def test_decision_queda_en_la_cadena_y_el_descarte_exige_motivo(entorno):
    db, caso, orden, op, clasificados = entorno
    iphone, sagemcom = [d for d in t.registrar_inventario(db, caso.id, orden.id, "op", clasificados)
                        if d.identificador in ("192.168.1.2", "192.168.1.36")]
    with pytest.raises(ValueError):
        t.registrar_decision(db, caso.id, sagemcom, False, "x", "op")
    t.registrar_decision(db, caso.id, iphone, True, None, "op")
    t.registrar_decision(db, caso.id, sagemcom, False, t.MOTIVOS_DESCARTE[0], "op")
    db.commit()
    decisiones = _eventos(db, caso.id, TipoEvento.TRIAGE_DECISION)
    assert [d.dispositivo_id for d in decisiones] == [iphone.id, sagemcom.id]
    assert sagemcom.motivo_descarte == t.MOTIVOS_DESCARTE[0]
    with pytest.raises(ValueError):   # una decisión no se cambia
        t.registrar_decision(db, caso.id, iphone, False, "cambio de idea", "op")
    assert auditoria_service.verificar_cadena(db, caso.id)["integra"]


def test_el_gating_respeta_el_triage(entorno):
    db, caso, orden, op, clasificados = entorno
    disp = {d.identificador: d for d in t.registrar_inventario(db, caso.id, orden.id, "op", clasificados)}
    t.registrar_decision(db, caso.id, disp["192.168.1.2"], True, None, "op")
    t.registrar_decision(db, caso.id, disp["192.168.1.36"], False, t.MOTIVOS_DESCARTE[1], "op")
    db.commit()
    assert gating_service.evaluar_gating(db, caso.id, op, "192.168.1.2")[0] is True     # objetivo
    assert gating_service.evaluar_gating(db, caso.id, op, "192.168.1.36")[0] is False   # descartado
    assert gating_service.evaluar_gating(db, caso.id, op, "192.168.1.31")[0] is False   # pendiente
    assert gating_service.evaluar_gating(db, caso.id, op, "10.9.9.9")[0] is False       # no detectado
