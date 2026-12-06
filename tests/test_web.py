"""Interfaz web: seguridad, roles, alta de caso, triage, objetivos, cierre, informe, verificación y consola."""
import re
from datetime import date, timedelta

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool
from starlette.testclient import TestClient

import app.models  # noqa: F401
from app.core.config import get_settings
from app.core.security import hash_password
from app.models.auditoria import EventoAuditoria, TipoEvento
from app.models.base import Base
from app.models.caso import Caso, EstadoCaso
from app.models.dispositivo import Dispositivo
from app.models.usuario import RolUsuario, Usuario
from app.services import (analisis_ia_service, auditoria_service, caso_service, orden_service, red_service,
                          reporte_service, tools_service)
from app.services.tools_service import ToolResult
from app.web import rutas_sesion, terminal
from app.web.aplicacion import crear_app
from app.web.trabajos import GestorTrabajos

CLAVE = "clave-de-prueba"
HASH = hash_password(CLAVE)
HOY = date.today()

ARP = ("192.168.1.1\t84:c6:65:00:00:01\t(Unknown)\n"
       "192.168.1.2\t52:74:45:00:00:02\t(Unknown: locally administered)\n"
       "192.168.1.36\t94:3c:96:00:00:36\tSagemcom Broadband SAS\n")
NMAP_RED = ("Nmap scan report for 192.168.1.1\n80/tcp open http\n\n"
            "Nmap scan report for 192.168.1.2\n62078/tcp open iphone-sync\n\n"
            "Nmap scan report for 192.168.1.36\n8008/tcp open http\n8009/tcp open ajp13\n")
NMAP_OBJ = "Nmap scan report for 192.168.1.2\nPORT      STATE SERVICE VERSION\n62078/tcp open  iphone-sync\n"
ETH0 = red_service.Interfaz(nombre="eth0", ip="192.168.1.31", prefijo=24, red="192.168.1.0/24",
                            a_escanear="192.168.1.0/24", gateway="192.168.1.1", ruta_por_defecto=False,
                            mac="02:00:00:00:00:31", capa2=True, activa=True)
TUN0 = red_service.Interfaz(nombre="tun0", ip="10.8.0.2", prefijo=24, red="10.8.0.0/24", a_escanear="10.8.0.0/24",
                            gateway=None, ruta_por_defecto=False, mac="", capa2=False, activa=True)


class Entorno:
    def __init__(self, aplicacion, sesiones):
        self.app, self.sesiones = aplicacion, sesiones
        self.comandos = []
        self.terminales = []

    def cliente(self, ip="127.0.0.1"):
        return TestClient(self.app, client=(ip, 50000))

    def db(self):
        return self.sesiones()


@pytest.fixture
def entorno(tmp_path, monkeypatch):
    eng = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(eng)
    sesiones = sessionmaker(bind=eng)
    db = sesiones()
    for i, (nombre, rol, activo) in enumerate([("admin", RolUsuario.ADMIN, True), ("secre", RolUsuario.SECRETARIO, True),
                                                ("op1", RolUsuario.OPERADOR, True), ("op2", RolUsuario.OPERADOR, True),
                                                ("baja", RolUsuario.OPERADOR, False)], 1):
        db.add(Usuario(id=i, username=nombre, password_hash=HASH, rol=rol, activo=activo))
    db.commit()
    db.close()

    monkeypatch.setattr(reporte_service, "_REPORTS_DIR", str(tmp_path / "reports"))
    config = get_settings().model_copy(update={
        "WEB_SECRET_KEY": "x" * 40, "WEB_REDES_PERMITIDAS": "127.0.0.1/32,::1/128,192.168.10.0/24",
        "EVIDENCE_STORAGE_DIR": str(tmp_path / "evidencia")})
    aplicacion = crear_app(sesiones=sesiones, config=config, trabajos=GestorTrabajos(sesiones, sincrono=True))
    e = Entorno(aplicacion, sesiones)
    aplicacion.state.abrir_terminal = lambda caso_id, usuario, preferida="": e.terminales.append((caso_id, usuario))

    # Herramientas simuladas: nunca se escanea una red real en las pruebas.
    def correr(command, tool_name, timeout=120):
        e.comandos.append(command)
        salida = ARP if command[0] == "arp-scan" else (NMAP_RED if "-Pn" in command else NMAP_OBJ)
        return ToolResult(tool=tool_name, command=command, status="ok", output=salida, stderr="",
                          duration_seconds=0.1, timeout_seconds=timeout, evidence_hash="h" * 64)
    monkeypatch.setattr(tools_service, "_run_tool", correr)
    monkeypatch.setattr(tools_service, "con_permisos_de_red", lambda nombre: True)
    monkeypatch.setattr(tools_service, "ruta_herramienta", lambda nombre: f"/usr/bin/{nombre}")
    monkeypatch.setattr(red_service, "interfaces", lambda: [ETH0, TUN0])
    return e


def csrf(cliente, url="/ingresar"):
    return re.search(r'name="csrf" value="([^"]+)"', cliente.get(url).text).group(1)


def ingresar(e, nombre, ip="127.0.0.1"):
    c = e.cliente(ip)
    r = c.post("/ingresar", data={"csrf": csrf(c), "usuario": nombre, "clave": CLAVE}, follow_redirects=False)
    assert r.status_code == 303, r.text
    return c


def crear_caso(e, operador_id=3, desde=None, hasta=None, exp="EXP-W1"):
    db = e.db()
    caso = orden_service.crear_caso_con_orden(
        db, {"numero_causa": exp, "numero_oficio": f"OF-{exp}", "caratula": "", "juzgado_interviniente": "",
             "fiscalia_interviniente": None, "descripcion": None},
        {"numero_orden": "O-1", "juez_firmante": "Juez", "alcance": "Domicilio", "imputado_identificacion": "Imp",
         "fundamento": "Art. 285", "vigente_desde": (desde or HOY - timedelta(days=1)).isoformat(),
         "vigente_hasta": (hasta or HOY + timedelta(days=10)).isoformat()}, operador_id, "secre")
    caso_id = caso.id
    db.close()
    return caso_id


def eventos(e, caso_id, tipo=None):
    db = e.db()
    q = db.query(EventoAuditoria).filter_by(caso_id=caso_id)
    if tipo:
        q = q.filter_by(tipo_evento=tipo)
    res = q.order_by(EventoAuditoria.secuencia).all()
    db.close()
    return res


# ── Seguridad ───────────────────────────────────────────────────────
def test_fuera_de_las_redes_permitidas_no_se_atiende(entorno):
    r = entorno.cliente("10.9.9.9").get("/ingresar")
    assert r.status_code == 403 and "no tiene acceso" in r.text
    assert entorno.cliente("192.168.10.7").get("/ingresar").status_code == 200


def test_cabeceras_y_cookie_de_sesion(entorno):
    c = entorno.cliente()
    r = c.get("/ingresar")
    assert "frame-ancestors 'none'" in r.headers["content-security-policy"]
    assert r.headers["x-frame-options"] == "DENY" and r.headers["cache-control"] == "no-store"
    cookie = r.headers["set-cookie"].lower()
    assert "httponly" in cookie and "samesite=strict" in cookie


def test_ingreso_salida_y_clave_incorrecta(entorno):
    c = entorno.cliente()
    r = c.post("/ingresar", data={"csrf": csrf(c), "usuario": "secre", "clave": "otra"})
    assert r.status_code == 401 and "incorrectos" in r.text
    c = ingresar(entorno, "secre")
    assert c.get("/", follow_redirects=False).headers["location"] == "/casos"
    c.post("/salir", data={"csrf": csrf(c, "/casos")})
    assert c.get("/casos", follow_redirects=False).headers["location"].startswith("/ingresar")


def test_usuario_dado_de_baja_no_ingresa(entorno):
    c = entorno.cliente()
    assert c.post("/ingresar", data={"csrf": csrf(c), "usuario": "baja", "clave": CLAVE}).status_code == 401


def test_bloqueo_tras_varios_intentos_fallidos(entorno):
    c = entorno.cliente()
    for _ in range(5):
        c.post("/ingresar", data={"csrf": csrf(c), "usuario": "op1", "clave": "mal"})
    r = c.post("/ingresar", data={"csrf": csrf(c), "usuario": "op1", "clave": CLAVE})
    assert r.status_code == 429 and "Demasiados intentos" in r.text


def test_sin_sesion_redirige_y_vuelve_a_la_pagina_pedida(entorno):
    c = entorno.cliente()
    r = c.get("/casos", follow_redirects=False)
    assert r.headers["location"] == "/ingresar?siguiente=/casos"
    r = c.post("/ingresar", data={"csrf": csrf(c), "usuario": "secre", "clave": CLAVE, "siguiente": "//otro.sitio"},
               follow_redirects=False)
    assert r.headers["location"] == "/"


def test_destino_seguro():
    assert rutas_sesion._destino_seguro("/casos/3") == "/casos/3"
    for malo in ("//evil.com", "https://evil.com", "/\\evil.com", ""):
        assert rutas_sesion._destino_seguro(malo) == "/"


def test_formulario_sin_csrf_se_rechaza(entorno):
    c = ingresar(entorno, "admin")
    r = c.post("/usuarios", data={"nombre": "nuevo", "clave": "12345678", "clave2": "12345678", "rol": "operador"})
    assert r.status_code == 403
    db = entorno.db()
    assert db.query(Usuario).filter_by(username="nuevo").first() is None
    db.close()


def test_cada_rol_ve_solo_lo_suyo(entorno):
    assert ingresar(entorno, "op1").get("/usuarios").status_code == 403
    assert ingresar(entorno, "secre").get("/usuarios").status_code == 403
    assert ingresar(entorno, "admin").get("/casos").status_code == 403
    assert ingresar(entorno, "op1").get("/casos/nuevo").status_code == 403


# ── Usuarios ────────────────────────────────────────────────────────
def test_admin_crea_usuarios_con_validaciones(entorno):
    c = ingresar(entorno, "admin")
    t = csrf(c, "/usuarios")
    r = c.post("/usuarios", data={"csrf": t, "nombre": "x", "clave": "corta", "clave2": "corta", "rol": "admin"})
    assert r.status_code == 400 and "de 3 a 32" in r.text and "al menos 8" in r.text and "Elegí el rol" in r.text
    r = c.post("/usuarios", data={"csrf": t, "nombre": "op1", "clave": "12345678", "clave2": "12345678", "rol": "operador"})
    assert "Ya existe el usuario" in r.text
    r = c.post("/usuarios", data={"csrf": t, "nombre": "op3", "clave": "12345678", "clave2": "12345679", "rol": "operador"})
    assert "no coinciden" in r.text
    r = c.post("/usuarios", data={"csrf": t, "nombre": "op3", "clave": "12345678", "clave2": "12345678", "rol": "operador"})
    assert "Usuario &#39;op3&#39; creado" in r.text or "Usuario 'op3' creado" in r.text


def test_operador_con_casos_abiertos_no_se_da_de_baja(entorno):
    """Sólo él puede cerrarlos: dado de baja, quedarían abiertos para siempre, sin hash final."""
    caso_id = crear_caso(entorno)
    operador = ingresar(entorno, "op1")
    assert operador.get("/casos").status_code == 200
    admin = ingresar(entorno, "admin")
    r = admin.post("/usuarios/3/baja", data={"csrf": csrf(admin, "/usuarios")})
    assert "No se puede dar de baja" in r.text and "EXP-W1" in r.text
    assert operador.get("/casos").status_code == 200

    operador.post(f"/casos/{caso_id}/cerrar", data={"csrf": csrf(operador, f"/casos/{caso_id}"),
                                                     "motivo": "Fin del procedimiento"})
    r = admin.post("/usuarios/3/baja", data={"csrf": csrf(admin, "/usuarios")})
    assert "dado de baja" in r.text and "No se puede" not in r.text
    assert operador.get("/casos", follow_redirects=False).headers["location"].startswith("/ingresar")
    r = admin.post("/usuarios/1/baja", data={"csrf": csrf(admin, "/usuarios")})
    assert "No podés darte de baja" in r.text


def test_clave_de_mas_de_72_bytes_se_rechaza_sin_error(entorno):
    c = ingresar(entorno, "admin")
    clave = "contraseña-muy-larga-" * 4
    r = c.post("/usuarios", data={"csrf": csrf(c, "/usuarios"), "nombre": "nuevo", "clave": clave, "clave2": clave,
                                  "rol": "operador"})
    assert r.status_code == 400 and "hasta 72 bytes" in r.text


def test_el_nombre_de_usuario_no_distingue_mayusculas(entorno):
    c = entorno.cliente()
    r = c.post("/ingresar", data={"csrf": csrf(c), "usuario": " OP1 ", "clave": CLAVE}, follow_redirects=False)
    assert r.status_code == 303


# ── Alta de caso ────────────────────────────────────────────────────
def _alta(desde, hasta, operador="3", **extra):
    datos = {"numero_causa": "EXP-N1", "numero_oficio": "OF-N1", "caratula": "Carátula", "juzgado_interviniente": "J1",
             "fiscalia_interviniente": "", "numero_orden": "O-9", "juez_firmante": "Juez", "alcance": "Domicilio",
             "imputado_identificacion": "Imp", "fundamento": "Art. 285", "vigente_desde": desde,
             "vigente_hasta": hasta, "operador_id": operador}
    datos.update(extra)
    return datos


def test_alta_de_caso_se_revisa_antes_de_guardar(entorno):
    c = ingresar(entorno, "secre")
    t = csrf(c, "/casos/nuevo")
    datos = _alta(HOY.isoformat(), (HOY + timedelta(days=5)).isoformat())
    r = c.post("/casos/nuevo", data={**datos, "csrf": t, "accion": "revisar"})
    assert r.status_code == 200 and "Revisá el caso" in r.text and "op1" in r.text
    db = entorno.db()
    assert db.query(Caso).count() == 0
    db.close()
    r = c.post("/casos/nuevo", data={**datos, "csrf": t, "accion": "guardar"})
    assert "guardado con su orden" in r.text
    db = entorno.db()
    caso = db.query(Caso).one()
    assert caso.caratula == "Carátula" and caso.juzgado_interviniente == "J1" and caso.fiscalia_interviniente is None
    assert [e.tipo_evento for e in eventos(entorno, caso.id)] == [TipoEvento.CASO_CREADO, TipoEvento.ORDEN_CARGADA]
    db.close()


def test_alta_rechaza_fechas_invertidas_operador_invalido_y_repetidos(entorno):
    crear_caso(entorno, exp="EXP-N1")
    c = ingresar(entorno, "secre")
    t = csrf(c, "/casos/nuevo")
    r = c.post("/casos/nuevo", data={**_alta("2026-12-31", "2026-12-01", operador="2"), "csrf": t, "accion": "guardar"})
    assert r.status_code == 400
    assert "antes de empezar" in r.text and "no tiene rol de operador" in r.text and "Ya existe un caso" in r.text
    r = c.post("/casos/nuevo", data={**_alta(HOY.isoformat(), HOY.isoformat(), operador="5", numero_causa="EXP-N2",
                                             numero_oficio="OF-N2"), "csrf": t, "accion": "guardar"})
    assert "dado de baja" in r.text
    db = entorno.db()
    assert db.query(Caso).count() == 1
    db.close()


def test_sin_operadores_activos_no_se_puede_cargar(entorno):
    db = entorno.db()
    for u in db.query(Usuario).filter_by(rol=RolUsuario.OPERADOR).all():
        u.activo = False
    db.commit()
    db.close()
    r = ingresar(entorno, "secre").get("/casos/nuevo")
    assert "No hay operadores activos" in r.text and 'name="numero_causa"' not in r.text


# ── Detalle y acceso ────────────────────────────────────────────────
def test_operador_solo_ve_sus_casos(entorno):
    caso_id = crear_caso(entorno)
    assert ingresar(entorno, "op1").get(f"/casos/{caso_id}").status_code == 200
    otro = ingresar(entorno, "op2")
    assert otro.get(f"/casos/{caso_id}").status_code == 404
    assert "EXP-W1" not in otro.get("/casos").text
    assert ingresar(entorno, "secre").get(f"/casos/{caso_id}").status_code == 200


# ── Triage ──────────────────────────────────────────────────────────
def _detectar(c, caso_id, interfaz="eth0"):
    return c.post(f"/casos/{caso_id}/triage/detectar", data={"csrf": csrf(c, f"/casos/{caso_id}/triage"),
                                                              "interfaz": interfaz})


def test_triage_completo_desde_la_web(entorno):
    caso_id = crear_caso(entorno)
    c = ingresar(entorno, "op1")
    r = _detectar(c, caso_id)
    assert "Terminado" in r.text and "3 equipo(s) detectado(s)" in r.text

    arp, nmap = entorno.comandos
    assert arp == ["arp-scan", "-I", "eth0", "192.168.1.0/24"]
    assert "-e" in nmap and "eth0" in nmap and "-Pn" in nmap and nmap[-3:] == ["192.168.1.1", "192.168.1.2", "192.168.1.36"]
    red, = eventos(entorno, caso_id, TipoEvento.RED_DE_TRABAJO)
    assert '"nombre": "eth0"' in red.detalle_json and '"gateway": "192.168.1.1"' in red.detalle_json

    db = entorno.db()
    ids = {d.identificador: d.id for d in db.query(Dispositivo).all()}
    db.close()
    t = csrf(c, f"/casos/{caso_id}/triage")
    incompleto = {"csrf": t, f"d{ids['192.168.1.2']}": "objetivo", f"d{ids['192.168.1.1']}": "descartar"}
    r = c.post(f"/casos/{caso_id}/triage/decidir", data=incompleto)
    assert r.status_code == 400 and "192.168.1.36: falta decidir" in r.text and "192.168.1.1: elegí el motivo" in r.text

    decisiones = {"csrf": t, f"d{ids['192.168.1.2']}": "objetivo",
                  f"d{ids['192.168.1.1']}": "descartar", f"m{ids['192.168.1.1']}": "0",
                  f"d{ids['192.168.1.36']}": "descartar", f"m{ids['192.168.1.36']}": "otro",
                  f"o{ids['192.168.1.36']}": "Televisor del living"}
    r = c.post(f"/casos/{caso_id}/triage/decidir", data={**decisiones, "accion": "revisar"})
    assert "Confirmá el triage" in r.text and "Televisor del living" in r.text
    assert eventos(entorno, caso_id, TipoEvento.TRIAGE_DECISION) == []
    r = c.post(f"/casos/{caso_id}/triage/decidir", data={**decisiones, "accion": "confirmar"})
    assert "1 objetivo(s), 2 descartado(s)" in r.text
    assert len(eventos(entorno, caso_id, TipoEvento.TRIAGE_DECISION)) == 3
    db = entorno.db()
    assert auditoria_service.verificar_cadena(db, caso_id)["integra"]
    informe = reporte_service.construir_html(db, db.get(Caso, caso_id))
    db.close()
    assert "<td>eth0</td><td>192.168.1.31/24</td><td>192.168.1.0/24</td><td>192.168.1.1</td>" in informe


def test_la_salida_de_arp_scan_y_nmap_queda_como_evidencia(entorno):
    import hashlib
    import json
    caso_id = crear_caso(entorno)
    _detectar(ingresar(entorno, "op1"), caso_id)
    herramientas = [e for e in eventos(entorno, caso_id, TipoEvento.ACCION_AUTORIZADA) if "Herramienta" in e.descripcion]
    assert len(herramientas) == 2
    for evento, salida in zip(herramientas, (ARP, NMAP_RED)):
        detalle = json.loads(evento.detalle_json)
        with open(detalle["ruta_evidencia"], "rb") as fh:
            contenido = fh.read()
        assert contenido == (salida + "\n").encode()                       # salida + "\n" + errores (vacío)
        assert hashlib.sha256(contenido).hexdigest() == detalle["evidencia_hash"]
        assert f"caso_{caso_id}" in detalle["ruta_evidencia"]


def test_verificacion_de_los_archivos_de_evidencia(entorno):
    import json
    import os
    from app.services import evidencia_service
    caso_id = crear_caso(entorno)
    c = ingresar(entorno, "op1")
    _detectar(c, caso_id)
    # Un evento de la versión anterior: la consola guardaba un encabezado y el hash era sólo de la salida.
    viejo = os.path.join(evidencia_service.carpeta_del_caso(caso_id), "consola_echo_20261201_100000.txt")
    with open(viejo, "w", encoding="utf-8") as fh:
        fh.write("=== REGISTRO DE CONSOLA SHARUR ===\nComando: echo\n" + "=" * 40 + "\n\n"
                 "--- SALIDA UNIFICADA (STDOUT/STDERR) ---\n" + "hola\n" + "\n")
    db = entorno.db()
    from app.core.security import sha256_of_text
    auditoria_service.registrar_evento(db, caso_id=caso_id, tipo_evento=TipoEvento.ACCION_AUTORIZADA,
                                       descripcion="Consola: 'echo' ejecutado (status=ok).", actor_username="op1",
                                       detalle={"binario": "echo", "status": "ok", "evidencia_hash": sha256_of_text("hola\n"),
                                                "ruta_evidencia": viejo})
    auditoria_service.registrar_evento(db, caso_id=caso_id, tipo_evento=TipoEvento.ACCION_AUTORIZADA,
                                       descripcion="Herramienta 'nmap' ejecutada (status=ok).", actor_username="op1",
                                       detalle={"tool": "nmap", "status": "ok", "evidencia_hash": "a" * 64})
    db.commit()
    estados = [a.estado for a in evidencia_service.verificar_archivos(db, caso_id)]
    assert estados == [evidencia_service.INTEGRO] * 3 + [evidencia_service.NO_SE_GUARDABA]

    arp, nmap = [json.loads(e.detalle_json)["ruta_evidencia"] for e in eventos(entorno, caso_id, TipoEvento.ACCION_AUTORIZADA)
                 if "Herramienta" in e.descripcion and "ruta_evidencia" in e.detalle_json]
    with open(arp, "a", encoding="utf-8") as fh:
        fh.write("192.168.1.99\taa:bb:cc:dd:ee:ff\tagregado a mano\n")
    os.remove(nmap)
    estados = [a.estado for a in evidencia_service.verificar_archivos(db, caso_id)]
    db.close()
    assert estados[:2] == [evidencia_service.ALTERADO, evidencia_service.FALTA]
    r = ingresar(entorno, "secre").get(f"/casos/{caso_id}/verificacion")
    assert "2 con problemas" in r.text and "alterado" in r.text and "falta el archivo" in r.text
    db = entorno.db()
    informe = reporte_service.construir_html(db, db.get(Caso, caso_id))
    db.close()
    assert "6. Archivos de evidencia" in informe and os.path.basename(arp) in informe and "alterado" in informe


def test_detectar_rechaza_tunel_y_orden_vencida(entorno):
    caso_id = crear_caso(entorno)
    c = ingresar(entorno, "op1")
    assert "túnel de capa 3" in _detectar(c, caso_id, "tun0").text
    assert entorno.comandos == []
    vencido = crear_caso(entorno, desde=HOY - timedelta(days=10), hasta=HOY - timedelta(days=1), exp="EXP-V")
    r = _detectar(c, vencido)
    assert "Acción bloqueada" in r.text and "expirado" in r.text
    assert entorno.comandos == []
    assert len(eventos(entorno, vencido, TipoEvento.ACCION_RECHAZADA_GATING)) == 1


def _triage_hecho(entorno, caso_id):
    c = ingresar(entorno, "op1")
    _detectar(c, caso_id)
    db = entorno.db()
    disp = {d.identificador: d for d in db.query(Dispositivo).all()}
    from app.services import triage_service
    triage_service.registrar_decision(db, caso_id, disp["192.168.1.2"], True, None, "op1")
    triage_service.registrar_decision(db, caso_id, disp["192.168.1.1"], False, "Router del domicilio", "op1")
    db.commit()
    ids = {k: v.id for k, v in disp.items()}
    db.close()
    return c, ids


def test_objetivo_se_escanea_y_analiza_en_segundo_plano(entorno, monkeypatch):
    caso_id = crear_caso(entorno)
    c, ids = _triage_hecho(entorno, caso_id)
    llamadas = []
    monkeypatch.setattr(analisis_ia_service, "analizar_evidencia",
                        lambda db, caso_id, username, herramienta, res, disp_id, confirmar_parcial=None:
                        llamadas.append((herramienta, disp_id, confirmar_parcial is not None)) or [])
    entorno.comandos.clear()
    r = c.post(f"/casos/{caso_id}/objetivos/{ids['192.168.1.2']}/analizar", data={"csrf": csrf(c, f"/casos/{caso_id}/objetivos")})
    assert "Terminado" in r.text and "iphone-sync" in r.text
    assert entorno.comandos[0][-3:] == ["-e", "eth0", "192.168.1.2"]
    assert llamadas == [("nmap", ids["192.168.1.2"], True)]
    aprobados = [e for e in eventos(entorno, caso_id, TipoEvento.ACCION_AUTORIZADA) if "Gating APROBADO" in e.descripcion]
    assert len(aprobados) == 1

    entorno.comandos.clear()
    r = c.post(f"/casos/{caso_id}/objetivos/{ids['192.168.1.1']}/analizar", data={"csrf": csrf(c, f"/casos/{caso_id}/objetivos")})
    assert "Acción bloqueada" in r.text and "DESCARTADO" in r.text and entorno.comandos == []


def test_si_falla_el_analisis_el_escaneo_se_muestra_igual(entorno, monkeypatch):
    caso_id = crear_caso(entorno)
    c, ids = _triage_hecho(entorno, caso_id)

    def falla(*a, **k):
        raise RuntimeError("modelo caído")
    monkeypatch.setattr(analisis_ia_service, "analizar_evidencia", falla)
    r = c.post(f"/casos/{caso_id}/objetivos/{ids['192.168.1.2']}/analizar", data={"csrf": csrf(c, f"/casos/{caso_id}/objetivos")})
    assert "Terminado" in r.text and "el análisis falló: modelo caído" in r.text and "iphone-sync" in r.text
    escaneos = [e for e in eventos(entorno, caso_id, TipoEvento.ACCION_AUTORIZADA) if "Herramienta 'nmap'" in e.descripcion
                and e.dispositivo_id == ids["192.168.1.2"]]
    assert len(escaneos) == 1


def test_sin_la_red_de_trabajo_no_se_escanea(entorno, monkeypatch):
    caso_id = crear_caso(entorno)
    c, ids = _triage_hecho(entorno, caso_id)
    entorno.comandos.clear()
    url = f"/casos/{caso_id}/objetivos/{ids['192.168.1.2']}/analizar"
    monkeypatch.setattr(red_service, "interfaces", lambda: [TUN0])              # se desconectó eth0
    r = c.post(url, data={"csrf": csrf(c, f"/casos/{caso_id}/objetivos")})
    assert "La red de trabajo (eth0) no está conectada" in r.text and entorno.comandos == []
    otra_red = red_service.Interfaz(**{**ETH0.a_dict(), "ip": "10.0.0.5", "red": "10.0.0.0/24", "a_escanear": "10.0.0.0/24"})
    monkeypatch.setattr(red_service, "interfaces", lambda: [otra_red])          # eth0 está, pero en otra red
    r = c.post(url, data={"csrf": csrf(c, f"/casos/{caso_id}/objetivos")})
    assert "no está en la red que tiene ahora eth0" in r.text and entorno.comandos == []
    assert not [e for e in eventos(entorno, caso_id, TipoEvento.ACCION_AUTORIZADA) if "Gating APROBADO" in e.descripcion]


def test_si_el_escaneo_ve_otra_mac_no_se_analiza_y_vuelve_a_pendiente(entorno, monkeypatch):
    caso_id = crear_caso(entorno)
    c, ids = _triage_hecho(entorno, caso_id)
    otra_mac = NMAP_OBJ.replace("PORT", "MAC Address: AA:BB:CC:00:00:99 (Otro)\nPORT")
    real = tools_service._run_tool
    monkeypatch.setattr(tools_service, "_run_tool", lambda command, tool_name, timeout=120: ToolResult(
        **{**real(command, tool_name, timeout).__dict__, "output": otra_mac}))
    llamadas = []
    monkeypatch.setattr(analisis_ia_service, "analizar_evidencia", lambda *a, **k: llamadas.append(a) or [])
    r = c.post(f"/casos/{caso_id}/objetivos/{ids['192.168.1.2']}/analizar", data={"csrf": csrf(c, f"/casos/{caso_id}/objetivos")})
    assert "respondió con otra MAC" in r.text and llamadas == []
    db = entorno.db()
    assert db.get(Dispositivo, ids["192.168.1.2"]).estado.value == "pendiente"
    db.close()
    assert len(eventos(entorno, caso_id, TipoEvento.DISPOSITIVO_CAMBIO_MAC)) == 1


def test_hallazgos_se_muestran_en_el_caso_y_en_objetivos(entorno):
    from app.models.hallazgo import ConfianzaHallazgo, Hallazgo, SeveridadHallazgo
    caso_id = crear_caso(entorno)
    c, ids = _triage_hecho(entorno, caso_id)
    db = entorno.db()
    db.add(Hallazgo(caso_id=caso_id, dispositivo_id=ids["192.168.1.2"], herramienta_origen="nmap",
                    comando_ejecutado="nmap -sV 192.168.1.2", cve_id="CVE-2024-6387",
                    titulo="CVE-2024-6387 en OpenSSH 8.9 (puerto 22/tcp)", descripcion="[NVD] regreSSHion",
                    cita_evidencia="22/tcp open ssh OpenSSH 8.9", evidencia_cruda_hash="h" * 64,
                    severidad=SeveridadHallazgo.ALTA, confianza=ConfianzaHallazgo.CONFIRMADA,
                    nvd_verificado=True, nvd_score=8.1))
    db.commit()
    db.close()
    for url in (f"/casos/{caso_id}", f"/casos/{caso_id}/objetivos"):
        r = c.get(url)
        assert r.status_code == 200 and "CVE-2024-6387" in r.text and "NVD 8.1" in r.text and "sev-alta" in r.text
    assert "<td>192.168.1.2</td>" in c.get(f"/casos/{caso_id}").text       # el caso dice de qué equipo es


def test_un_solo_trabajo_por_caso():
    import threading
    liberar = threading.Event()
    gestor = GestorTrabajos(lambda: type("S", (), {"commit": lambda s: None, "rollback": lambda s: None,
                                                   "close": lambda s: None})())
    gestor.lanzar(1, 1, "lento", lambda db, t: liberar.wait(5), "/")
    with pytest.raises(ValueError, match="Ya hay un trabajo en curso"):
        gestor.lanzar(1, 1, "otro", lambda db, t: None, "/")
    gestor.lanzar(2, 1, "otro caso", lambda db, t: None, "/")
    liberar.set()


def test_doble_clic_no_da_error(entorno, monkeypatch):
    """El segundo pedido llega antes de que el primero aparezca como trabajo en curso."""
    caso_id = crear_caso(entorno)
    c = ingresar(entorno, "op1")
    def ocupado(*a, **k):
        raise ValueError("Ya hay un trabajo en curso en este caso: Detección de la red 192.168.1.0/24.")
    monkeypatch.setattr(entorno.app.state.trabajos, "lanzar", ocupado)
    r = _detectar(c, caso_id)
    assert r.status_code == 200 and "Ya hay un trabajo en curso" in r.text


def test_ctrl_d_en_la_consola_es_salir(entorno, capsys):
    from app.cli import consola
    caso_id = crear_caso(entorno)
    _triage_hecho(entorno, caso_id)
    db = entorno.db()

    def ctrl_d(p=""):
        raise EOFError
    consola.bucle(db, db.get(Caso, caso_id), db.get(Usuario, 3), entrada=ctrl_d)
    db.close()
    assert "Error" not in capsys.readouterr().out


def test_alta_con_expediente_demasiado_largo(entorno):
    c = ingresar(entorno, "secre")
    assert 'name="numero_causa" maxlength="128"' in c.get("/casos/nuevo").text
    datos = {"numero_causa": "X" * 200, "numero_oficio": "OF-L", "caratula": "", "juzgado_interviniente": "",
             "fiscalia_interviniente": "", "numero_orden": "O-1", "juez_firmante": "Juez", "alcance": "Domicilio",
             "imputado_identificacion": "Imp", "fundamento": "Art. 285", "vigente_desde": HOY.isoformat(),
             "vigente_hasta": (HOY + timedelta(days=3)).isoformat(), "operador_id": "3"}
    r = c.post("/casos/nuevo", data={"csrf": csrf(c, "/casos/nuevo"), **datos, "accion": "revisar"})
    assert r.status_code == 400 and "puede tener hasta 128 caracteres (tiene 200)" in r.text


def test_trabajo_ajeno_no_se_ve(entorno):
    caso_id = crear_caso(entorno)
    c = ingresar(entorno, "op1")
    r = _detectar(c, caso_id)
    trabajo = re.search(r"/trabajos/([0-9a-f]{32})", str(r.url)).group(1)
    assert ingresar(entorno, "op2").get(f"/trabajos/{trabajo}").status_code == 404


# ── Cierre, informe y verificación ──────────────────────────────────
def test_cierre_informe_y_verificacion(entorno):
    caso_id = crear_caso(entorno)
    c = ingresar(entorno, "op1")
    t = csrf(c, f"/casos/{caso_id}/cerrar")
    assert c.post(f"/casos/{caso_id}/cerrar", data={"csrf": t, "motivo": "no"}).status_code == 400
    r = c.post(f"/casos/{caso_id}/cerrar", data={"csrf": t, "motivo": "Fin del procedimiento"})
    assert "cerrado y sellado" in r.text and "Informe generado" in r.text
    archivo = reporte_service.informes_del_caso(caso_id)[0]

    secre = ingresar(entorno, "secre")
    r = secre.get(f"/casos/{caso_id}/informes/{archivo}")
    assert r.status_code == 200 and r.headers["content-security-policy"].startswith("default-src 'none'")
    assert secre.get(f"/casos/{caso_id}/informes/..%2F..%2Fetc%2Fpasswd").status_code == 404
    assert secre.get(f"/casos/{caso_id}/informes/informe_caso_99_20260101_000000.html").status_code == 404

    assert "No se registró la red de trabajo" in r.text      # el informe dice desde qué red se detectó

    r = secre.get(f"/casos/{caso_id}/verificacion")
    assert "Íntegra" in r.text and "Coincide con el guardado" in r.text
    assert c.get(f"/casos/{caso_id}/triage").status_code == 403        # cerrado: ya no se opera

    db = entorno.db()   # SQLite no tiene el trigger: se simula una alteración
    ev = db.query(EventoAuditoria).filter_by(caso_id=caso_id, secuencia=2).one()
    ev.descripcion = "alterado"
    db.commit()
    db.close()
    r = secre.get(f"/casos/{caso_id}/verificacion")
    assert "ALTERADA" in r.text and "#2" in r.text


def test_con_la_consola_abierta_no_se_cierra_el_caso(entorno, monkeypatch):
    from app.services import consola_service
    caso_id = crear_caso(entorno)
    c = ingresar(entorno, "op1")
    monkeypatch.setattr(consola_service, "consola_abierta", lambda cid: cid == caso_id)
    assert "Hay una consola libre abierta" in c.get(f"/casos/{caso_id}/cerrar").text
    r = c.post(f"/casos/{caso_id}/cerrar", data={"csrf": csrf(c, f"/casos/{caso_id}"), "motivo": "Fin del procedimiento"})
    assert "terminala con" in r.text and "no entraría en la cadena" in r.text
    assert eventos(entorno, caso_id, TipoEvento.CASO_CERRADO_MANUAL) == []


def test_consola_con_el_caso_cerrado_termina_sin_tocar_la_cadena(entorno, capsys):
    from app.cli import consola
    caso_id = crear_caso(entorno)
    _triage_hecho(entorno, caso_id)
    db = entorno.db()
    op, caso = db.get(Usuario, 3), db.get(Caso, caso_id)       # consola abierta
    c = ingresar(entorno, "op1")                                # y se cierra desde la web
    c.post(f"/casos/{caso_id}/cerrar", data={"csrf": csrf(c, f"/casos/{caso_id}"), "motivo": "Fin del procedimiento"})
    antes = len(eventos(entorno, caso_id))
    consola.bucle(db, caso, op, entrada=lambda p="": "cambiar")
    db.close()
    assert "El caso se cerró" in capsys.readouterr().out
    assert len(eventos(entorno, caso_id)) == antes
    db = entorno.db()
    caso = db.get(Caso, caso_id)
    assert caso_service.recalcular_hash_final(db, caso) == caso.hash_reporte_final
    db.close()


def test_informe_parcial_lo_pide_el_operador_y_queda_en_la_cadena(entorno):
    caso_id = crear_caso(entorno)
    secre = ingresar(entorno, "secre")
    assert secre.post(f"/casos/{caso_id}/informe", data={"csrf": csrf(secre, "/casos"), "formato": "html"}).status_code == 403
    c = ingresar(entorno, "op1")
    r = c.post(f"/casos/{caso_id}/informe", data={"csrf": csrf(c, "/casos"), "formato": "html"})
    assert "Informe generado" in r.text
    exportado, = eventos(entorno, caso_id, TipoEvento.INFORME_EXPORTADO)
    assert exportado.actor_username == "op1"


# ── Consola ─────────────────────────────────────────────────────────
def test_consola_solo_desde_la_notebook(entorno):
    caso_id = crear_caso(entorno)
    c = ingresar(entorno, "op1")
    r = c.post(f"/casos/{caso_id}/consola", data={"csrf": csrf(c, f"/casos/{caso_id}")})
    assert "Se abrió la consola" in r.text and entorno.terminales == [(caso_id, "op1")]
    remoto = ingresar(entorno, "op1", ip="192.168.10.7")
    r = remoto.post(f"/casos/{caso_id}/consola", data={"csrf": csrf(remoto, f"/casos/{caso_id}")})
    assert "usala desde la notebook" in r.text and len(entorno.terminales) == 1


def test_comando_de_cada_terminal(monkeypatch):
    monkeypatch.setattr(terminal.shutil, "which", lambda n, path=None: f"/usr/bin/{n}")
    q = terminal.comando("qterminal", 5, "op1")
    assert q[:2] == ["/usr/bin/qterminal", "-e"] and q[2].endswith("sharur_consola.py --caso 5 --usuario op1")
    x = terminal.comando("xfce4-terminal", 5, "op1")
    assert x[1] == "-x" and x[-4:] == ["--caso", "5", "--usuario", "op1"]
    g = terminal.comando("gnome-terminal", 5, "op1")
    assert g[1] == "--"
    with pytest.raises(ValueError):
        terminal.comando("xterm", 5, "op1; rm -rf /")


def test_sin_pantalla_no_se_abre_la_terminal(monkeypatch):
    monkeypatch.delenv("DISPLAY", raising=False)
    monkeypatch.delenv("WAYLAND_DISPLAY", raising=False)
    with pytest.raises(RuntimeError, match="escritorio"):
        terminal.abrir(1, "op1", lanzar=lambda *a, **k: None)


def test_consola_cli_verifica_contrasena_rol_y_asignacion(entorno):
    from app.cli import consola
    caso_id = crear_caso(entorno)
    db = entorno.db()
    assert consola.autenticar_operador(db, caso_id, "op1", lambda p: "mal")[0] is None
    assert consola.autenticar_operador(db, caso_id, "op2", lambda p: CLAVE) == (None, "No sos el operador asignado a este caso.")
    assert consola.autenticar_operador(db, caso_id, "secre", lambda p: CLAVE)[0] is None
    usuario, caso = consola.autenticar_operador(db, caso_id, "op1", lambda p: CLAVE)
    assert usuario.username == "op1" and caso.id == caso_id
    caso.estado = EstadoCaso.CERRADO_MANUAL
    db.commit()
    assert consola.autenticar_operador(db, caso_id, "op1", lambda p: CLAVE) == (None, "El caso está cerrado: ya no se puede operar.")
    db.close()


# ── Red de trabajo ──────────────────────────────────────────────────
def test_interfaces_desde_ip_json():
    enlaces = [
        {"ifname": "lo", "link_type": "loopback", "flags": ["LOOPBACK", "UP"], "addr_info": [{"family": "inet", "local": "127.0.0.1", "prefixlen": 8, "scope": "host"}]},
        {"ifname": "eth0", "link_type": "ether", "address": "02:00:00:00:00:01", "operstate": "UP", "flags": ["BROADCAST", "UP", "LOWER_UP"],
         "addr_info": [{"family": "inet", "local": "10.20.0.15", "prefixlen": 16, "scope": "global"}]},
        {"ifname": "tap0", "link_type": "ether", "address": "02:00:00:00:00:02", "operstate": "UNKNOWN", "flags": ["BROADCAST", "UP", "LOWER_UP"],
         "addr_info": [{"family": "inet", "local": "192.168.1.50", "prefixlen": 24, "scope": "global"}]},
        {"ifname": "tun0", "link_type": "none", "operstate": "UNKNOWN", "flags": ["POINTOPOINT", "UP", "LOWER_UP"],
         "addr_info": [{"family": "inet", "local": "10.8.0.2", "prefixlen": 24, "scope": "global"}]},
        {"ifname": "wlan0", "link_type": "ether", "address": "02:00:00:00:00:03", "operstate": "DOWN", "flags": ["BROADCAST"], "addr_info": []},
    ]
    rutas = [{"dst": "default", "gateway": "10.20.0.1", "dev": "eth0"}, {"dst": "192.168.1.0/24", "dev": "tap0"}]
    i = {x.nombre: x for x in red_service.parsear(enlaces, rutas)}
    assert set(i) == {"eth0", "tap0", "tun0"}
    assert i["eth0"].ruta_por_defecto and i["eth0"].gateway == "10.20.0.1"
    assert i["eth0"].red == "10.20.0.0/16" and i["eth0"].a_escanear == "10.20.0.0/24"   # red grande: se acota
    assert i["tap0"].a_escanear == "192.168.1.0/24" and i["tap0"].gateway is None and i["tap0"].capa2
    assert not i["tun0"].capa2


# ── Errores al generar el informe y errores inesperados ─────────────
def test_informe_que_no_se_puede_escribir_avisa_como_arreglarlo(entorno, monkeypatch):
    caso_id = crear_caso(entorno)
    c = ingresar(entorno, "op1")

    def sin_permiso(*a, **k):
        raise PermissionError(13, "Permission denied", "./reports/informe_caso_1.pdf")
    monkeypatch.setattr(reporte_service, "exportar_informe", sin_permiso)
    r = c.post(f"/casos/{caso_id}/cerrar", data={"csrf": csrf(c, f"/casos/{caso_id}/cerrar"), "motivo": "Fin del procedimiento"})
    assert r.status_code == 200 and "cerrado y sellado" in r.text      # el cierre queda firme igual
    assert "No se pudo generar el informe" in r.text and "sudo chown -R" in r.text
    r = c.post(f"/casos/{caso_id}/informe", data={"csrf": csrf(c, f"/casos/{caso_id}"), "formato": "pdf"})
    assert r.status_code == 200 and "Permission denied" in r.text and "sudo chown -R" in r.text


def test_error_inesperado_muestra_una_pagina_propia(entorno, monkeypatch):
    caso_id = crear_caso(entorno)
    c = ingresar(entorno, "op1")
    monkeypatch.setattr(reporte_service, "informes_del_caso", lambda caso_id: 1 / 0)
    r = TestClient(entorno.app, client=("127.0.0.1", 50000), raise_server_exceptions=False,
                   cookies=c.cookies).get(f"/casos/{caso_id}")
    assert r.status_code == 500 and "Error inesperado" in r.text and "terminal donde corre Kestrel" in r.text
    assert "ZeroDivisionError" not in r.text and r.headers["cache-control"] == "no-store"


def test_carpetas_sin_permiso_al_iniciar(tmp_path):
    from app.web.arranque import carpetas_sin_permiso, comando_para_arreglar
    reports = tmp_path / "reports"
    reports.mkdir()
    (reports / "informe_caso_1_20261202_120000.html").write_text("x")
    (tmp_path / "logs").mkdir()
    ajenas = {str(reports), str(reports / "informe_caso_1_20261202_120000.html")}
    sin_permiso = carpetas_sin_permiso([str(reports), str(tmp_path / "logs"), str(tmp_path / "no_existe")],
                                       acceso=lambda ruta, modo: ruta not in ajenas)
    assert set(sin_permiso) == ajenas
    assert comando_para_arreglar(["./reports", "./evidence_storage/", "./logs"]) == \
        'sudo chown -R "$USER": reports evidence_storage logs'


# ── Consola: objetivo tomado del triage ─────────────────────────────
def _dos_objetivos(entorno, caso_id):
    from app.services import triage_service
    _triage_hecho(entorno, caso_id)
    db = entorno.db()
    tele = db.query(Dispositivo).filter_by(identificador="192.168.1.36").one()
    triage_service.registrar_decision(db, caso_id, tele, True, None, "op1")
    db.commit()
    db.close()


def _respuestas(*valores):
    pendientes = list(valores)
    return lambda prompt="": pendientes.pop(0)


def _aprobados(entorno, caso_id):
    return [e.descripcion.split("para ")[-1].rstrip(".") for e in eventos(entorno, caso_id, TipoEvento.ACCION_AUTORIZADA)
            if "Gating APROBADO" in e.descripcion]


def test_consola_sin_objetivos_no_pide_ip(entorno, capsys):
    from app.cli import consola
    caso_id = crear_caso(entorno)
    db = entorno.db()
    caso, usuario = db.get(Caso, caso_id), db.get(Usuario, 3)
    assert consola.elegir_objetivo(db, caso, usuario, lambda p="": pytest.fail("no debería preguntar")) is None
    assert "No hay equipos marcados como OBJETIVO" in capsys.readouterr().out
    db.close()


def test_consola_con_un_objetivo_lo_fija_sola(entorno):
    from app.cli import consola
    caso_id = crear_caso(entorno)
    _triage_hecho(entorno, caso_id)                       # un solo objetivo: 192.168.1.2
    db = entorno.db()
    caso, usuario = db.get(Caso, caso_id), db.get(Usuario, 3)
    assert consola.elegir_objetivo(db, caso, usuario, lambda p="": pytest.fail("no debería preguntar")) == "192.168.1.2"
    db.close()
    assert _aprobados(entorno, caso_id) == ["192.168.1.2"]


def test_consola_con_varios_objetivos_se_elige_y_se_cambia(entorno, capsys):
    from app.cli import consola
    caso_id = crear_caso(entorno)
    _dos_objetivos(entorno, caso_id)
    db = entorno.db()
    caso, usuario = db.get(Caso, caso_id), db.get(Usuario, 3)
    consola.bucle(db, caso, usuario, _respuestas("9", "2", "rm -rf /tmp/x", "cambiar", "", "salir"))
    db.close()
    salida = capsys.readouterr().out
    assert "[1] 192.168.1.2" in salida and "[2] 192.168.1.36" in salida and "Escribí un número del 1 al 2" in salida
    assert _aprobados(entorno, caso_id) == ["192.168.1.36", "192.168.1.2"]
    rechazos = eventos(entorno, caso_id, TipoEvento.ACCION_RECHAZADA_GATING)
    assert len(rechazos) == 1 and "bloqueado por política" in rechazos[0].descripcion


def test_consola_con_la_orden_vencida_no_fija_objetivo(entorno, capsys):
    from app.cli import consola
    caso_id = crear_caso(entorno)
    _triage_hecho(entorno, caso_id)
    db = entorno.db()
    caso = db.get(Caso, caso_id)
    caso.ordenes[0].vigente_hasta = HOY - timedelta(days=1)
    caso.ordenes[0].vigente_desde = HOY - timedelta(days=5)
    db.commit()
    assert consola.elegir_objetivo(db, caso, db.get(Usuario, 3)) is None
    db.close()
    assert "ACCIÓN BLOQUEADA" in capsys.readouterr().out and "expirado" in eventos(
        entorno, caso_id, TipoEvento.ACCION_RECHAZADA_GATING)[-1].descripcion


def test_la_interfaz_se_llama_kestrel_cij(entorno):
    for pagina in (entorno.cliente().get("/ingresar").text, ingresar(entorno, "secre").get("/casos").text):
        assert 'Kestrel <span>CIJ</span>' in pagina and "· Kestrel</title>" in pagina
        assert "Sharur" not in pagina and "SAIC" not in pagina
