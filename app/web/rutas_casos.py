"""
Sharur SAIC - app/web/rutas_casos.py

Casos: listado, alta (secretario), detalle, cierre (operador asignado),
verificación de la cadena y del hash final (RF-09) e informes.

Quién ve qué:
- secretario: todos los casos (los carga, verifica y entrega el informe);
- operador: sólo los casos que tiene asignados;
- administrador: sólo usuarios (no ve casos).
"""
from datetime import date

from fastapi import APIRouter, Depends, Request
from fastapi.responses import FileResponse
from sqlalchemy.orm import Session

from app.core import reloj
from app.core.config import get_settings
from app.models.auditoria import EventoAuditoria
from app.models.caso import Caso, EstadoCaso
from app.models.hallazgo import Hallazgo
from app.models.usuario import CasoOperador, RolUsuario, Usuario
from app.services import (auditoria_service, caso_service, consola_service, evidencia_service, orden_service,
                          reporte_service, triage_service)
from app.web import seguridad
from app.web.aplicacion import ir, mostrar
from app.web.seguridad import leer_formulario, obtener_db

router = APIRouter()
secretario_u_operador = seguridad.requiere(RolUsuario.SECRETARIO, RolUsuario.OPERADOR)
solo_secretario = seguridad.requiere(RolUsuario.SECRETARIO)
solo_operador = seguridad.requiere(RolUsuario.OPERADOR)

CAMPOS_CASO = ("numero_causa", "numero_oficio", "caratula", "juzgado_interviniente", "fiscalia_interviniente")
CAMPOS_ORDEN = ("numero_orden", "juez_firmante", "alcance", "imputado_identificacion", "fundamento",
                "vigente_desde", "vigente_hasta")
EVENTOS_EN_DETALLE = 50


# ── Acceso a un caso ────────────────────────────────────────────────
def operador_del_caso(db: Session, caso_id: int) -> Usuario | None:
    asignacion = db.query(CasoOperador).filter_by(caso_id=caso_id).first()
    return db.get(Usuario, asignacion.usuario_id) if asignacion else None


def caso_visible(db: Session, caso_id: int, usuario: Usuario) -> Caso:
    """El caso, si este usuario puede verlo. A un operador, los casos ajenos le figuran como inexistentes."""
    caso = db.get(Caso, caso_id)
    if caso is None or not caso.activo:
        raise seguridad.NoEncontrado("Ese caso no existe.")
    if usuario.rol == RolUsuario.SECRETARIO:
        return caso
    if usuario.rol == RolUsuario.OPERADOR:
        asignado = operador_del_caso(db, caso.id)
        if asignado is not None and asignado.id == usuario.id:
            return caso
        raise seguridad.NoEncontrado("Ese caso no existe.")
    raise seguridad.Prohibido("Tu rol no tiene acceso a los casos.")


def caso_operable(db: Session, caso_id: int, usuario: Usuario) -> Caso:
    """El caso, si este usuario es su operador y sigue abierto."""
    caso = caso_visible(db, caso_id, usuario)
    if usuario.rol != RolUsuario.OPERADOR:
        raise seguridad.Prohibido("Sólo el operador asignado puede operar el caso.")
    if caso.estado != EstadoCaso.ABIERTO:
        raise seguridad.Prohibido("El caso está cerrado: ya no se puede operar.")
    return caso


def explicar_error_de_informe(exc: Exception) -> str:
    texto = f"No se pudo generar el informe: {exc}."
    if isinstance(exc, PermissionError):
        from app.web.arranque import comando_para_arreglar
        config = get_settings()
        texto += (" La carpeta de informes no es de tu usuario (seguramente la creó la CLI cuando corría con "
                  "sudo). Arreglalo una sola vez con: "
                  + comando_para_arreglar([config.REPORTS_DIR, config.EVIDENCE_STORAGE_DIR, config.LOG_DIR]))
    return texto


def estado_orden(orden, hoy: date) -> tuple[str, str]:
    if orden is None:
        return "sin orden", "mal"
    if hoy < orden.vigente_desde:
        return f"todavía no vigente (empieza el {orden.vigente_desde:%d/%m/%Y})", "aviso"
    if hoy > orden.vigente_hasta:
        return f"vencida el {orden.vigente_hasta:%d/%m/%Y}", "mal"
    if hoy == orden.vigente_hasta:
        return "vigente: vence hoy", "aviso"
    return f"vigente hasta el {orden.vigente_hasta:%d/%m/%Y}", "bien"


# ── Listado ─────────────────────────────────────────────────────────
@router.get("/casos")
def listado(request: Request, db: Session = Depends(obtener_db),
            usuario: Usuario = Depends(secretario_u_operador)):
    consulta = db.query(Caso).filter(Caso.activo == True)  # noqa: E712
    if usuario.rol == RolUsuario.OPERADOR:
        consulta = consulta.join(CasoOperador, CasoOperador.caso_id == Caso.id).filter(
            CasoOperador.usuario_id == usuario.id)
    casos = consulta.order_by(Caso.estado, Caso.id.desc()).all()
    hoy = reloj.hoy(db)
    filas = []
    for c in casos:
        orden = c.ordenes[0] if c.ordenes else None
        operador = operador_del_caso(db, c.id)
        filas.append({"caso": c, "orden": orden, "operador": operador.username if operador else "—",
                      "vigencia": estado_orden(orden, hoy)})
    return mostrar(request, "casos.html", {"filas": filas}, usuario=usuario)


# ── Alta (secretario) ───────────────────────────────────────────────
def _operadores_activos(db: Session) -> list[Usuario]:
    return (db.query(Usuario).filter(Usuario.rol == RolUsuario.OPERADOR, Usuario.activo == True)  # noqa: E712
            .order_by(Usuario.username).all())


def _leer_alta(formulario) -> dict:
    campos = CAMPOS_CASO + CAMPOS_ORDEN + ("operador_id",)
    return {c: str(formulario.get(c, "")).strip() for c in campos}


def _validar_alta(db: Session, datos: dict) -> tuple[list[str], list[str], Usuario | None]:
    errores, advertencias, operador = [], [], None
    if not datos["numero_causa"]:
        errores.append("Falta el número de expediente.")
    elif db.query(Caso).filter(Caso.numero_causa == datos["numero_causa"]).first():
        errores.append(f"Ya existe un caso con el expediente '{datos['numero_causa']}'.")
    if not datos["numero_oficio"]:
        errores.append("Falta el número de oficio.")
    elif db.query(Caso).filter(Caso.numero_oficio == datos["numero_oficio"]).first():
        errores.append(f"Ya existe un caso con el oficio '{datos['numero_oficio']}'.")
    for campo, nombre in orden_service.CAMPOS_OBLIGATORIOS.items():
        if not datos[campo]:
            errores.append(f"Falta {nombre}.")
    errores.extend(orden_service.errores_de_largo(datos))
    try:
        _, hasta = orden_service.validar_vigencia(datos["vigente_desde"], datos["vigente_hasta"])
        if hasta < reloj.hoy(db):
            advertencias.append(f"La orden venció el {hasta:%d/%m/%Y}: el caso se puede guardar, "
                                "pero no se va a poder operar.")
    except ValueError as exc:
        errores.append(str(exc))
    try:
        operador = orden_service.validar_operador(db, datos["operador_id"])
    except ValueError as exc:
        errores.append(f"Operador: {exc}")
    return errores, advertencias, operador


def _form_alta(request, db, usuario, datos=None, errores=None, estado=200):
    return mostrar(request, "caso_nuevo.html", {
        "datos": datos or {}, "errores": errores or [], "operadores": _operadores_activos(db),
        "limites": orden_service.LARGOS_MAXIMOS,
    }, usuario=usuario, estado=estado)


@router.get("/casos/nuevo")
def ver_alta(request: Request, db: Session = Depends(obtener_db), usuario: Usuario = Depends(solo_secretario)):
    return _form_alta(request, db, usuario)


@router.post("/casos/nuevo")
def alta(request: Request, formulario=Depends(leer_formulario),
         db: Session = Depends(obtener_db), usuario: Usuario = Depends(solo_secretario)):
    seguridad.verificar_csrf(request, formulario)
    datos = _leer_alta(formulario)
    accion = str(formulario.get("accion", "revisar"))
    if accion == "corregir":
        return _form_alta(request, db, usuario, datos)

    errores, advertencias, operador = _validar_alta(db, datos)
    if errores:
        return _form_alta(request, db, usuario, datos, errores, 400)

    if accion != "guardar":
        return mostrar(request, "caso_revisar.html", {
            "datos": datos, "operador": operador, "advertencias": advertencias,
        }, usuario=usuario)

    datos_caso = {c: datos[c] for c in CAMPOS_CASO}
    datos_caso["fiscalia_interviniente"] = datos_caso["fiscalia_interviniente"] or None
    datos_caso["descripcion"] = None
    datos_orden = {c: datos[c] for c in CAMPOS_ORDEN}
    try:
        caso = orden_service.crear_caso_con_orden(db, datos_caso, datos_orden, operador.id,
                                                  creado_por=usuario.username)
    except ValueError as exc:
        return _form_alta(request, db, usuario, datos, [f"No se guardó el caso: {exc}"], 400)
    seguridad.avisar(request, f"Caso #{caso.id} guardado con su orden; operador asignado: {operador.username}.")
    return ir(f"/casos/{caso.id}")


# ── Detalle ─────────────────────────────────────────────────────────
@router.get("/casos/{caso_id}")
def detalle(caso_id: int, request: Request, db: Session = Depends(obtener_db),
            usuario: Usuario = Depends(secretario_u_operador)):
    caso = caso_visible(db, caso_id, usuario)
    orden = caso.ordenes[0] if caso.ordenes else None
    operador = operador_del_caso(db, caso.id)
    dispositivos = []
    for d in (orden.dispositivos if orden else []):
        datos = triage_service.leer_senales(d.senales) or {}
        dispositivos.append({"d": d, "tipo": datos.get("tipo", "—"), "confianza": datos.get("confianza", "—"),
                             "fabricante": datos.get("fabricante", "")})
    dispositivos.sort(key=lambda x: _orden_ip(x["d"].identificador))
    hallazgos = db.query(Hallazgo).filter_by(caso_id=caso.id).order_by(Hallazgo.id).all()
    total_eventos = db.query(EventoAuditoria).filter_by(caso_id=caso.id).count()
    eventos = (db.query(EventoAuditoria).filter_by(caso_id=caso.id)
               .order_by(EventoAuditoria.secuencia.desc()).limit(EVENTOS_EN_DETALLE).all())
    es_su_operador = usuario.rol == RolUsuario.OPERADOR and operador is not None and operador.id == usuario.id
    return mostrar(request, "caso.html", {
        "caso": caso, "orden": orden, "operador": operador,
        "vigencia": estado_orden(orden, reloj.hoy(db)),
        "dispositivos": dispositivos, "hallazgos": hallazgos,
        "eventos": eventos, "total_eventos": total_eventos,
        "trabajo": request.app.state.trabajos.activo_del_caso(caso.id),
        "informes": reporte_service.informes_del_caso(caso.id),
        "puede_operar": es_su_operador and caso.estado == EstadoCaso.ABIERTO,
        "abierto": caso.estado == EstadoCaso.ABIERTO,
        "es_local": seguridad.es_local(request),
    }, usuario=usuario)


def _orden_ip(texto: str):
    try:
        return tuple(int(p) for p in texto.split("."))
    except ValueError:
        return (999, texto)


@router.get("/casos/{caso_id}/auditoria")
def auditoria(caso_id: int, request: Request, db: Session = Depends(obtener_db),
              usuario: Usuario = Depends(secretario_u_operador)):
    caso = caso_visible(db, caso_id, usuario)
    eventos = (db.query(EventoAuditoria).filter_by(caso_id=caso.id)
               .order_by(EventoAuditoria.secuencia).all())
    return mostrar(request, "auditoria.html", {"caso": caso, "eventos": eventos}, usuario=usuario)


# ── Verificación (RF-09) ────────────────────────────────────────────
@router.get("/casos/{caso_id}/verificacion")
def verificacion(caso_id: int, request: Request, db: Session = Depends(obtener_db),
                 usuario: Usuario = Depends(secretario_u_operador)):
    caso = caso_visible(db, caso_id, usuario)
    cadena = auditoria_service.verificar_cadena(db, caso.id)
    final = None
    if caso.hash_reporte_final:
        recalculado = caso_service.recalcular_hash_final(db, caso)
        final = {"guardado": caso.hash_reporte_final, "recalculado": recalculado,
                 "coincide": recalculado == caso.hash_reporte_final}
    archivos = evidencia_service.verificar_archivos(db, caso.id)
    return mostrar(request, "verificacion.html", {
        "caso": caso, "cadena": cadena, "final": final, "archivos": archivos,
        "problemas": [a for a in archivos if a.estado in evidencia_service.PROBLEMAS],
        "integros": sum(1 for a in archivos if a.estado == evidencia_service.INTEGRO),
        "momento": reloj.ahora_utc(db),
    }, usuario=usuario)


# ── Cierre (operador asignado) ──────────────────────────────────────
@router.get("/casos/{caso_id}/cerrar")
def ver_cierre(caso_id: int, request: Request, db: Session = Depends(obtener_db),
               usuario: Usuario = Depends(solo_operador)):
    caso = caso_operable(db, caso_id, usuario)
    return mostrar(request, "cerrar.html", {
        "caso": caso, "trabajo": request.app.state.trabajos.activo_del_caso(caso.id),
        "consola": consola_service.consola_abierta(caso.id)}, usuario=usuario)


@router.post("/casos/{caso_id}/cerrar")
def cerrar(caso_id: int, request: Request, formulario=Depends(leer_formulario),
           db: Session = Depends(obtener_db), usuario: Usuario = Depends(solo_operador)):
    seguridad.verificar_csrf(request, formulario)
    caso = caso_operable(db, caso_id, usuario)
    if request.app.state.trabajos.activo_del_caso(caso.id):
        seguridad.avisar(request, "Hay un trabajo en curso en este caso: esperá a que termine para cerrarlo.", "error")
        return ir(f"/casos/{caso.id}")
    if consola_service.consola_abierta(caso.id):
        seguridad.avisar(request, "Hay una consola libre abierta en este caso: terminala con 'salir' antes de "
                                  "cerrarlo. Un comando que terminara después del cierre ya no entraría en la cadena.",
                         "error")
        return ir(f"/casos/{caso.id}")
    motivo = str(formulario.get("motivo", "")).strip()
    if len(motivo) < 5:
        return mostrar(request, "cerrar.html", {
            "caso": caso, "motivo": motivo, "error": "Escribí el motivo del cierre (al menos 5 caracteres)."},
            usuario=usuario, estado=400)
    try:
        caso_service.cerrar_caso(db, caso, motivo_cierre=motivo, cerrado_por=usuario.username)
        db.commit()
    except ValueError as exc:
        db.rollback()
        seguridad.avisar(request, f"No se pudo cerrar el caso: {exc}", "error")
        return ir(f"/casos/{caso.id}")
    texto = f"Caso cerrado y sellado. Hash final: {caso.hash_reporte_final}."
    try:
        informe = reporte_service.exportar_informe(db, caso, registrar=False, actor=usuario.username)
        texto += f" Informe generado ({informe['formato'].upper()})."
    except Exception as exc:  # el cierre ya quedó firme; el informe se puede volver a generar
        seguridad.avisar(request, texto)
        seguridad.avisar(request, explicar_error_de_informe(exc) + " Después generalo desde esta página.", "error")
        return ir(f"/casos/{caso.id}")
    seguridad.avisar(request, texto)
    return ir(f"/casos/{caso.id}")


# ── Informes ────────────────────────────────────────────────────────
@router.post("/casos/{caso_id}/informe")
def generar_informe(caso_id: int, request: Request, formulario=Depends(leer_formulario),
                    db: Session = Depends(obtener_db), usuario: Usuario = Depends(secretario_u_operador)):
    seguridad.verificar_csrf(request, formulario)
    caso = caso_visible(db, caso_id, usuario)
    abierto = caso.estado == EstadoCaso.ABIERTO
    if abierto:
        caso = caso_operable(db, caso_id, usuario)   # un informe parcial lo pide el operador y queda en la cadena
    formato = "pdf" if formulario.get("formato") == "pdf" else "html"
    try:
        informe = reporte_service.exportar_informe(db, caso, formato=formato, registrar=abierto,
                                                   actor=usuario.username)
        db.commit()
    except Exception as exc:
        db.rollback()
        seguridad.avisar(request, explicar_error_de_informe(exc), "error")
        return ir(f"/casos/{caso.id}")
    texto = f"Informe generado ({informe['formato'].upper()}). SHA-256: {informe['hash_sha256']}"
    if formato == "pdf" and informe["formato"] != "pdf":
        texto += f" (no se pudo generar el PDF: {informe['aviso_pdf']}; se generó en HTML)"
    seguridad.avisar(request, texto + ".")
    return ir(f"/casos/{caso.id}")


@router.get("/casos/{caso_id}/informes/{archivo}")
def descargar_informe(caso_id: int, archivo: str, request: Request, db: Session = Depends(obtener_db),
                      usuario: Usuario = Depends(secretario_u_operador)):
    caso = caso_visible(db, caso_id, usuario)
    ruta = reporte_service.ruta_informe(caso.id, archivo)
    if ruta is None:
        raise seguridad.NoEncontrado("Ese informe no existe.")
    if archivo.endswith(".pdf"):
        return FileResponse(ruta, media_type="application/pdf", filename=archivo)
    return FileResponse(ruta, media_type="text/html; charset=utf-8",
                        headers={"Content-Security-Policy": seguridad.CSP_INFORME})
