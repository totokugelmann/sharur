"""
Sharur SAIC - app/web/rutas_operacion.py

Operación del caso (sólo el operador asignado, con el caso abierto):

1. Red de trabajo y triage: elige la interfaz donde está la red del
   imputado (queda en la cadena), detecta los equipos en segundo plano y
   registra la decisión sobre cada uno.
2. Objetivos: escaneo y análisis (NVD + modelo local) en segundo plano.
3. Consola libre: abre una terminal en la notebook.

Antes de detectar o escanear pasa el gating (vigencia, operador y, para
un objetivo, que haya sido marcado como tal en el triage).
"""
import ipaddress
import json
from functools import partial

from fastapi import APIRouter, Depends, Request
from sqlalchemy.orm import Session

from app.core.logging import logger
from app.models.auditoria import EventoAuditoria, TipoEvento
from app.models.dispositivo import Dispositivo, EstadoDispositivo
from app.models.usuario import RolUsuario, Usuario
from app.services import (analisis_ia_service, auditoria_service, gating_service, red_service,
                          tools_service, triage_service)
from app.web import seguridad
from app.web.aplicacion import ir, mostrar
from app.web.rutas_casos import _orden_ip, caso_operable
from app.web.seguridad import leer_formulario, obtener_db

router = APIRouter()
solo_operador = seguridad.requiere(RolUsuario.OPERADOR)


def _trabajo_en_curso(request: Request, caso_id: int) -> bool:
    trabajo = request.app.state.trabajos.activo_del_caso(caso_id)
    if trabajo:
        seguridad.avisar(request, f"Hay un trabajo en curso en este caso ({trabajo.titulo}): esperá a que termine.",
                         "error")
    return trabajo is not None


def _lanzar(request: Request, caso_id: int, usuario_id: int, titulo: str, funcion, volver: str):
    """Lanza el trabajo. Con un doble clic, el segundo pedido encuentra el primero en curso y vuelve con un aviso."""
    try:
        trabajo = request.app.state.trabajos.lanzar(caso_id, usuario_id, titulo, funcion, volver_a=volver)
    except ValueError as exc:
        seguridad.avisar(request, f"{exc} Esperá a que termine.", "error")
        return ir(volver)
    return ir(f"/trabajos/{trabajo.id}")


def _redes_de_trabajo(db: Session, caso_id: int) -> list[dict]:
    eventos = (db.query(EventoAuditoria)
               .filter_by(caso_id=caso_id, tipo_evento=TipoEvento.RED_DE_TRABAJO)
               .order_by(EventoAuditoria.secuencia.desc()).all())
    redes = []
    for e in eventos:
        datos = json.loads(e.detalle_json or "{}")
        datos["momento"] = e.timestamp_iso
        redes.append(datos)
    return redes


# ── 1. Red de trabajo y triage ──────────────────────────────────────
def _pendientes(caso) -> list[Dispositivo]:
    orden = caso.ordenes[0] if caso.ordenes else None
    pendientes = [d for d in (orden.dispositivos if orden else []) if d.estado == EstadoDispositivo.PENDIENTE]
    return sorted(pendientes, key=lambda d: _orden_ip(d.identificador))


def _pantalla_triage(request, db, caso, usuario, errores=None, valores=None, estado=200):
    filas = []
    for d in _pendientes(caso):
        datos = triage_service.leer_senales(d.senales) or {}
        filas.append({"d": d, "tipo": datos.get("tipo", "—"), "confianza": datos.get("confianza", "—"),
                      "senales": datos.get("senales", []), "fabricante": datos.get("fabricante", "")})
    permisos = {h: (tools_service.ruta_herramienta(h) is not None, tools_service.con_permisos_de_red(h))
                for h in ("arp-scan", "nmap")}
    return mostrar(request, "triage.html", {
        "caso": caso, "filas": filas, "interfaces": red_service.interfaces(),
        "redes": _redes_de_trabajo(db, caso.id), "permisos": permisos,
        "motivos": triage_service.MOTIVOS_DESCARTE, "errores": errores or [], "valores": valores or {},
        "trabajo": request.app.state.trabajos.activo_del_caso(caso.id),
    }, usuario=usuario, estado=estado)


@router.get("/casos/{caso_id}/triage")
def ver_triage(caso_id: int, request: Request, db: Session = Depends(obtener_db),
               usuario: Usuario = Depends(solo_operador)):
    return _pantalla_triage(request, db, caso_operable(db, caso_id, usuario), usuario)


def _detectar(caso_id: int, orden_id: int, username: str, interfaz: red_service.Interfaz, db, trabajo) -> None:
    trabajo.etapa = "Registrando la red de trabajo"
    auditoria_service.registrar_evento(
        db, caso_id=caso_id, tipo_evento=TipoEvento.RED_DE_TRABAJO,
        descripcion=(f"Red de trabajo elegida: {interfaz.nombre} {interfaz.ip}/{interfaz.prefijo}; "
                     f"se escanea {interfaz.a_escanear}"
                     + (f", puerta de enlace {interfaz.gateway}." if interfaz.gateway else ", sin puerta de enlace.")),
        actor_username=username, detalle=interfaz.a_dict(),
    )
    db.commit()

    trabajo.etapa = f"Buscando equipos en {interfaz.a_escanear} (arp-scan)"
    arp = tools_service.run_arp_scan(db, caso_id, None, username, interfaz.a_escanear, interfaz=interfaz.nombre)
    db.commit()
    if arp.status != "ok":
        raise RuntimeError(f"arp-scan no pudo detectar la red ({arp.status}): {(arp.stderr or '').strip()[:400]}")
    equipos = triage_service.parsear_arp_scan(arp.output)
    trabajo.resultado.update(detectados=len(equipos), pendientes=0)
    if not equipos:
        return

    trabajo.etapa = f"Identificando servicios en {len(equipos)} equipos (nmap)"
    nmap = tools_service.run_nmap(db, caso_id, None, username, [e.ip for e in equipos],
                                  profile="red_identificacion", interfaz=interfaz.nombre, sin_descubrimiento=True)
    db.commit()
    if nmap.status != "ok":
        trabajo.resultado["aviso"] = (f"El escaneo de puertos falló ({nmap.status}): "
                                      "se clasificó sólo con MAC y fabricante.")
    puertos = triage_service.puertos_por_host(nmap.output if nmap.status == "ok" else "")

    trabajo.etapa = "Clasificando y registrando el inventario"
    clasificados = [(e, triage_service.clasificar(e, puertos.get(e.ip, []), interfaz.gateway)) for e in equipos]
    pendientes = triage_service.registrar_inventario(db, caso_id, orden_id, username, clasificados)
    trabajo.resultado["pendientes"] = len(pendientes)


@router.post("/casos/{caso_id}/triage/detectar")
def detectar(caso_id: int, request: Request, formulario=Depends(leer_formulario),
             db: Session = Depends(obtener_db), usuario: Usuario = Depends(solo_operador)):
    seguridad.verificar_csrf(request, formulario)
    caso = caso_operable(db, caso_id, usuario)
    volver = f"/casos/{caso.id}/triage"
    if _trabajo_en_curso(request, caso.id):
        return ir(volver)
    interfaz = red_service.buscar(str(formulario.get("interfaz", "")))
    if interfaz is None or not interfaz.activa:
        seguridad.avisar(request, "Elegí una interfaz activa de la lista.", "error")
        return ir(volver)
    if not interfaz.capa2:
        seguridad.avisar(request, f"{interfaz.nombre} es un túnel de capa 3: arp-scan no puede ver los equipos "
                                  "a través de él. Hace falta una conexión de capa 2 con la red del imputado.", "error")
        return ir(volver)

    autorizado, motivo = gating_service.evaluar_gating(db, caso.id, usuario, None)
    db.commit()
    if not autorizado:
        seguridad.avisar(request, f"Acción bloqueada: {motivo}", "error")
        return ir(volver)

    return _lanzar(request, caso.id, usuario.id, f"Detección de la red {interfaz.a_escanear}",
                   partial(_detectar, caso.id, caso.ordenes[0].id, usuario.username, interfaz), volver)


@router.post("/casos/{caso_id}/triage/decidir")
def decidir(caso_id: int, request: Request, formulario=Depends(leer_formulario),
            db: Session = Depends(obtener_db), usuario: Usuario = Depends(solo_operador)):
    seguridad.verificar_csrf(request, formulario)
    caso = caso_operable(db, caso_id, usuario)
    volver = f"/casos/{caso.id}/triage"
    if _trabajo_en_curso(request, caso.id):
        return ir(volver)
    pendientes = _pendientes(caso)
    if not pendientes:
        seguridad.avisar(request, "No hay equipos pendientes de decisión.", "info")
        return ir(volver)

    motivos = triage_service.MOTIVOS_DESCARTE
    valores = {k: str(v) for k, v in formulario.items() if k[:1] in ("d", "m", "o") and k[1:].isdigit()}
    decisiones, errores = [], []
    for d in pendientes:
        eleccion = valores.get(f"d{d.id}")
        if eleccion == "objetivo":
            decisiones.append((d, True, None))
        elif eleccion == "descartar":
            m = valores.get(f"m{d.id}", "")
            motivo = valores.get(f"o{d.id}", "").strip() if m == "otro" else \
                (motivos[int(m)] if m.isdigit() and int(m) < len(motivos) else "")
            if len(motivo) < 5:
                errores.append(f"{d.identificador}: elegí el motivo del descarte (o escribilo, al menos 5 caracteres).")
            decisiones.append((d, False, motivo))
        else:
            errores.append(f"{d.identificador}: falta decidir si es objetivo o se descarta.")

    accion = str(formulario.get("accion", "revisar"))
    if errores or accion == "corregir":
        return _pantalla_triage(request, db, caso, usuario, errores, valores, 400 if errores else 200)
    if accion != "confirmar":
        return mostrar(request, "triage_revisar.html", {
            "caso": caso, "decisiones": decisiones, "valores": valores}, usuario=usuario)

    for d, objetivo, motivo in decisiones:
        triage_service.registrar_decision(db, caso.id, d, objetivo, motivo, usuario.username)
    db.commit()
    n = sum(1 for _, o, _ in decisiones if o)
    seguridad.avisar(request, f"Triage registrado: {n} objetivo(s), {len(decisiones) - n} descartado(s).")
    return ir(f"/casos/{caso.id}/objetivos" if n else f"/casos/{caso.id}")


# ── 2. Objetivos: escaneo y análisis ────────────────────────────────
@router.get("/casos/{caso_id}/objetivos")
def ver_objetivos(caso_id: int, request: Request, db: Session = Depends(obtener_db),
                  usuario: Usuario = Depends(solo_operador)):
    caso = caso_operable(db, caso_id, usuario)
    orden = caso.ordenes[0] if caso.ordenes else None
    objetivos = sorted([d for d in (orden.dispositivos if orden else []) if d.estado == EstadoDispositivo.OBJETIVO],
                       key=lambda d: _orden_ip(d.identificador))
    filas = []
    for d in objetivos:
        datos = triage_service.leer_senales(d.senales) or {}
        escaneos = (db.query(EventoAuditoria)
                    .filter(EventoAuditoria.caso_id == caso.id, EventoAuditoria.dispositivo_id == d.id,
                            EventoAuditoria.tipo_evento == TipoEvento.ACCION_AUTORIZADA,
                            EventoAuditoria.descripcion.like("Herramienta 'nmap'%")).count())
        filas.append({"d": d, "tipo": datos.get("tipo", "—"), "hallazgos": d.hallazgos, "escaneos": escaneos})
    return mostrar(request, "objetivos.html", {
        "caso": caso, "filas": filas, "pendientes": len(_pendientes(caso)),
        "trabajo": request.app.state.trabajos.activo_del_caso(caso.id),
    }, usuario=usuario)


def _analizar(caso_id: int, disp_id: int, ip: str, username: str, interfaz, db, trabajo) -> None:
    trabajo.etapa = f"Escaneando puertos y servicios de {ip} (nmap)"
    res = tools_service.run_nmap(db, caso_id, disp_id, username, ip, profile="obj_default", interfaz=interfaz)
    db.commit()
    trabajo.resultado.update(ip=ip, estado_nmap=res.status, hash=res.evidence_hash, archivo=res.evidence_path,
                             salida=(res.output or res.stderr or "")[:30000], hallazgos=0)
    if res.status not in ("ok", "error"):
        return

    # ¿Es el mismo equipo que se decidió en el triage? nmap informa la MAC en la misma red.
    disp = db.get(Dispositivo, disp_id)
    mac = triage_service.mac_en_salida_nmap(res.output)
    if triage_service.mac_distinta(disp.mac, mac):
        anterior = disp.mac
        triage_service.registrar_cambio_de_mac(db, caso_id, disp, mac, username, "en el escaneo")
        db.commit()
        trabajo.resultado["aviso"] = (f"{ip} respondió con otra MAC ({anterior} -> {mac}): puede ser otro equipo. "
                                      "No se analizó. El equipo volvió a pendiente: decidí de nuevo en el triage.")
        return
    trabajo.etapa = "Verificando versiones en la NVD y analizando con el modelo local (puede tardar varios minutos)"
    try:
        hallazgos = analisis_ia_service.analizar_evidencia(db, caso_id, username, "nmap", res, disp_id,
                                                          confirmar_parcial=db.commit)
    except Exception as exc:   # el escaneo ya quedó firme: se muestra igual, con el aviso
        db.rollback()
        logger.exception("Falló el análisis de %s en el caso %s", ip, caso_id)
        trabajo.resultado["aviso"] = (f"El escaneo quedó registrado, pero el análisis falló: {exc}. "
                                      "Lo ya confirmado por la NVD quedó guardado; podés volver a intentarlo.")
        return
    trabajo.resultado["hallazgos"] = len(hallazgos)


@router.post("/casos/{caso_id}/objetivos/{disp_id}/analizar")
def analizar(caso_id: int, disp_id: int, request: Request, formulario=Depends(leer_formulario),
             db: Session = Depends(obtener_db), usuario: Usuario = Depends(solo_operador)):
    seguridad.verificar_csrf(request, formulario)
    caso = caso_operable(db, caso_id, usuario)
    volver = f"/casos/{caso.id}/objetivos"
    if _trabajo_en_curso(request, caso.id):
        return ir(volver)
    orden = caso.ordenes[0] if caso.ordenes else None
    disp = db.get(Dispositivo, disp_id)
    if disp is None or orden is None or disp.orden_id != orden.id:
        raise seguridad.NoEncontrado("Ese equipo no es de este caso.")

    # nmap sale por la interfaz de la red de trabajo (-e). Si ya no está conectada, no se
    # escanea: sin -e saldría por otra red, que puede usar el mismo rango (192.168.1.0/24).
    redes = _redes_de_trabajo(db, caso.id)
    nombre = redes[0].get("nombre") if redes else None
    interfaz = red_service.buscar(nombre) if nombre else None
    if interfaz is None or not interfaz.activa:
        seguridad.avisar(request, f"La red de trabajo ({nombre or 'sin elegir'}) no está conectada: no se escanea, "
                                  "porque nmap saldría por otra red. Volvé a conectarla o elegila de nuevo en "
                                  "Red de trabajo y triage.", "error")
        return ir(volver)
    if ipaddress.ip_address(disp.identificador) not in ipaddress.ip_network(interfaz.red, strict=False):
        seguridad.avisar(request, f"{disp.identificador} no está en la red que tiene ahora {interfaz.nombre} "
                                  f"({interfaz.red}): no se escanea. Elegí la red de nuevo en Red de trabajo y triage.",
                         "error")
        return ir(volver)

    autorizado, motivo = gating_service.evaluar_gating(db, caso.id, usuario, disp.identificador)
    db.commit()
    if not autorizado:
        seguridad.avisar(request, f"Acción bloqueada: {motivo}", "error")
        return ir(volver)

    return _lanzar(request, caso.id, usuario.id, f"Escaneo y análisis de {disp.identificador}",
                   partial(_analizar, caso.id, disp.id, disp.identificador, usuario.username, interfaz.nombre), volver)


# ── 3. Consola libre ────────────────────────────────────────────────
@router.post("/casos/{caso_id}/consola")
def consola(caso_id: int, request: Request, formulario=Depends(leer_formulario),
            db: Session = Depends(obtener_db), usuario: Usuario = Depends(solo_operador)):
    seguridad.verificar_csrf(request, formulario)
    caso = caso_operable(db, caso_id, usuario)
    if not seguridad.es_local(request):
        seguridad.avisar(request, "La consola libre abre una terminal en la notebook: usala desde la notebook.", "error")
        return ir(f"/casos/{caso.id}")
    try:
        request.app.state.abrir_terminal(caso.id, usuario.username, request.app.state.config.WEB_TERMINAL)
    except (RuntimeError, ValueError, OSError) as exc:
        seguridad.avisar(request, f"No se pudo abrir la consola: {exc}", "error")
    else:
        seguridad.avisar(request, "Se abrió la consola libre en una terminal de la notebook. "
                                  "Ingresá tu contraseña ahí; cada comando queda en la cadena.", "info")
    return ir(f"/casos/{caso.id}")


# ── Trabajos en segundo plano ───────────────────────────────────────
@router.get("/trabajos/{trabajo_id}")
def ver_trabajo(trabajo_id: str, request: Request, usuario: Usuario = Depends(solo_operador)):
    trabajo = request.app.state.trabajos.obtener(trabajo_id)
    if trabajo is None or trabajo.usuario_id != usuario.id:
        raise seguridad.NoEncontrado("Ese trabajo no existe (si la web se reinició, los trabajos en curso se perdieron; "
                                     "lo ya registrado está en la auditoría del caso).")
    return mostrar(request, "trabajo.html", {"trabajo": trabajo}, usuario=usuario)
