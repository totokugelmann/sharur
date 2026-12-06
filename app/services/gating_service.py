"""
Sharur SAIC - app/services/gating_service.py
"""
from sqlalchemy.orm import Session
from app.core import reloj
from app.models.caso import Caso, EstadoCaso
from app.models.usuario import Usuario, RolUsuario, CasoOperador
from app.models.dispositivo import Dispositivo, EstadoDispositivo
from app.models.auditoria import TipoEvento
from app.services import auditoria_service


def evaluar_gating(db: Session, caso_id: int, usuario: Usuario, target_ip: str = None) -> tuple[bool, str]:
    # 1. Caso. Estos dos rechazos no van a la cadena: un caso inexistente no
    # la tiene, y la de un caso cerrado está sellada con su hash final.
    caso = db.get(Caso, caso_id, populate_existing=True)
    if not caso:
        return False, "El caso no existe."
    if caso.estado != EstadoCaso.ABIERTO:
        return False, "El caso ya se encuentra cerrado."

    # 2. Usuario
    if not usuario.activo:
        return _rechazar(db, caso_id, usuario, target_ip, "El usuario está dado de baja.")
    # La web y la consola ya filtran por rol; el gating lo exige igual (defensa en profundidad).
    if usuario.rol != RolUsuario.OPERADOR:
        return _rechazar(db, caso_id, usuario, target_ip, "Sólo el operador asignado puede operar el caso.")
    asignado = db.query(CasoOperador).filter_by(caso_id=caso_id, usuario_id=usuario.id).first()
    if not asignado:
        return _rechazar(db, caso_id, usuario, target_ip, "El operador no está asignado a este caso.")

    # 3. Orden Judicial (Fechas)
    orden = caso.ordenes[0] if caso.ordenes else None
    if not orden:
        return _rechazar(db, caso_id, usuario, target_ip, "El caso no tiene una orden judicial cargada.")

    hoy = reloj.hoy(db)   # fecha del servidor, no de la PC del operador
    if hoy < orden.vigente_desde:
        return _rechazar(db, caso_id, usuario, target_ip, f"La orden judicial no está vigente aún. Comienza el {orden.vigente_desde.strftime('%d/%m/%Y')}.")
    if hoy > orden.vigente_hasta:
        return _rechazar(db, caso_id, usuario, target_ip, f"La orden judicial ha expirado. Venció el {orden.vigente_hasta.strftime('%d/%m/%Y')}.")

    # 4. Dispositivo
    if target_ip:
        dispositivo = db.query(Dispositivo).filter_by(orden_id=orden.id, identificador=target_ip).first()
        if not dispositivo:
            return _rechazar(db, caso_id, usuario, target_ip, f"El objetivo '{target_ip}' no fue detectado en la red o no está en la orden.")
            
        if dispositivo.estado != EstadoDispositivo.OBJETIVO:
            return _rechazar(db, caso_id, usuario, target_ip, f"El dispositivo '{target_ip}' está en estado {dispositivo.estado.value.upper()} y no puede ser intervenido.")

        # Gating APROBADO
        auditoria_service.registrar_evento(
            db, caso_id=caso_id, tipo_evento=TipoEvento.ACCION_AUTORIZADA,
            descripcion=f"Gating APROBADO: Operador {usuario.username} autorizado para {target_ip}.",
            actor_username=usuario.username, dispositivo_id=dispositivo.id, detalle={"target": target_ip}
        )
    return True, ""


def _rechazar(db: Session, caso_id: int, usuario: Usuario, target_ip: str, motivo: str) -> tuple[bool, str]:
    auditoria_service.registrar_evento(
        db, caso_id=caso_id, tipo_evento=TipoEvento.ACCION_RECHAZADA_GATING,
        descripcion=f"Gating RECHAZADO: {motivo}",
        actor_username=usuario.username, detalle={"target": target_ip, "motivo": motivo}
    )
    return False, motivo
