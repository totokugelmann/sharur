"""
Sharur SAIC - app/services/gating_service.py

Motor de validación de alcance (Gating). 
Valida que el operador esté asignado al caso y que el caso esté activo
antes de permitir cualquier acción.
"""

from datetime import datetime, timezone
from sqlalchemy.orm import Session
from app.models.caso import Caso, EstadoCaso
from app.models.usuario import Usuario, RolUsuario, CasoOperador
from app.models.auditoria import TipoEvento
from app.services import auditoria_service


def evaluar_gating(db: Session, caso_id: int, usuario: Usuario, target_ip: str = None) -> tuple[bool, str]:
    """
    Valida si el operador puede interactuar con el caso (y opcionalmente con un target).
    Retorna (True, "") si está permitido, o (False, "motivo") si se rechaza.
    """
    
    # 1. Validar que el caso exista y esté abierto
    caso = db.query(Caso).filter_by(id=caso_id).first()
    if not caso:
        return _rechazar(db, caso_id, usuario, target_ip, "El caso no existe.")
    if caso.estado != EstadoCaso.ABIERTO:
        return _rechazar(db, caso_id, usuario, target_ip, "El caso ya se encuentra cerrado.")

    # 2. ¿El usuario está activo?
    if not usuario.activo:
        return _rechazar(db, caso_id, usuario, target_ip, "El usuario está dado de baja.")

    # 3. ¿El usuario es operador y está asignado a este caso?
    if usuario.rol == RolUsuario.OPERADOR:
        asignado = db.query(CasoOperador).filter_by(caso_id=caso_id, usuario_id=usuario.id).first()
        if not asignado:
            return _rechazar(db, caso_id, usuario, target_ip, "El operador no está asignado a este caso.")
            
    # 4. Validación de IP (Pendiente para la Fase 2: Triage)
    # Por ahora, si el rol es operador o secretario, y el caso está abierto, está autorizado.
    # En la próxima fase agregaremos la validación de que el target_ip esté en la tabla Dispositivo.

    # Si pasó todo, autorizamos
    if target_ip:
        auditoria_service.registrar_evento(
            db, caso_id=caso_id, tipo_evento=TipoEvento.ACCION_AUTORIZADA,
            descripcion=f"Gating APROBADO: Operador {usuario.username} autorizado para {target_ip}.",
            actor_username=usuario.username, detalle={"target": target_ip}
        )
    return True, ""


def _rechazar(db: Session, caso_id: int, usuario: Usuario, target_ip: str, motivo: str) -> tuple[bool, str]:
    """Auxiliar para auditar el rechazo y retornar False."""
    auditoria_service.registrar_evento(
        db, caso_id=caso_id, tipo_evento=TipoEvento.ACCION_RECHAZADA_GATING,
        descripcion=f"Gating RECHAZADO: {motivo}",
        actor_username=usuario.username, detalle={"target": target_ip, "motivo": motivo}
    )
    return False, motivo
