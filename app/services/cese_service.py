from sqlalchemy.orm import Session
from app.models.dispositivo import Dispositivo
from app.models.auditoria import TipoEvento
from app.services import auditoria_service

def ejecutar_cese(db: Session, dispositivo: Dispositivo, ejecutado_por: str, actor_username: str, notas: str = None):
    """Registra el cese de la intervención sobre un dispositivo."""
    dispositivo.estado = "objetivo_cumplido"
    auditoria_service.registrar_evento(
        db, caso_id=dispositivo.orden.caso_id, tipo_evento=TipoEvento.CESE_EJECUTADO,
        descripcion=f"Cese ejecutado en dispositivo {dispositivo.identificador}.",
        actor_username=actor_username, detalle={"notas": notas}
    )
    return True
