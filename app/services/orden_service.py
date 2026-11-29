from datetime import datetime, timedelta
from sqlalchemy.orm import Session
from app.models.orden import Orden, EstadoOrden
from app.models.dispositivo import Dispositivo

def crear_orden(db: Session, caso_id: int, numero_orden: str, juez: str, dias_vigencia: int = 30) -> Orden:
    orden = Orden(
        caso_id=caso_id,
        numero_orden=numero_orden,
        juez_firmante=juez,
        vigente_desde=datetime.utcnow(),
        vigente_hasta=datetime.utcnow() + timedelta(days=dias_vigencia)
    )
    db.add(orden)
    db.commit()
    db.refresh(orden)
    return orden

def agregar_dispositivo(db: Session, orden_id: int, ip_objetivo: str) -> Dispositivo:
    disp = Dispositivo(orden_id=orden_id, identificador=ip_objetivo)
    db.add(disp)
    db.commit()
    db.refresh(disp)
    return disp

def obtener_orden_por_caso(db: Session, caso_id: int) -> Orden | None:
    return db.query(Orden).filter(Orden.caso_id == caso_id).first()
