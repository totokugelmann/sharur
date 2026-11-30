from datetime import datetime
from sqlalchemy.orm import Session
from app.models.orden import Orden, EstadoOrden
from app.models.dispositivo import Dispositivo
from app.models.usuario import CasoOperador
from app.models.auditoria import TipoEvento
from app.services import auditoria_service


def crear_orden(db: Session, caso_id: int, datos: dict) -> Orden:
    if not datos.get("fundamento"):
        raise ValueError("La orden debe incluir un fundamento legal.")
    if not datos.get("alcance"):
        raise ValueError("La orden debe especificar el alcance descriptivo.")

    orden = Orden(
        caso_id=caso_id, 
        numero_orden=datos["numero_orden"], 
        juez_firmante=datos["juez_firmante"],
        alcance=datos["alcance"], 
        imputado_identificacion=datos.get("imputado_identificacion", "No especificado"),
        fundamento=datos["fundamento"],
        vigente_desde=datetime.strptime(datos["vigente_desde"], "%Y-%m-%d").date(),
        vigente_hasta=datetime.strptime(datos["vigente_hasta"], "%Y-%m-%d").date(),
    )
    db.add(orden)
    db.commit()
    db.refresh(orden)
    return orden


def asignar_operador(db: Session, caso_id: int, usuario_id: int, asignado_por: str) -> CasoOperador:
    asignacion_existente = db.query(CasoOperador).filter_by(caso_id=caso_id).first()
    if asignacion_existente:
        raise ValueError("Este caso ya tiene un operador asignado. No se permite reasignar.")
    
    nueva_asignacion = CasoOperador(
        caso_id=caso_id, usuario_id=usuario_id, asignado_por=asignado_por
    )
    db.add(nueva_asignacion)
    db.commit()
    db.refresh(nueva_asignacion)
    return nueva_asignacion
