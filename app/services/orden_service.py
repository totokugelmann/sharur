from datetime import datetime, timedelta
from sqlalchemy.orm import Session
from app.models.orden import Orden, EstadoOrden
from app.models.dispositivo import Dispositivo
from app.models.usuario import CasoOperador
from app.models.auditoria import TipoEvento
from app.services import auditoria_service


def crear_orden(db: Session, caso_id: int, datos: dict, dias_vigencia: int = 30) -> Orden:
    # Validar que haya un fundamento
    if not datos.get("fundamento"):
        raise ValueError("La orden debe incluir un fundamento legal.")
    
    if not datos.get("alcance"):
        raise ValueError("La orden debe especificar el alcance descriptivo (domicilio, persona o servicio).")

    orden = Orden(
        caso_id=caso_id,
        numero_orden=datos["numero_orden"],
        juez_firmante=datos["juez_firmante"],
        alcance=datos["alcance"],
        imputado_identificacion=datos.get("imputado_identificacion", "No especificado"),
        fundamento=datos["fundamento"],
        vigente_desde=datetime.utcnow(),
        vigente_hasta=datetime.utcnow() + timedelta(days=dias_vigencia)
    )
    db.add(orden)
    db.commit()
    db.refresh(orden)
    return orden


def asignar_operador(db: Session, caso_id: int, usuario_id: int, asignado_por: str) -> CasoOperador:
    asignacion_existente = db.query(CasoOperador).filter_by(caso_id=caso_id).first()
    
    if asignacion_existente:
        if asignacion_existente.usuario_id == usuario_id:
            raise ValueError("Este operador ya está asignado a este caso.")
        else:
            anterior_id = asignacion_existente.usuario_id
            db.delete(asignacion_existente)
            db.commit()
            
            auditoria_service.registrar_evento(
                db, caso_id=caso_id, tipo_evento=TipoEvento.ACCION_AUTORIZADA,
                descripcion=f"Operador reasignado. Antes ID: {anterior_id}, Ahora ID: {usuario_id}.",
                actor_username=asignado_por, detalle={"nuevo_operador_id": usuario_id}
            )
    
    nueva_asignacion = CasoOperador(
        caso_id=caso_id, 
        usuario_id=usuario_id, 
        asignado_por=asignado_por
    )
    db.add(nueva_asignacion)
    db.commit()
    db.refresh(nueva_asignacion)
    return nueva_asignacion
