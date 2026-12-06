"""
Sharur SAIC - app/services/caso_service.py
"""
import json
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.security import sha256_of_text
from app.core import reloj
from app.core.utils import ensure_aware_utc
from app.models.auditoria import EventoAuditoria, TipoEvento
from app.models.caso import Caso, EstadoCaso
from app.services import auditoria_service


def crear_caso(db: Session, datos: dict, creado_por: str) -> Caso:
    caso = Caso(**datos, estado=EstadoCaso.ABIERTO, creado_por=creado_por)
    db.add(caso)
    try:
        db.flush()
    except IntegrityError as e:
        db.rollback()
        error_msg = str(e.orig)
        # PostgreSQL nombra el índice (ix_casos_numero_causa) y la clave; SQLite, la columna (casos.numero_causa).
        if "numero_causa" in error_msg:
            raise ValueError(f"Ya existe un caso con el expediente '{datos.get('numero_causa')}'.")
        elif "numero_oficio" in error_msg:
            raise ValueError(f"Ya existe un caso con el oficio '{datos.get('numero_oficio')}'.")
        else:
            raise ValueError("Error de integridad en la base de datos al crear el caso.")

    auditoria_service.registrar_evento(
        db, caso_id=caso.id, tipo_evento=TipoEvento.CASO_CREADO,
        descripcion=f"Caso '{caso.numero_causa}' creado.",
        actor_username=creado_por, detalle={"caratula": caso.caratula},
    )
    return caso


def _generar_reporte_final_hash(db: Session, caso: Caso) -> str:
    eventos = (
        db.query(EventoAuditoria)
        .filter(EventoAuditoria.caso_id == caso.id)
        .order_by(EventoAuditoria.secuencia.asc())
        .all()
    )
    # Siempre en UTC: PostgreSQL devuelve cerrado_en en la zona horaria de la sesión
    # (p. ej. -03:00 en un servidor en hora argentina) y el hash dejaba de recomputarse.
    # Los hashes ya guardados se calcularon con +00:00, así que siguen coincidiendo.
    fecha_cierre_exacta = ensure_aware_utc(caso.cerrado_en or reloj.ahora_utc(db)).isoformat()
    resumen = {
        "caso_id": caso.id,
        "numero_causa": caso.numero_causa,
        "numero_oficio": caso.numero_oficio,
        "total_eventos": len(eventos),
        "ultimo_hash_evento": eventos[-1].hash_evento if eventos else None,
        "cerrado_en": fecha_cierre_exacta,
    }
    return sha256_of_text(json.dumps(resumen, sort_keys=True))


def recalcular_hash_final(db: Session, caso: Caso) -> str:
    """Vuelve a calcular el hash final con lo que hay hoy en la base (para verificarlo, RF-09)."""
    return _generar_reporte_final_hash(db, caso)


def cerrar_caso(db: Session, caso: Caso, motivo_cierre: str, cerrado_por: str) -> Caso:
    # El estado se comprueba con la fila bloqueada: dos cierres simultáneos
    # (doble envío del formulario) no pueden pasar los dos.
    if caso.estado != EstadoCaso.ABIERTO or auditoria_service.bloquear_caso(db, caso.id) != EstadoCaso.ABIERTO:
        raise ValueError("El caso ya se encuentra cerrado y no puede volver a cerrarse.")

    caso.motivo_cierre = motivo_cierre
    caso.cerrado_por = cerrado_por
    caso.cerrado_en = reloj.ahora_utc(db)
    caso.estado = EstadoCaso.CERRADO_MANUAL

    auditoria_service.registrar_evento(
        db, caso_id=caso.id, tipo_evento=TipoEvento.CASO_CERRADO_MANUAL,
        descripcion=f"Caso cerrado manualmente: {motivo_cierre}",
        actor_username=cerrado_por, detalle={"motivo": motivo_cierre},
    )

    caso.hash_reporte_final = _generar_reporte_final_hash(db, caso)
    db.flush()
    return caso
