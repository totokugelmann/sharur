"""
Sharur SAIC - app/services/auditoria_service.py

Registro de eventos de auditoria con hash encadenado, y
verificacion de integridad de la cadena.

Cada evento incluye:
- su numero de secuencia dentro del caso
- el hash del evento inmediatamente anterior (o None si es el primero)
- su propio hash, calculado sobre (secuencia + tipo + actor +
  descripcion + detalle + timestamp + hash_evento_anterior)

Esto crea una cadena tipo blockchain simplificada: alterar
cualquier campo de un evento pasado cambia su hash, lo cual
invalida el hash_evento_anterior de todos los eventos
posteriores. verificar_cadena() recorre toda la cadena y detecta
el primer punto de ruptura, si existe.
"""

import hashlib
import json
from typing import Any, Dict, Optional

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core import reloj
from app.models.auditoria import EventoAuditoria, TipoEvento
from app.models.caso import Caso, EstadoCaso

# El evento que cierra el caso es el último que admite su cadena.
_EVENTOS_DE_CIERRE = {TipoEvento.CASO_CERRADO_MANUAL, TipoEvento.CASO_CERRADO_AUTOMATICO}


class CasoCerrado(ValueError):
    """El caso está cerrado: su cadena quedó sellada con el hash final y no admite más eventos."""

    def __init__(self, caso_id: int):
        super().__init__(f"El caso {caso_id} está cerrado y sellado con su hash final: no admite más eventos.")
        self.caso_id = caso_id


def bloquear_caso(db: Session, caso_id: int) -> EstadoCaso:
    """
    Bloquea la fila del caso hasta el commit (SELECT ... FOR UPDATE) y
    devuelve su estado confirmado. Quien llegue después espera y lee el
    estado que dejó el primero.
    """
    estado = db.execute(select(Caso.estado).where(Caso.id == caso_id).with_for_update()).scalar_one_or_none()
    if estado is None:
        raise ValueError(f"El caso {caso_id} no existe.")
    return estado


def _calcular_hash_evento(
    secuencia: int,
    tipo_evento: str,
    actor_username: Optional[str],
    descripcion: str,
    detalle_json: Optional[str],
    timestamp_iso: str,
    hash_evento_anterior: Optional[str],
) -> str:
    payload = json.dumps(
        {
            "secuencia": secuencia,
            "tipo_evento": tipo_evento,
            "actor_username": actor_username,
            "descripcion": descripcion,
            "detalle_json": detalle_json,
            "timestamp": timestamp_iso,
            "hash_evento_anterior": hash_evento_anterior,
        },
        sort_keys=True,
        ensure_ascii=False,
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def registrar_evento(
    db: Session,
    caso_id: int,
    tipo_evento: TipoEvento,
    descripcion: str,
    actor_username: Optional[str] = None,
    dispositivo_id: Optional[int] = None,
    detalle: Optional[Dict[str, Any]] = None,
) -> EventoAuditoria:
    """
    Registra un nuevo evento de auditoria, encadenandolo al
    ultimo evento existente para el caso.

    Debe llamarse dentro de la misma transaccion que la accion que
    se esta auditando cuando sea posible, para evitar huecos entre
    "la accion ocurrio" y "quedo registrada".

    Concurrencia: antes de leer el ultimo evento se bloquea la fila del
    caso (SELECT ... FOR UPDATE) hasta el commit. Dos escritores del
    mismo caso (otra PC, otro hilo) se ponen en fila: el segundo espera,
    lee el evento que el primero acaba de confirmar y encadena detras.
    Sin el bloqueo, los dos tomaban la misma secuencia y el UNIQUE
    (caso_id, secuencia) rechazaba al segundo, perdiendo su accion.
    La hora es la del servidor de base de datos (app/core/reloj.py).

    Caso cerrado: el hash final cubre la cantidad de eventos y el último
    hash, así que un evento posterior lo invalidaría. Con el caso cerrado
    sólo se acepta el propio evento de cierre; cualquier otro levanta
    CasoCerrado (el estado se lee con la fila bloqueada).
    """
    estado = bloquear_caso(db, caso_id)
    if estado != EstadoCaso.ABIERTO and tipo_evento not in _EVENTOS_DE_CIERRE:
        raise CasoCerrado(caso_id)

    ultimo_evento = (
        db.query(EventoAuditoria)
        .filter(EventoAuditoria.caso_id == caso_id)
        .order_by(EventoAuditoria.secuencia.desc())
        .first()
    )

    siguiente_secuencia = (ultimo_evento.secuencia + 1) if ultimo_evento else 1
    hash_anterior = ultimo_evento.hash_evento if ultimo_evento else None

    timestamp = reloj.ahora_utc(db)
    timestamp_iso = timestamp.isoformat()
    detalle_json = json.dumps(detalle, sort_keys=True, ensure_ascii=False) if detalle else None

    hash_evento = _calcular_hash_evento(
        secuencia=siguiente_secuencia,
        tipo_evento=tipo_evento.value,
        actor_username=actor_username,
        descripcion=descripcion,
        detalle_json=detalle_json,
        timestamp_iso=timestamp_iso,
        hash_evento_anterior=hash_anterior,
    )

    evento = EventoAuditoria(
        caso_id=caso_id,
        dispositivo_id=dispositivo_id,
        secuencia=siguiente_secuencia,
        tipo_evento=tipo_evento,
        actor_username=actor_username,
        descripcion=descripcion,
        detalle_json=detalle_json,
        timestamp=timestamp,
        timestamp_iso=timestamp_iso,
        hash_evento_anterior=hash_anterior,
        hash_evento=hash_evento,
    )

    db.add(evento)
    db.flush()  # asegura evento.id disponible sin cerrar la transaccion
    return evento


def verificar_cadena(db: Session, caso_id: int) -> Dict[str, Any]:
    """
    Recorre todos los eventos de un caso en orden de secuencia y
    recalcula cada hash para detectar alteraciones.

    Retorna un dict con:
    - integra: bool
    - total_eventos: int
    - primer_evento_alterado: Optional[int] (numero de secuencia)
    - detalle: str
    """
    eventos = (
        db.query(EventoAuditoria)
        .filter(EventoAuditoria.caso_id == caso_id)
        .order_by(EventoAuditoria.secuencia.asc())
        .all()
    )

    hash_anterior_esperado = None

    for evento in eventos:
        if evento.hash_evento_anterior != hash_anterior_esperado:
            return {
                "integra": False,
                "total_eventos": len(eventos),
                "primer_evento_alterado": evento.secuencia,
                "detalle": (
                    f"Rotura de cadena en secuencia {evento.secuencia}: "
                    f"hash_evento_anterior no coincide con el hash del evento previo."
                ),
            }

        hash_recalculado = _calcular_hash_evento(
            secuencia=evento.secuencia,
            tipo_evento=evento.tipo_evento.value if hasattr(evento.tipo_evento, "value") else evento.tipo_evento,
            actor_username=evento.actor_username,
            descripcion=evento.descripcion,
            detalle_json=evento.detalle_json,
            timestamp_iso=evento.timestamp_iso,
            hash_evento_anterior=evento.hash_evento_anterior,
        )

        if hash_recalculado != evento.hash_evento:
            return {
                "integra": False,
                "total_eventos": len(eventos),
                "primer_evento_alterado": evento.secuencia,
                "detalle": (
                    f"Hash recalculado no coincide con el hash almacenado en "
                    f"secuencia {evento.secuencia}: el contenido del evento fue alterado."
                ),
            }

        hash_anterior_esperado = evento.hash_evento

    return {
        "integra": True,
        "total_eventos": len(eventos),
        "primer_evento_alterado": None,
        "detalle": "Cadena de auditoria integra: ningun evento fue alterado.",
    }
