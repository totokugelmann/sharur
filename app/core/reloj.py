"""
Sharur SAIC - app/core/reloj.py

Hora oficial del sistema: la del servidor de base de datos.

Con el servidor institucional, cada PC (secretario, operador,
administrador) se conecta a la misma base y tiene su propio reloj. Si
la hora de los eventos o el "hoy" del gating salieran de la PC que
escribe, una PC con la fecha corrida podría registrar eventos con horas
imposibles u operar fuera de la vigencia de la orden. Por eso la hora
se toma siempre del servidor PostgreSQL: un solo reloj, sincronizado
por NTP. En SQLite (pruebas) se usa el reloj local.
"""
from datetime import date, datetime, timezone

from sqlalchemy import text
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.utils import utc_now


def _es_postgres(db: Session) -> bool:
    return db.get_bind().dialect.name == "postgresql"


def ahora_utc(db: Session) -> datetime:
    """Momento actual según el servidor, en UTC (clock_timestamp: la hora real, no la del inicio de la transacción)."""
    if _es_postgres(db):
        return db.execute(text("SELECT clock_timestamp()")).scalar_one().astimezone(timezone.utc)
    return utc_now()


def ahora_local(db: Session) -> datetime:
    """Momento actual según el servidor, en la hora del juzgado (sin zona; para nombres de archivo y pantallas)."""
    if _es_postgres(db):
        return db.execute(text("SELECT clock_timestamp() AT TIME ZONE :zona"),
                          {"zona": get_settings().ZONA_HORARIA}).scalar_one()
    return datetime.now()


def hoy(db: Session) -> date:
    """
    Fecha de hoy en la zona horaria del juzgado (ZONA_HORARIA), según el
    reloj del servidor. La conversión la hace PostgreSQL, así que no
    depende de la zona horaria de la PC ni de la del servidor.
    """
    if _es_postgres(db):
        return db.execute(text("SELECT (clock_timestamp() AT TIME ZONE :zona)::date"),
                          {"zona": get_settings().ZONA_HORARIA}).scalar_one()
    return date.today()
