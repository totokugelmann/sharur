"""
Sharur SAIC - app/core/utils.py

Utilidades generales compartidas entre servicios.
"""

from datetime import datetime, timezone


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def ensure_aware_utc(value: datetime) -> datetime:
    """
    Normaliza un datetime a timezone-aware UTC.

    Algunos backends/drivers (notablemente SQLite) pueden devolver
    datetimes "naive" (sin tzinfo) al recargar una fila desde la
    base, incluso si la columna se declaro como DateTime(timezone=True)
    y el valor original si tenia tzinfo. Comparar un datetime naive
    contra uno aware lanza TypeError, y en el peor caso (silenciosa
    asuncion de horario local) podria introducir errores de calculo
    en las ventanas temporales que gating_service usa para autorizar
    o rechazar una accion -- algo inaceptable en este modulo.

    Esta funcion se debe usar antes de cualquier comparacion de
    datetimes que involucre valores potencialmente recargados desde
    la base de datos.
    """
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)
