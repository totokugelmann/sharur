"""
Sharur SAIC - app/core/logging.py

Configuracion de logging seguro.

Principios:
- Nunca loguear tokens, passwords, ni contenido crudo de evidencia
  (la evidencia tiene su propio circuito de auditoria en
  services/auditoria_service.py, con hash encadenado).
- Los logs de aplicacion son para operacion/debug, no para cadena
  de custodia. No reemplazan la auditoria forense.
- Rotacion diaria, retencion configurable.
"""

import logging
import os
import re
from logging.handlers import TimedRotatingFileHandler

from app.core.config import get_settings

settings = get_settings()

# Se ocultan los VALORES sensibles, no el mensaje entero: antes, un error de
# PostgreSQL como "password authentication failed" quedaba como [REDACTED]
# y no se sabía qué había pasado.
_PATRONES_SENSIBLES = [
    # Authorization: Bearer <token> / Basic <credenciales>
    (re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]+"), r"\1 [REDACTED]"),
    # password=..., token: ..., 'secret': '...', "apiKey": "..."
    (re.compile(r"(?i)\b(password|passwd|token|secret|authorization|access_token|api_?key)"
                r"(['\"]?\s*[=:]\s*)(\"[^\"]*\"|'[^']*'|[^\s,;}&]+)"), r"\1\2[REDACTED]"),
    # postgresql://usuario:clave@servidor
    (re.compile(r"(://[^:/\s@]+:)[^@\s/]+@"), r"\1[REDACTED]@"),
]


def redactar(texto: str) -> str:
    for patron, reemplazo in _PATRONES_SENSIBLES:
        texto = patron.sub(reemplazo, texto)
    return texto


class RedactSensitiveFilter(logging.Filter):
    """Oculta los valores sensibles (contraseñas, tokens, credenciales en URLs) del mensaje formateado."""

    def filter(self, record: logging.LogRecord) -> bool:
        msg = record.getMessage()
        limpio = redactar(msg)
        if limpio != msg:
            record.msg = limpio
            record.args = ()
        return True


def configure_logging() -> logging.Logger:
    os.makedirs(settings.LOG_DIR, exist_ok=True)

    logger = logging.getLogger("sharur_saic")
    logger.setLevel(settings.LOG_LEVEL)

    if logger.handlers:
        return logger  # ya configurado (evita duplicar handlers en reload)

    formatter = logging.Formatter(
        fmt="%(asctime)s | %(levelname)s | %(name)s | %(message)s",
        datefmt="%Y-%m-%dT%H:%M:%S%z",
    )

    file_handler = TimedRotatingFileHandler(
        filename=os.path.join(settings.LOG_DIR, "sharur_saic.log"),
        when="midnight",
        backupCount=90,
        encoding="utf-8",
    )
    file_handler.setFormatter(formatter)
    file_handler.addFilter(RedactSensitiveFilter())

    console_handler = logging.StreamHandler()
    console_handler.setFormatter(formatter)
    console_handler.addFilter(RedactSensitiveFilter())

    logger.addHandler(file_handler)
    logger.addHandler(console_handler)

    return logger


logger = configure_logging()
