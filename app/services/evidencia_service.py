"""
Sharur SAIC - app/services/evidencia_service.py

Archivos de evidencia cruda. La salida de cada herramienta (arp-scan,
nmap) y de cada comando de la consola libre se guarda tal cual en
evidence_storage/caso_N/. El archivo contiene exactamente el texto cuyo
SHA-256 queda en la cadena de auditoría, así que se puede comprobar con:

    sha256sum evidence_storage/caso_N/<archivo>

Los datos del comando (quién, cuándo, qué objetivo) están en el evento de
la cadena que nombra el archivo.
"""
import os
import re
import secrets
from datetime import datetime
from typing import Optional

from app.core import reloj
from app.core.config import get_settings
from app.core.logging import logger
from app.core.security import sha256_of_text


def carpeta_del_caso(caso_id: int) -> str:
    return os.path.join(get_settings().EVIDENCE_STORAGE_DIR, f"caso_{int(caso_id)}")


def nombre_seguro(texto: str) -> str:
    """'/usr/bin/nmap' -> 'nmap': sólo el nombre, sin caracteres que no sirven en un archivo."""
    return re.sub(r"[^A-Za-z0-9._-]", "_", os.path.basename(texto or "")) or "salida"


def guardar(db, caso_id: int, origen: str, contenido: str) -> tuple[Optional[str], str, Optional[str]]:
    """
    Guarda `contenido` en la carpeta del caso. Devuelve (ruta, sha256, error):
    si no se pudo escribir, ruta es None y error dice por qué (el evento de
    la cadena se registra igual, con el hash y el error).
    """
    hash_contenido = sha256_of_text(contenido)
    marca = (reloj.ahora_local(db) if db is not None else datetime.now()).strftime("%Y%m%d_%H%M%S")
    nombre = f"{nombre_seguro(origen)}_{marca}_{secrets.token_hex(3)}.txt"
    ruta = os.path.join(carpeta_del_caso(caso_id), nombre)
    try:
        os.makedirs(os.path.dirname(ruta), exist_ok=True)
        with open(ruta, "x", encoding="utf-8", newline="") as fh:
            fh.write(contenido)
    except OSError as exc:
        logger.warning("No se pudo guardar la evidencia del caso %s (%s): %s", caso_id, origen, exc)
        return None, hash_contenido, str(exc)
    return ruta, hash_contenido, None
