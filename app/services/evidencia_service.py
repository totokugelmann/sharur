"""
Sharur SAIC - app/services/evidencia_service.py

Archivos de evidencia cruda. La salida de cada herramienta (arp-scan,
nmap) y de cada comando de la consola libre se guarda tal cual en
evidence_storage/caso_N/. El archivo contiene exactamente el texto cuyo
SHA-256 queda en la cadena de auditoría, así que se puede comprobar con:

    sha256sum evidence_storage/caso_N/<archivo>

Los datos del comando (quién, cuándo, qué objetivo) están en el evento de
la cadena que nombra el archivo. Como el hash de cada archivo está en un
evento, el hash final del caso también los cubre.

verificar_archivos() recalcula el hash de cada archivo y lo compara con el
de la cadena: lo usan la página de verificación y el informe.
"""
import hashlib
import json
import os
import re
import secrets
from dataclasses import dataclass
from datetime import datetime
from typing import Optional

from app.core import reloj
from app.core.config import get_settings
from app.core.logging import logger
from app.core.security import sha256_of_text
from app.models.auditoria import EventoAuditoria

INTEGRO = "íntegro"
ALTERADO = "alterado"
FALTA = "falta el archivo"
NO_SE_GUARDO = "no se pudo guardar"
NO_SE_GUARDABA = "sin archivo (versión anterior)"
ILEGIBLE = "no se pudo leer"
PROBLEMAS = (ALTERADO, FALTA, ILEGIBLE)

# Antes del 03/12 la consola guardaba un encabezado y después la salida (el hash era sólo de la salida).
_SALIDA_FORMATO_ANTERIOR = "--- SALIDA UNIFICADA (STDOUT/STDERR) ---\n"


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


@dataclass
class ArchivoEvidencia:
    secuencia: int
    descripcion: str
    archivo: Optional[str]
    hash_registrado: str
    estado: str
    detalle: str = ""

    @property
    def nombre(self) -> str:
        return os.path.basename(self.archivo) if self.archivo else "-"


def _hash_formato_anterior(contenido: bytes) -> Optional[str]:
    try:
        texto = contenido.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if not texto.startswith("=== REGISTRO DE CONSOLA SHARUR ===") or _SALIDA_FORMATO_ANTERIOR not in texto:
        return None
    salida = texto.split(_SALIDA_FORMATO_ANTERIOR, 1)[1]
    return sha256_of_text(salida[:-1] if salida.endswith("\n") else salida)


def _estado(archivo: Optional[str], hash_registrado: str, guardaba: bool, error: str) -> tuple[str, str]:
    if not guardaba:
        return NO_SE_GUARDABA, "La versión anterior guardaba sólo el hash de la salida de las herramientas."
    if not archivo:
        return NO_SE_GUARDO, error
    try:
        with open(archivo, "rb") as fh:
            contenido = fh.read()
    except FileNotFoundError:
        return FALTA, ""
    except OSError as exc:
        return ILEGIBLE, str(exc)
    if hashlib.sha256(contenido).hexdigest() == hash_registrado:
        return INTEGRO, ""
    if _hash_formato_anterior(contenido) == hash_registrado:
        return INTEGRO, "Formato anterior: encabezado y después la salida; el hash es de la salida."
    return ALTERADO, "El SHA-256 del archivo no coincide con el de la cadena."


def verificar_archivos(db, caso_id: int) -> list[ArchivoEvidencia]:
    """Cada salida registrada (herramientas y consola) contra el hash que quedó en la cadena."""
    resultado = []
    eventos = (db.query(EventoAuditoria).filter(EventoAuditoria.caso_id == caso_id)
               .order_by(EventoAuditoria.secuencia).all())
    for e in eventos:
        try:
            d = json.loads(e.detalle_json or "{}")
        except ValueError:
            continue
        if not isinstance(d, dict) or not d.get("evidencia_hash") or "status" not in d:
            continue
        archivo = d.get("ruta_evidencia")
        estado, detalle = _estado(archivo, d["evidencia_hash"], "ruta_evidencia" in d, d.get("error_evidencia", ""))
        resultado.append(ArchivoEvidencia(e.secuencia, e.descripcion, archivo, d["evidencia_hash"], estado, detalle))
    return resultado
