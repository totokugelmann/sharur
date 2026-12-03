"""
Sharur SAIC - app/core/security.py

Utilidades criptograficas:
- SHA-256 de texto y de archivos (integridad de la evidencia y de la cadena);
- bcrypt para las contraseñas de los usuarios (ingreso a la web y a la consola).

NO decide alcance de intervencion (eso es gating_service).
"""

import hashlib


def sha256_of_text(text: str) -> str:
    """Hash SHA-256 de un string UTF-8. Usado para firmar entradas de auditoría."""
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def sha256_of_file(path: str, chunk_size: int = 65536) -> str:
    """Hash SHA-256 de un archivo, leído en bloques para no cargar todo en memoria."""
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(chunk_size), b""):
            digest.update(chunk)
    return digest.hexdigest()

import bcrypt  # noqa: E402

# bcrypt sólo usa los primeros 72 bytes, y bcrypt 5 rechaza una contraseña más larga.
CLAVE_MAXIMA_BYTES = 72


def clave_demasiado_larga(password: str) -> bool:
    return len(password.encode("utf-8")) > CLAVE_MAXIMA_BYTES


def hash_password(password: str) -> str:
    if clave_demasiado_larga(password):
        raise ValueError(f"La contraseña puede tener hasta {CLAVE_MAXIMA_BYTES} bytes.")
    return bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt()).decode("utf-8")


def verify_password(plain_password: str, hashed_password: str) -> bool:
    try:
        return bcrypt.checkpw(plain_password.encode("utf-8"), hashed_password.encode("utf-8"))
    except ValueError:
        return False
