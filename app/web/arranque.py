"""
Sharur SAIC - app/web/arranque.py

Comprobaciones antes de iniciar la web. Sin dependencias pesadas: se
importa antes que el logging (que ya escribe en LOG_DIR).

Las carpetas de datos (informes, evidencia, logs) las creaba la CLI, que
corría con sudo: quedan de root y la web, que corre con el usuario
normal, no puede escribir en ellas.

La base tiene que estar en la revisión de Alembic que espera el código:
si falta un `alembic upgrade head`, la web arrancaba igual y fallaba
después (por ejemplo, al cargar un caso: "IntegrityError").
"""
import os
from typing import Optional


def carpetas_sin_permiso(carpetas, acceso=os.access, maximo: int = 6) -> list[str]:
    """Rutas (carpetas o archivos) dentro de `carpetas` en las que este usuario no puede escribir."""
    malas: list[str] = []
    for carpeta in carpetas:
        if not carpeta or not os.path.exists(carpeta):
            continue   # se crea al usarla
        for raiz, _, archivos in os.walk(carpeta):
            for ruta in [raiz, *(os.path.join(raiz, a) for a in archivos)]:
                if not acceso(ruta, os.W_OK):
                    malas.append(ruta)
                    if len(malas) >= maximo:
                        return malas
    return malas


def comando_para_arreglar(carpetas) -> str:
    return 'sudo chown -R "$USER": ' + " ".join(c.rstrip("/").removeprefix("./") for c in carpetas if c)


def _scripts(raiz: str):
    from alembic.config import Config
    from alembic.script import ScriptDirectory
    config = Config(os.path.join(raiz, "alembic.ini"))
    config.set_main_option("script_location", os.path.join(raiz, "alembic"))
    return ScriptDirectory.from_config(config)


def revision_del_codigo(raiz: str) -> str:
    """La última migración que trae el código (alembic heads)."""
    return _scripts(raiz).get_current_head()


def revisiones_de_la_base(db) -> Optional[list[str]]:
    """Las revisiones en alembic_version, o None si la base no tiene esa tabla."""
    from sqlalchemy import text
    from sqlalchemy.exc import OperationalError, ProgrammingError
    try:
        return [r for (r,) in db.execute(text("SELECT version_num FROM alembic_version"))]
    except (ProgrammingError, OperationalError):   # sin la tabla (o sin conexión: lo avisa la consulta siguiente)
        try:
            db.rollback()
        except Exception:
            pass
        return None


def problema_de_migraciones(raiz: str, en_base: Optional[list[str]]) -> Optional[list[str]]:
    """None si la base está en la revisión del código; si no, las líneas del aviso."""
    esperada = revision_del_codigo(raiz)
    if en_base == [esperada]:
        return None
    if not en_base:
        return ["La base no tiene registro de migraciones (tabla alembic_version vacía o inexistente).",
                "Una base nueva se crea con:  python scripts/crear_esquema.py"]
    conocidas = {r.revision for r in _scripts(raiz).walk_revisions()}
    actual = ", ".join(en_base)
    if all(r in conocidas for r in en_base):
        return [f"La base está en la revisión {actual} y esta versión de Kestrel necesita {esperada}.",
                "Actualizala con:  source venv/bin/activate && alembic upgrade head"]
    return [f"La base está en la revisión {actual}, que este código no conoce (necesita {esperada}).",
            "La base es de una versión más nueva de Kestrel: actualizá el código con  git pull"]
