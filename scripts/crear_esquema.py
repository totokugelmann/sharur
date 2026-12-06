"""
Sharur SAIC - scripts/crear_esquema.py

Crea el esquema completo en una base VACÍA (instalación nueva): las
tablas desde los modelos, el trigger append-only de la auditoría y la
marca de Alembic en la última migración, para que los cambios futuros
se apliquen con `alembic upgrade head`.

Por qué no `alembic upgrade head` directamente: la migración inicial
(6d9659e09800) quedó vacía, así que en una base vacía la segunda
migración falla con "relation eventos_auditoria does not exist".

Uso (desde la raíz del repo, con el DATABASE_URL del .env):
    python scripts/crear_esquema.py

Si la base ya tiene tablas no toca nada: para actualizarla se usa
`alembic upgrade head`.
"""
import os
import sys

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, RAIZ)

import app.models  # noqa: E402,F401
from alembic import command  # noqa: E402
from alembic.config import Config  # noqa: E402
from sqlalchemy import inspect, text  # noqa: E402

from app.models.base import Base, engine  # noqa: E402


def main() -> int:
    existentes = set(inspect(engine).get_table_names())
    propias = set(Base.metadata.tables)
    if existentes & propias:
        version = None
        if "alembic_version" in existentes:
            with engine.connect() as c:
                version = c.execute(text("SELECT version_num FROM alembic_version")).scalar()
        print(f"[i] La base ya tiene el esquema de Kestrel ({len(existentes & propias)} tablas"
              f"{', revisión ' + version if version else ', sin versión de Alembic'}). No se modificó nada.")
        print("    Para actualizarla: alembic upgrade head")
        return 1

    Base.metadata.create_all(engine)
    cfg = Config(os.path.join(RAIZ, "alembic.ini"))
    cfg.set_main_option("script_location", os.path.join(RAIZ, "alembic"))
    command.stamp(cfg, "head")

    with engine.connect() as c:
        version = c.execute(text("SELECT version_num FROM alembic_version")).scalar()
        trigger = c.execute(text(
            "SELECT count(*) FROM pg_trigger WHERE tgname = 'trg_prevent_audit_modification'")).scalar() \
            if engine.dialect.name == "postgresql" else 0
    print(f"[+] Esquema creado: {len(propias)} tablas ({', '.join(sorted(propias))}).")
    print(f"[+] Auditoría append-only: {'activa (trigger)' if trigger else 'NO (no es PostgreSQL)'}.")
    print(f"[+] Alembic marcado en la revisión {version}.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
