"""agregar el tipo de evento NVD_NO_DISPONIBLE

Revision ID: d5f7a9c1e3b5
Revises: c4e6a8b0d2f4
Create Date: 2026-12-03 20:30:00

Que la NVD no responda al verificar un producto se registraba como
HALLAZGO_IA_PROPUESTO, aunque no tiene nada que ver con el modelo. Ahora
tiene su propio tipo de evento.
"""
from typing import Sequence, Union

from alembic import op

revision: str = "d5f7a9c1e3b5"
down_revision: Union[str, Sequence[str], None] = "c4e6a8b0d2f4"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    # Mismo patrón que a1c3e5f7b9d2: el enum guarda el NOMBRE del miembro y
    # ADD VALUE va en un bloque autocommit.
    with op.get_context().autocommit_block():
        op.execute("ALTER TYPE tipoevento ADD VALUE IF NOT EXISTS 'NVD_NO_DISPONIBLE'")


def downgrade() -> None:
    pass
