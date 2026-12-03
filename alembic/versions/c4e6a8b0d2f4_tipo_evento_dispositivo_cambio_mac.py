"""agregar el tipo de evento DISPOSITIVO_CAMBIO_MAC

Revision ID: c4e6a8b0d2f4
Revises: b2d4f6a8c0e1
Create Date: 2026-12-03 20:00:00

Una IP ya registrada que responde con otra MAC (en una nueva detección o
en el escaneo) vuelve a pendiente, y el cambio queda como evento propio.
"""
from typing import Sequence, Union

from alembic import op

revision: str = "c4e6a8b0d2f4"
down_revision: Union[str, Sequence[str], None] = "b2d4f6a8c0e1"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    # Mismo patrón que a1c3e5f7b9d2: el enum guarda el NOMBRE del miembro y
    # ADD VALUE va en un bloque autocommit.
    with op.get_context().autocommit_block():
        op.execute("ALTER TYPE tipoevento ADD VALUE IF NOT EXISTS 'DISPOSITIVO_CAMBIO_MAC'")


def downgrade() -> None:
    pass
