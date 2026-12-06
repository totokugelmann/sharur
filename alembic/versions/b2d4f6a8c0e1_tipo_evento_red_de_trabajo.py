"""agregar el tipo de evento RED_DE_TRABAJO

Revision ID: b2d4f6a8c0e1
Revises: a1c3e5f7b9d2
Create Date: 2026-12-02 18:00:00

La red que el operador elige para la detección (interfaz, IP, red,
puerta de enlace) queda como un evento propio de la cadena de auditoría.
"""
from typing import Sequence, Union

from alembic import op

revision: str = "b2d4f6a8c0e1"
down_revision: Union[str, Sequence[str], None] = "a1c3e5f7b9d2"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    # Mismo patrón que a1c3e5f7b9d2: el enum guarda el NOMBRE del miembro y
    # ADD VALUE va en un bloque autocommit.
    with op.get_context().autocommit_block():
        op.execute("ALTER TYPE tipoevento ADD VALUE IF NOT EXISTS 'RED_DE_TRABAJO'")


def downgrade() -> None:
    pass
