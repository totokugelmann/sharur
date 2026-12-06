"""agregar el tipo de evento TRIAGE_DECISION

Revision ID: a1c3e5f7b9d2
Revises: 196c402910cb
Create Date: 2026-11-30 19:00:00

La decision del operador en el triage (objetivo o descartado, con motivo)
queda como un evento propio de la cadena de auditoria.
"""
from typing import Sequence, Union

from alembic import op

revision: str = "a1c3e5f7b9d2"
down_revision: Union[str, Sequence[str], None] = "196c402910cb"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    # SQLAlchemy guarda en el enum de PostgreSQL el NOMBRE del miembro.
    # ADD VALUE no puede usarse en la misma transaccion que lo agrega:
    # se ejecuta en un bloque autocommit.
    with op.get_context().autocommit_block():
        op.execute("ALTER TYPE tipoevento ADD VALUE IF NOT EXISTS 'TRIAGE_DECISION'")


def downgrade() -> None:
    # PostgreSQL no permite quitar un valor de un enum sin recrear el tipo;
    # el valor queda sin uso.
    pass
