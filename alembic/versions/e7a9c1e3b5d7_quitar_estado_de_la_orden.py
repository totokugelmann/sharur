"""quitar el estado de la orden

Revision ID: e7a9c1e3b5d7
Revises: d5f7a9c1e3b5
Create Date: 2026-12-03 21:00:00

ordenes.estado nunca cambiaba de VIGENTE y no se usaba: si la orden está
vigente se calcula con la fecha del servidor y sus fechas de vigencia.
"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "e7a9c1e3b5d7"
down_revision: Union[str, Sequence[str], None] = "d5f7a9c1e3b5"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.drop_column("ordenes", "estado")
    if op.get_bind().dialect.name == "postgresql":
        op.execute("DROP TYPE IF EXISTS estadoorden")


def downgrade() -> None:
    estado = sa.Enum("VIGENTE", "VENCIDA", "CERRADA", name="estadoorden")
    estado.create(op.get_bind(), checkfirst=True)
    op.add_column("ordenes", sa.Column("estado", estado, nullable=True, server_default="VIGENTE"))
