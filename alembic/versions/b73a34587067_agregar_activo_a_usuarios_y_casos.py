"""agregar activo a usuarios y casos

Revision ID: b73a34587067
Revises: 7ef081767933
Create Date: 2026-11-28 10:00:00.000000

"""
from typing import Sequence, Union
from alembic import op
import sqlalchemy as sa

# revision identifiers, used by Alembic.
revision: str = 'b73a34587067'
down_revision: Union[str, None] = '7ef081767933'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    # Usamos server_default=sa.text('true') para que los registros viejos no fallen
    op.add_column('casos', sa.Column('activo', sa.Boolean(), nullable=False, server_default=sa.text('true')))
    op.add_column('usuarios', sa.Column('activo', sa.Boolean(), nullable=False, server_default=sa.text('true')))


def downgrade() -> None:
    op.drop_column('usuarios', 'activo')
    op.drop_column('casos', 'activo')
