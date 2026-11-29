"""unificar fundamentos de orden

Revision ID: b6c56bff165f
Revises: 84ada49eae5e
Create Date: 2026-11-29 15:00:00.000000

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = 'b6c56bff165f'
down_revision: Union[str, None] = '84ada49eae5e'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    # Agregamos el campo unificado con un valor por defecto para no romper las órdenes viejas
    op.add_column('ordenes', sa.Column('fundamento', sa.Text(), nullable=False, server_default='Pendiente'))
    
    # Eliminamos las tres columnas viejas
    op.drop_column('ordenes', 'fundamento_proporcionalidad')
    op.drop_column('ordenes', 'fundamento_necesidad')
    op.drop_column('ordenes', 'fundamento_idoneidad')


def downgrade() -> None:
    # Revertimos los cambios (por si hay que volver atrás)
    op.add_column('ordenes', sa.Column('fundamento_idoneidad', sa.Text(), nullable=True))
    op.add_column('ordenes', sa.Column('fundamento_necesidad', sa.Text(), nullable=True))
    op.add_column('ordenes', sa.Column('fundamento_proporcionalidad', sa.Text(), nullable=True))
    
    op.drop_column('ordenes', 'fundamento')
