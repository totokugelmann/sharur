"""trigger append only auditoria

Revision ID: 71e617bdef26
Revises: fa1543767402
Create Date: 2026-11-27 17:21:43.065707

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = '71e617bdef26'
down_revision: Union[str, Sequence[str], None] = 'fa1543767402'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    # Creamos la función que lanza el error
    op.execute("""
        CREATE OR REPLACE FUNCTION prevent_audit_modification() 
        RETURNS trigger AS $$
        BEGIN
            RAISE EXCEPTION 'La tabla de auditoria es append-only. No se permite UPDATE ni DELETE.';
        END;
        $$ LANGUAGE plpgsql;
    """)
    
    # Creamos el trigger que se dispara antes de un UPDATE o DELETE
    op.execute("""
        CREATE TRIGGER trg_prevent_audit_modification
        BEFORE UPDATE OR DELETE ON eventos_auditoria
        FOR EACH ROW EXECUTE FUNCTION prevent_audit_modification();
    """)

def downgrade() -> None:
    op.execute("DROP TRIGGER IF EXISTS trg_prevent_audit_modification ON eventos_auditoria;")
    op.execute("DROP FUNCTION IF EXISTS prevent_audit_modification();")
