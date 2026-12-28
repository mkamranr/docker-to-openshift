"""manifest validation and migration approval

Revision ID: 0006
Revises: 0005
Create Date: 2026-12-24 12:11:06.411671
"""
from __future__ import annotations

from alembic import op
import sqlalchemy as sa


revision = '0006'
down_revision = '0005'
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table('manifest_sets', schema=None) as batch_op:
        batch_op.add_column(sa.Column('validation', sa.JSON(), nullable=True))
        batch_op.add_column(sa.Column('validated_at', sa.DateTime(timezone=True), nullable=True))
        batch_op.add_column(sa.Column('validated_by', sa.Uuid(), nullable=True))
        batch_op.create_foreign_key('fk_manifest_sets_validated_by_users', 'users', ['validated_by'], ['id'])

    with op.batch_alter_table('migrations', schema=None) as batch_op:
        batch_op.add_column(sa.Column('approval', sa.JSON(), nullable=True))



def downgrade() -> None:
    with op.batch_alter_table('migrations', schema=None) as batch_op:
        batch_op.drop_column('approval')

    with op.batch_alter_table('manifest_sets', schema=None) as batch_op:
        batch_op.drop_constraint('fk_manifest_sets_validated_by_users', type_='foreignkey')
        batch_op.drop_column('validated_by')
        batch_op.drop_column('validated_at')
        batch_op.drop_column('validation')

