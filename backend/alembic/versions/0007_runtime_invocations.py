"""runtime-origin invocations (simple container migration flow)

Revision ID: 0007
Revises: 0006
Create Date: 2026-12-25 10:00:00
"""
from __future__ import annotations

from alembic import op
import sqlalchemy as sa


revision = '0007'
down_revision = '0006'
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table('compose_invocations', schema=None) as batch_op:
        batch_op.add_column(sa.Column('origin', sa.String(length=20), server_default='compose', nullable=False))
        batch_op.add_column(sa.Column('runtime_container_ids', sa.JSON(), nullable=True))


def downgrade() -> None:
    with op.batch_alter_table('compose_invocations', schema=None) as batch_op:
        batch_op.drop_column('runtime_container_ids')
        batch_op.drop_column('origin')
