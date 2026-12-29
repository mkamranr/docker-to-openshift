"""One-command server enrollment

Revision ID: 0010
Revises: 0009
Create Date: 2026-12-29 12:00:00
"""
from __future__ import annotations

from alembic import op
import sqlalchemy as sa


revision = '0010'
down_revision = '0009'
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        'server_enrollments',
        sa.Column('id', sa.Uuid(), nullable=False),
        sa.Column('name', sa.String(length=200), nullable=False),
        sa.Column('token_hash', sa.String(length=128), nullable=False),
        sa.Column('platform_url', sa.String(length=500), nullable=False),
        sa.Column('host_override', sa.String(length=255), nullable=True),
        sa.Column('allowed_roots', sa.JSON(), nullable=True),
        sa.Column('restrict_from_ip', sa.String(length=64), nullable=True),
        sa.Column('username', sa.String(length=150), nullable=False),
        sa.Column('public_key', sa.Text(), nullable=False),
        sa.Column('key_secret_ref', sa.String(length=100), nullable=False),
        sa.Column('status', sa.String(length=20), nullable=False),
        sa.Column('message', sa.Text(), nullable=True),
        sa.Column('server_id', sa.Uuid(), nullable=True),
        sa.Column('created_by', sa.Uuid(), nullable=True),
        sa.Column('expires_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('completed_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(['server_id'], ['source_servers.id'], ondelete='SET NULL'),
        sa.ForeignKeyConstraint(['created_by'], ['users.id']),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint('token_hash'),
    )


def downgrade() -> None:
    op.drop_table('server_enrollments')
