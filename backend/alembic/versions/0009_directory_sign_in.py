"""Active Directory sign-in: directory settings, user auth source and last sign-in

Revision ID: 0009
Revises: 0008
Create Date: 2026-12-28 12:00:00
"""
from __future__ import annotations

from alembic import op
import sqlalchemy as sa


revision = '0009'
down_revision = '0008'
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table('users') as batch:
        batch.add_column(sa.Column('auth_source', sa.String(length=20), server_default='local', nullable=False))
        batch.add_column(sa.Column('last_login_at', sa.DateTime(timezone=True), nullable=True))
    op.create_table(
        'directory_settings',
        sa.Column('id', sa.Integer(), nullable=False),
        sa.Column('enabled', sa.Boolean(), server_default=sa.text('false'), nullable=False),
        sa.Column('hosts', sa.String(length=1000), server_default='', nullable=False),
        sa.Column('port', sa.Integer(), nullable=True),
        sa.Column('security', sa.String(length=20), server_default='ldaps', nullable=False),
        sa.Column('allow_plain', sa.Boolean(), server_default=sa.text('false'), nullable=False),
        sa.Column('ca_cert_pem', sa.Text(), nullable=True),
        sa.Column('domain', sa.String(length=255), server_default='', nullable=False),
        sa.Column('netbios', sa.String(length=15), nullable=True),
        sa.Column('base_dn', sa.String(length=1000), nullable=True),
        sa.Column('default_role', sa.String(length=50), server_default='viewer', nullable=False),
        sa.Column('timeout_seconds', sa.Integer(), server_default='10', nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('updated_by', sa.String(length=200), nullable=True),
        sa.PrimaryKeyConstraint('id'),
    )


def downgrade() -> None:
    op.drop_table('directory_settings')
    with op.batch_alter_table('users') as batch:
        batch.drop_column('last_login_at')
        batch.drop_column('auth_source')
