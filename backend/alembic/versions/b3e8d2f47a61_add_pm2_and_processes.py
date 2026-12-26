"""add pm2 apps and top processes

Revision ID: b3e8d2f47a61
Revises: a9d4c7e15b32
Create Date: 2026-12-27

Docker and systemd cover what a service manager started. PM2 apps and
anything launched by hand (a java -jar, a php-fpm pool) are in neither, so
a VM could be running its whole workload and report nothing. Both tables
are replaced on each heartbeat, the same as containers and services.
"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = 'b3e8d2f47a61'
down_revision: Union[str, None] = 'a9d4c7e15b32'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        'pm2_apps',
        sa.Column('id', postgresql.UUID(as_uuid=False), primary_key=True),
        sa.Column('vm_id', postgresql.UUID(as_uuid=False), sa.ForeignKey('vms.id'), nullable=False),
        sa.Column('user', sa.String(), nullable=False),
        sa.Column('name', sa.String(), nullable=False),
        sa.Column('pm_id', sa.Integer(), nullable=True),
        sa.Column('pid', sa.Integer(), nullable=True),
        sa.Column('status', sa.String(), nullable=False),
        sa.Column('cpu_percent', sa.Float(), nullable=True),
        sa.Column('mem_bytes', sa.BigInteger(), nullable=True),
        sa.Column('restarts', sa.Integer(), nullable=True),
        sa.Column('started_at', sa.DateTime(), nullable=True),
        sa.Column('interpreter', sa.String(), nullable=True),
        sa.Column('last_seen', sa.DateTime(), nullable=True),
    )
    op.create_index('ix_pm2_apps_vm_id', 'pm2_apps', ['vm_id'])
    op.create_table(
        'processes',
        sa.Column('id', postgresql.UUID(as_uuid=False), primary_key=True),
        sa.Column('vm_id', postgresql.UUID(as_uuid=False), sa.ForeignKey('vms.id'), nullable=False),
        sa.Column('pid', sa.Integer(), nullable=False),
        sa.Column('user', sa.String(), nullable=True),
        sa.Column('name', sa.String(), nullable=False),
        sa.Column('cmdline', sa.String(), nullable=True),
        sa.Column('cpu_percent', sa.Float(), nullable=True),
        sa.Column('mem_percent', sa.Float(), nullable=True),
        sa.Column('rss_bytes', sa.BigInteger(), nullable=True),
        sa.Column('started_at', sa.DateTime(), nullable=True),
        sa.Column('last_seen', sa.DateTime(), nullable=True),
    )
    op.create_index('ix_processes_vm_id', 'processes', ['vm_id'])


def downgrade() -> None:
    op.drop_index('ix_processes_vm_id', table_name='processes')
    op.drop_table('processes')
    op.drop_index('ix_pm2_apps_vm_id', table_name='pm2_apps')
    op.drop_table('pm2_apps')
