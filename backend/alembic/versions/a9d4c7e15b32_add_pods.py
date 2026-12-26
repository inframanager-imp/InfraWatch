"""add pods reported by a VM's own kubectl

Revision ID: a9d4c7e15b32
Revises: e7a2c1f4b9d8
Create Date: 2026-12-26

A cluster whose API only one VM can reach cannot be registered as a cluster:
the server has no route to it. That VM's agent reads the pods instead and
reports them with each heartbeat, so they are an inventory of the VM, the
same shape as its containers and services.
"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = 'a9d4c7e15b32'
down_revision: Union[str, None] = 'e7a2c1f4b9d8'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        'pods',
        sa.Column('id', postgresql.UUID(as_uuid=False), primary_key=True),
        sa.Column('vm_id', postgresql.UUID(as_uuid=False), sa.ForeignKey('vms.id'), nullable=False),
        sa.Column('namespace', sa.String(), nullable=False),
        sa.Column('name', sa.String(), nullable=False),
        sa.Column('ready', sa.String(), nullable=True),
        sa.Column('status', sa.String(), nullable=False),
        sa.Column('restarts', sa.Integer(), nullable=True),
        sa.Column('started_at', sa.DateTime(), nullable=True),
        sa.Column('containers', sa.String(), nullable=True),
        sa.Column('node', sa.String(), nullable=True),
        sa.Column('last_seen', sa.DateTime(), nullable=True),
    )
    op.create_index('ix_pods_vm_id', 'pods', ['vm_id'])


def downgrade() -> None:
    op.drop_index('ix_pods_vm_id', table_name='pods')
    op.drop_table('pods')
