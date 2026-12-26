"""add memory to systemd services

Revision ID: c5f1a9e36d74
Revises: b3e8d2f47a61
Create Date: 2026-12-27

Containers and PM2 apps already show what they use; a systemd unit showed
only whether it was up. systemd accounts memory per unit, so the agent can
read it in the call it already makes.
"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = 'c5f1a9e36d74'
down_revision: Union[str, None] = 'b3e8d2f47a61'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column('services', sa.Column('mem_bytes', sa.BigInteger(), nullable=True))


def downgrade() -> None:
    op.drop_column('services', 'mem_bytes')
