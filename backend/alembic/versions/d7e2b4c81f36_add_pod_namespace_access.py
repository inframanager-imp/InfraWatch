"""limit which pod namespaces a user sees on a VM

Revision ID: d7e2b4c81f36
Revises: c5f1a9e36d74
Create Date: 2026-12-31

A VM with kubectl can report every namespace in its cluster, and access to
the VM used to mean access to all of them. Existing grants start with none:
an admin has to say which namespaces each user may read.
"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = 'd7e2b4c81f36'
down_revision: Union[str, None] = 'c5f1a9e36d74'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column('user_vm_access',
                  sa.Column('pod_namespaces', sa.Text(), nullable=False, server_default=''))


def downgrade() -> None:
    op.drop_column('user_vm_access', 'pod_namespaces')
