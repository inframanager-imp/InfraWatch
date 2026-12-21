"""kube service-account token auth

Revision ID: e7a2c1f4b9d8
Revises: d4f9a1c7e602
Create Date: 2026-12-21

Adds a second auth path for kube_clusters: a stored ServiceAccount bearer token
for clusters without Azure AD integration (plain AKS, or any Kubernetes cluster).

  auth_mode     -- "aws" | "aad" | "token"; null means the cloud default.
  sa_token_enc  -- the Fernet-encrypted ServiceAccount token (see secretbox.py);
                   null for aws/aad clusters, which mint tokens instead.

Both nullable with no backfill: existing azure rows keep auth_mode null and are
read as "aad" by kube.auth_mode_of(), so nothing changes for them until edited.
"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = 'e7a2c1f4b9d8'
down_revision: Union[str, None] = 'd4f9a1c7e602'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column('kube_clusters', sa.Column('auth_mode', sa.String(), nullable=True))
    op.add_column('kube_clusters', sa.Column('sa_token_enc', sa.Text(), nullable=True))


def downgrade() -> None:
    op.drop_column('kube_clusters', 'sa_token_enc')
    op.drop_column('kube_clusters', 'auth_mode')
