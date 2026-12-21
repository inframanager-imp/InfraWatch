"""add kube clusters

Revision ID: d4f9a1c7e602
Revises: c9f2a3e81b47
Create Date: 2026-12-21

Registration tables for the Kubernetes logs feature, modelled on the AWS log
tables. kube_clusters holds one row per cluster InfraWatch can read pod logs
from; it stores no long-lived secret (no kubeconfig blob) -- only the API
endpoint, a public CA bundle, and a reference to how to mint a token
(an existing AWS account for EKS, or an Azure credential reference for AKS).

user_kube_access is the same per-user, default-deny grant table as
user_aws_log_access. Starts empty, so no read-only user can read pod logs
until granted a cluster.
"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = 'd4f9a1c7e602'
down_revision: Union[str, None] = 'c9f2a3e81b47'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        'kube_clusters',
        sa.Column('id', sa.UUID(as_uuid=False), nullable=False),
        sa.Column('name', sa.String(), nullable=False),
        sa.Column('cloud', sa.String(), nullable=False),
        sa.Column('api_server', sa.String(), nullable=False),
        sa.Column('ca_cert', sa.Text(), nullable=True),
        sa.Column('region', sa.String(), nullable=True),
        sa.Column('aws_account_id', sa.UUID(as_uuid=False), nullable=True),
        sa.Column('eks_cluster_name', sa.String(), nullable=True),
        sa.Column('azure_subscription_id', sa.String(), nullable=True),
        sa.Column('azure_resource_group', sa.String(), nullable=True),
        sa.Column('aks_cluster_name', sa.String(), nullable=True),
        sa.Column('azure_credential_ref', sa.String(), nullable=True),
        sa.Column('enabled', sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column('created_at', sa.DateTime(), nullable=True),
        sa.Column('last_checked_at', sa.DateTime(), nullable=True),
        sa.Column('last_check_ok', sa.Boolean(), nullable=True),
        sa.Column('last_check_detail', sa.String(), nullable=True),
        sa.ForeignKeyConstraint(['aws_account_id'], ['aws_log_accounts.id'], ondelete='SET NULL'),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint('name', name='uq_kube_cluster_name'),
    )
    op.create_table(
        'user_kube_access',
        sa.Column('id', sa.UUID(as_uuid=False), nullable=False),
        sa.Column('user_id', sa.UUID(as_uuid=False), nullable=False),
        sa.Column('cluster_id', sa.UUID(as_uuid=False), nullable=False),
        sa.ForeignKeyConstraint(['user_id'], ['users.id'], ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['cluster_id'], ['kube_clusters.id'], ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint('user_id', 'cluster_id', name='uq_user_kube_cluster'),
    )
    op.create_index('ix_user_kube_access_user', 'user_kube_access', ['user_id'])


def downgrade() -> None:
    op.drop_index('ix_user_kube_access_user', table_name='user_kube_access')
    op.drop_table('user_kube_access')
    op.drop_table('kube_clusters')
