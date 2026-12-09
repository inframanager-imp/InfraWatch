"""the fuller metric set: per-disk samples, and rollup tiers beside the raw table

Revision ID: b8c3f20d7e41
Revises: a1f48c6b2d79
Create Date: 2026-12-09

Additive only. Nothing existing is altered, narrowed or dropped, and no
existing query changes meaning as a result of this.

The five new columns on metric_samples are nullable because an agent that
has not self-updated yet reports none of them. A VM running last week's
agent keeps writing the same three numbers it always did and its charts
keep drawing; the new columns simply stay null for it. There is no flag
day and no window in which a fleet is half broken.

Rollups live in their own tables rather than as a tier column on
metric_samples. A tier column would mean every existing read of that table
is one forgotten filter away from averaging a raw sample together with a
summary of a thousand of them, and failing quietly when it does. Separate
tables cannot make that mistake. The cost is two more tables; the benefit
is that metric_samples still means exactly what it meant yesterday.

Raw retention is deliberately NOT shortened here. The charts still read
raw samples, so cutting retention now would cut the seven-day chart short.
It drops to forty-eight hours in the change that moves the charts onto the
rollups, and not before.

Built plainly rather than CONCURRENTLY: these are new, empty tables, so
there is nothing to lock.
"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = 'b8c3f20d7e41'
down_revision: Union[str, None] = 'a1f48c6b2d79'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    for name, type_ in (("swap_percent", sa.Float()),
                        ("load_avg_1", sa.Float()),
                        ("net_in_bps", sa.Float()),
                        ("net_out_bps", sa.Float()),
                        ("uptime_seconds", sa.BigInteger())):
        op.add_column('metric_samples', sa.Column(name, type_, nullable=True))

    op.create_table(
        'disk_samples',
        sa.Column('id', sa.dialects.postgresql.UUID(as_uuid=False), primary_key=True),
        sa.Column('vm_id', sa.dialects.postgresql.UUID(as_uuid=False),
                  sa.ForeignKey('vms.id'), nullable=False),
        sa.Column('mount', sa.String(), nullable=False),
        sa.Column('recorded_at', sa.DateTime(), nullable=False),
        sa.Column('usage_percent', sa.Float(), nullable=True),
        sa.Column('total_bytes', sa.BigInteger(), nullable=True),
        sa.Column('free_bytes', sa.BigInteger(), nullable=True),
        sa.Column('read_bps', sa.Float(), nullable=True),
        sa.Column('write_bps', sa.Float(), nullable=True),
    )
    op.create_index('ix_disk_samples_vm_recorded', 'disk_samples', ['vm_id', 'recorded_at'])
    op.create_index('ix_disk_samples_vm_mount_recorded', 'disk_samples',
                    ['vm_id', 'mount', 'recorded_at'])

    op.create_table(
        'metric_rollups',
        sa.Column('id', sa.dialects.postgresql.UUID(as_uuid=False), primary_key=True),
        sa.Column('vm_id', sa.dialects.postgresql.UUID(as_uuid=False),
                  sa.ForeignKey('vms.id'), nullable=False),
        sa.Column('tier', sa.String(), nullable=False),
        sa.Column('bucket_start', sa.DateTime(), nullable=False),
        sa.Column('sample_count', sa.Integer(), nullable=False, server_default='0'),
        sa.Column('cpu_avg', sa.Float(), nullable=True),
        sa.Column('cpu_max', sa.Float(), nullable=True),
        sa.Column('mem_avg', sa.Float(), nullable=True),
        sa.Column('mem_max', sa.Float(), nullable=True),
        sa.Column('disk_avg', sa.Float(), nullable=True),
        sa.Column('disk_max', sa.Float(), nullable=True),
        sa.Column('swap_avg', sa.Float(), nullable=True),
        sa.Column('load_avg_1_avg', sa.Float(), nullable=True),
        sa.Column('net_in_avg', sa.Float(), nullable=True),
        sa.Column('net_out_avg', sa.Float(), nullable=True),
        sa.Column('uptime_max', sa.BigInteger(), nullable=True),
        sa.UniqueConstraint('vm_id', 'tier', 'bucket_start', name='uq_metric_rollup'),
    )
    op.create_index('ix_metric_rollups_tier_bucket', 'metric_rollups', ['tier', 'bucket_start'])

    op.create_table(
        'disk_rollups',
        sa.Column('id', sa.dialects.postgresql.UUID(as_uuid=False), primary_key=True),
        sa.Column('vm_id', sa.dialects.postgresql.UUID(as_uuid=False),
                  sa.ForeignKey('vms.id'), nullable=False),
        sa.Column('mount', sa.String(), nullable=False),
        sa.Column('tier', sa.String(), nullable=False),
        sa.Column('bucket_start', sa.DateTime(), nullable=False),
        sa.Column('sample_count', sa.Integer(), nullable=False, server_default='0'),
        sa.Column('usage_avg', sa.Float(), nullable=True),
        sa.Column('usage_max', sa.Float(), nullable=True),
        sa.Column('free_bytes_min', sa.BigInteger(), nullable=True),
        sa.Column('read_avg', sa.Float(), nullable=True),
        sa.Column('write_avg', sa.Float(), nullable=True),
        sa.UniqueConstraint('vm_id', 'mount', 'tier', 'bucket_start', name='uq_disk_rollup'),
    )
    op.create_index('ix_disk_rollups_tier_bucket', 'disk_rollups', ['tier', 'bucket_start'])


def downgrade() -> None:
    op.drop_index('ix_disk_rollups_tier_bucket', table_name='disk_rollups')
    op.drop_table('disk_rollups')
    op.drop_index('ix_metric_rollups_tier_bucket', table_name='metric_rollups')
    op.drop_table('metric_rollups')
    op.drop_index('ix_disk_samples_vm_mount_recorded', table_name='disk_samples')
    op.drop_index('ix_disk_samples_vm_recorded', table_name='disk_samples')
    op.drop_table('disk_samples')
    for name in ("uptime_seconds", "net_out_bps", "net_in_bps", "load_avg_1", "swap_percent"):
        op.drop_column('metric_samples', name)
