"""record when a URL monitor was attached to its VM automatically

Revision ID: a1f48c6b2d79
Revises: c7e1b93d5a48
Create Date: 2026-11-30

A monitor added without a VM is now matched against the fleet by resolving
its hostname. Attaching one changes which alert groups it inherits, so the
fact that nobody chose it has to survive on the row: the page says so, and
an automatic attachment can be undone without guessing which ones were
deliberate.

False for every row that already exists, which is correct -- each of those
was placed by hand.
"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = 'a1f48c6b2d79'
down_revision: Union[str, None] = 'c7e1b93d5a48'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column('url_monitors', sa.Column(
        'vm_auto_matched', sa.Boolean(), nullable=False,
        server_default=sa.text('false')))


def downgrade() -> None:
    op.drop_column('url_monitors', 'vm_auto_matched')
