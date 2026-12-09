"""url monitors are server-checked only

Agent-side checks were offered in the UI and stored, but nothing ever ran
them (checker.py only runs check_from='server', and the agent has no
URL-check code), so a monitor set to 'agent' sat at 'pending' forever. The
option is removed; this moves any existing agent-set monitors to 'server'
so they finally get checked instead of staying silently dead.

Data only -- no schema change. Not reversed: which rows were 'agent' is not
worth restoring, and they did nothing in that state.

Revision ID: c9f2a3e81b47
Revises: b8c3f20d7e41
Create Date: 2026-12-09
"""
from alembic import op

revision = "c9f2a3e81b47"
down_revision = "b8c3f20d7e41"
branch_labels = None
depends_on = None


def upgrade():
    op.execute("UPDATE url_monitors SET check_from = 'server' "
               "WHERE check_from IS DISTINCT FROM 'server'")


def downgrade():
    # Nothing to undo: the previous state was a monitor that never ran.
    pass
