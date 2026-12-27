"""Record who revised a proposal and which login provider named the requester.

Revision ID: 0007_proposal_contributors
Revises: 0006_deterministic_execution
Create Date: 2026-12-27
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0007_proposal_contributors"
down_revision: str | None = "0006_deterministic_execution"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    # Local auth was the only provider before this migration, so "local" is correct for
    # every existing row. That also covers revisions made before they were recorded:
    # no local caller can approve a proposal that a local caller requested.
    op.add_column(
        "action_proposals",
        sa.Column(
            "requester_provider",
            sa.String(length=64),
            nullable=False,
            server_default="local",
        ),
    )
    op.create_table(
        "action_proposal_revisions",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("proposal_id", sa.Uuid(), nullable=False),
        sa.Column("revision", sa.Integer(), nullable=False),
        sa.Column("reviser_provider", sa.String(length=64), nullable=False),
        sa.Column("reviser_id", sa.String(length=256), nullable=False),
        sa.Column("reviser_roles", sa.JSON(), nullable=False),
        sa.Column("previous_digest", sa.String(length=64), nullable=False),
        sa.Column("proposal_digest", sa.String(length=64), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["proposal_id"], ["action_proposals.id"]),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("proposal_id", "revision", name="uq_proposal_revision"),
    )


def downgrade() -> None:
    op.drop_table("action_proposal_revisions")
    op.drop_column("action_proposals", "requester_provider")
