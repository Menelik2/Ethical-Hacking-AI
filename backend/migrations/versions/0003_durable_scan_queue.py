"""Add durable scan queue and cancellation metadata."""
from alembic import op
import sqlalchemy as sa

revision = "0003_durable_scan_queue"
down_revision = "0002_rate_limit_buckets"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("scans", sa.Column("attempt_count", sa.Integer(), nullable=False, server_default="0"))
    op.add_column("scans", sa.Column("claimed_at", sa.DateTime(timezone=True), nullable=True))
    op.add_column("scans", sa.Column("worker_id", sa.String(length=80), nullable=True))
    op.add_column("scans", sa.Column("cancel_requested", sa.Boolean(), nullable=False, server_default=sa.false()))
    op.create_index("ix_scans_status_created_at", "scans", ["status", "created_at"])


def downgrade() -> None:
    op.drop_index("ix_scans_status_created_at", table_name="scans")
    op.drop_column("scans", "cancel_requested")
    op.drop_column("scans", "worker_id")
    op.drop_column("scans", "claimed_at")
    op.drop_column("scans", "attempt_count")
