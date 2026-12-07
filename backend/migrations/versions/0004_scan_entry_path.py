"""Persist the exact page path for single-URL inspections."""
from alembic import op
import sqlalchemy as sa

revision = "0004_scan_entry_path"
down_revision = "0003_durable_scan_queue"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("scans", sa.Column("entry_path", sa.String(length=2048), nullable=True))


def downgrade() -> None:
    op.drop_column("scans", "entry_path")
