"""QuickScan "Fix now" previews (app/db/models/quickscan.py; app/services/quickscan_service.py).

- quickscan_fix_previews: the dry run of a fix that changes something (approve, warn on or block an app, enforce a
  data policy, turn on the baseline policy). Applying the fix needs confirm=true and this preview's id; a preview is
  good for 15 minutes and for one use (used_at, fix_id).

Schema only: discovery's one record per app needs no data migration (app/services/discovery_service.py merges the
host records of older releases when they are read and folds them in when someone decides on the app).

down_revision is 0111_account_identity.
"""

from alembic import op
import sqlalchemy as sa


revision = "0112_quickscan_fix_previews"
down_revision = "0111_account_identity"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "quickscan_fix_previews",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column("tenant_id", sa.String(length=36), sa.ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False),
        sa.Column("run_id", sa.String(length=36), sa.ForeignKey("quickscan_runs.id", ondelete="CASCADE"), nullable=False),
        sa.Column("check_id", sa.String(length=64), nullable=False),
        sa.Column("action", sa.String(length=32), nullable=False),
        sa.Column("target", sa.String(length=255), nullable=False, server_default=""),
        sa.Column("mode", sa.String(length=16), nullable=False, server_default=""),
        sa.Column("changes", sa.JSON(), nullable=False),
        sa.Column("requested_by", sa.String(length=36), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("used_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("fix_id", sa.String(length=36), nullable=True),
    )
    op.create_index("idx_quickscan_fix_previews_tenant_run", "quickscan_fix_previews", ["tenant_id", "run_id"])


def downgrade() -> None:
    op.drop_index("idx_quickscan_fix_previews_tenant_run", table_name="quickscan_fix_previews")
    op.drop_table("quickscan_fix_previews")
