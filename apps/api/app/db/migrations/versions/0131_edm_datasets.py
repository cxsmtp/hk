"""Exact data match by record (app/services/detection/edm_rows.py):

- edm_datasets: one row per imported dataset: its name, the columns chosen, the match rule (how many fields of one
  record must appear together) and counts. No value.
- edm_fingerprints: one row per imported cell: dataset, row, column and the keyed digest of the normalised value
  (HMAC-SHA256 under a key derived from the tenant's salt and the server's secret, truncated to 128 bits). No value.

Follows 0130_extension_ai_sites.
"""

from __future__ import annotations

from alembic import op
import sqlalchemy as sa


revision = "0131_edm_datasets"
down_revision = "0130_extension_ai_sites"
branch_labels = None
depends_on = None


def upgrade() -> None:
    inspector = sa.inspect(op.get_bind())
    if not inspector.has_table("edm_datasets"):
        op.create_table(
            "edm_datasets",
            sa.Column("id", sa.String(length=36), primary_key=True),
            sa.Column("tenant_id", sa.String(length=36), nullable=False),
            sa.Column("name", sa.String(length=120), nullable=False),
            sa.Column("category", sa.String(length=40), nullable=False, server_default="custom"),
            sa.Column("columns", sa.JSON(), nullable=False),
            sa.Column("min_fields", sa.Integer(), nullable=False, server_default=sa.text("2")),
            sa.Column("row_count", sa.Integer(), nullable=False, server_default=sa.text("0")),
            sa.Column("cell_count", sa.Integer(), nullable=False, server_default=sa.text("0")),
            sa.Column("skipped_cells", sa.Integer(), nullable=False, server_default=sa.text("0")),
            sa.Column("enabled", sa.Boolean(), nullable=False, server_default=sa.true()),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=True),
            sa.Column("created_by", sa.String(length=320), nullable=False, server_default=""),
        )
        op.create_index("ix_edm_datasets_tenant_id", "edm_datasets", ["tenant_id"])
    if not inspector.has_table("edm_fingerprints"):
        op.create_table(
            "edm_fingerprints",
            sa.Column("dataset_id", sa.String(length=36), sa.ForeignKey("edm_datasets.id", ondelete="CASCADE"), primary_key=True),
            sa.Column("row_index", sa.Integer(), primary_key=True),
            sa.Column("column_index", sa.SmallInteger(), primary_key=True),
            sa.Column("tenant_id", sa.String(length=36), nullable=False),
            sa.Column("digest", sa.String(length=32), nullable=False),
        )


def downgrade() -> None:
    op.drop_table("edm_fingerprints")
    op.drop_index("ix_edm_datasets_tenant_id", table_name="edm_datasets")
    op.drop_table("edm_datasets")
