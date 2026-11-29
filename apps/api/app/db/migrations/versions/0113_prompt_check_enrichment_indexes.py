"""Indexes for the reads of a prompt check's enrichment (app/services/browser_extension_service.py).

- idx_runtime_events_tenant_user_created: a user's runtime events of the last 14 days, counted by the anomaly check
  (app/services/ai_anomaly/service.py). It used the tenant's index and read every user's events.
- idx_evidence_edge_tenant_to_type: the edges into a remediation's evidence nodes (triggers already linked,
  app/services/remediation/remediation_engine.py). It read every edge of the tenant.

down_revision is 0112_quickscan_fix_previews.
"""

from alembic import op


revision = "0113_prompt_check_enrichment_indexes"
down_revision = "0112_quickscan_fix_previews"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_index("idx_runtime_events_tenant_user_created", "runtime_events", ["tenant_id", "user_id", "created_at"])
    op.create_index("idx_evidence_edge_tenant_to_type", "evidence_edges", ["tenant_id", "to_node_id", "edge_type"])


def downgrade() -> None:
    op.drop_index("idx_evidence_edge_tenant_to_type", table_name="evidence_edges")
    op.drop_index("idx_runtime_events_tenant_user_created", table_name="runtime_events")
