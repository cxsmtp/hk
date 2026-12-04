"""Model endpoints and application keys of AI systems (app/db/models/model_endpoint.py).

- ai_system_model_endpoints: at most one per AI system; where the gateway sends its model calls (provider kind, base
  URL, model, version label, Azure deployment and API version, timeout, enabled) and the credential, encrypted with
  CONNECTOR_SECRETS_KEY (last four characters kept for display).
- gateway_app_keys: application keys bound to one AI system (and optionally a policy version), stored as SHA-256
  hashes, with scopes, expiry, revocation, last use and a per-key rate limit.

down_revision is 0114_ai_use_notice.
"""

from alembic import op
import sqlalchemy as sa


revision = "0115_model_endpoints_app_keys"
down_revision = "0114_ai_use_notice"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "ai_system_model_endpoints",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column("tenant_id", sa.String(length=36), sa.ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False),
        sa.Column("ai_system_id", sa.String(length=36), sa.ForeignKey("ai_systems.id", ondelete="CASCADE"), nullable=False),
        sa.Column("provider_kind", sa.String(length=32), nullable=False),
        sa.Column("base_url", sa.String(length=2048), nullable=False, server_default=""),
        sa.Column("model_name", sa.String(length=255), nullable=False),
        sa.Column("model_version_label", sa.String(length=128), nullable=False, server_default=""),
        sa.Column("azure_deployment", sa.String(length=255), nullable=False, server_default=""),
        sa.Column("azure_api_version", sa.String(length=64), nullable=False, server_default=""),
        sa.Column("credential_encrypted", sa.Text(), nullable=True),
        sa.Column("credential_last4", sa.String(length=8), nullable=False, server_default=""),
        sa.Column("timeout_secs", sa.Integer(), nullable=False, server_default="30"),
        sa.Column("allow_plain_http", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("enabled", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("created_by_user_id", sa.String(length=36), nullable=True),
        sa.Column("updated_by_user_id", sa.String(length=36), nullable=True),
        sa.Column("last_test_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_test_ok", sa.Boolean(), nullable=True),
        sa.Column("last_test_summary", sa.JSON(), nullable=False, server_default=sa.text("'{}'")),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.UniqueConstraint("ai_system_id", name="uq_ai_system_model_endpoints_ai_system"),
    )
    op.create_index("idx_ai_system_model_endpoints_tenant", "ai_system_model_endpoints", ["tenant_id"])

    op.create_table(
        "gateway_app_keys",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column("tenant_id", sa.String(length=36), sa.ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False),
        sa.Column("ai_system_id", sa.String(length=36), sa.ForeignKey("ai_systems.id", ondelete="CASCADE"), nullable=False),
        sa.Column("policy_version_id", sa.String(length=36), nullable=True),
        sa.Column("name", sa.String(length=255), nullable=False),
        sa.Column("key_prefix", sa.String(length=32), nullable=False),
        sa.Column("key_hash", sa.String(length=64), nullable=False),
        sa.Column("scopes", sa.JSON(), nullable=False, server_default=sa.text("'[]'")),
        sa.Column("rate_limit_per_minute", sa.Integer(), nullable=False, server_default="120"),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revoked_by_user_id", sa.String(length=36), nullable=True),
        sa.Column("last_used_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_by_user_id", sa.String(length=36), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.UniqueConstraint("key_hash", name="uq_gateway_app_keys_key_hash"),
    )
    op.create_index("idx_gateway_app_keys_tenant_ai_system", "gateway_app_keys", ["tenant_id", "ai_system_id"])


def downgrade() -> None:
    op.drop_index("idx_gateway_app_keys_tenant_ai_system", table_name="gateway_app_keys")
    op.drop_table("gateway_app_keys")
    op.drop_index("idx_ai_system_model_endpoints_tenant", table_name="ai_system_model_endpoints")
    op.drop_table("ai_system_model_endpoints")
