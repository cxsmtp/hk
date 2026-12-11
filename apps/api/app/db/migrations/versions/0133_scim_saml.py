"""SAML 2.0 sign-in, SCIM 2.0 provisioning and identity-provider groups, per tenant (app/db/models/sso.py):

- tenant_sso: the tenant's SAML identity provider, signature rule, attribute names, sign-in by email domain,
  just-in-time accounts and the enforcement of single sign-on with its break-glass Owner.
- scim_tokens: the provisioning bearer tokens (SHA-256 only).
- scim_identities, scim_groups, scim_group_members: SCIM's Users and Groups for the tenant.
- idp_group_mappings: an identity-provider group and the team and/or role it gives.
- saml_pending, saml_seen_assertions: single-use request ids and tickets, and replay protection.

Idempotent: every table and index is made only when missing.
"""

from __future__ import annotations

from alembic import op
import sqlalchemy as sa


revision = "0133_scim_saml"
down_revision = "0132_alert_destinations"
branch_labels = None
depends_on = None


def _ts() -> list[sa.Column]:
    return [
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
    ]


def _index(inspector, table: str, name: str, columns: list[str], unique: bool = False) -> None:
    if name not in {item["name"] for item in inspector.get_indexes(table)}:
        op.create_index(name, table, columns, unique=unique)


def upgrade() -> None:
    inspector = sa.inspect(op.get_bind())
    if not inspector.has_table("tenant_sso"):
        op.create_table(
            "tenant_sso",
            sa.Column("tenant_id", sa.String(length=36), sa.ForeignKey("tenants.id", ondelete="CASCADE"), primary_key=True),
            sa.Column("saml_enabled", sa.Boolean(), nullable=False, server_default=sa.false()),
            sa.Column("idp_entity_id", sa.String(length=512), nullable=False, server_default=""),
            sa.Column("idp_sso_url", sa.String(length=1024), nullable=False, server_default=""),
            sa.Column("idp_certificates", sa.JSON(), nullable=False),
            sa.Column("metadata_url", sa.String(length=1024), nullable=False, server_default=""),
            sa.Column("signature_mode", sa.String(length=16), nullable=False, server_default="assertion"),
            sa.Column("allow_idp_initiated", sa.Boolean(), nullable=False, server_default=sa.false()),
            sa.Column("attr_email", sa.String(length=256), nullable=False, server_default=""),
            sa.Column("attr_name", sa.String(length=256), nullable=False, server_default=""),
            sa.Column("attr_groups", sa.String(length=256), nullable=False, server_default=""),
            sa.Column("jit_enabled", sa.Boolean(), nullable=False, server_default=sa.false()),
            sa.Column("jit_role", sa.String(length=32), nullable=False, server_default="viewer"),
            sa.Column("domains", sa.JSON(), nullable=False),
            sa.Column("enforce_sso", sa.Boolean(), nullable=False, server_default=sa.false()),
            sa.Column("break_glass_user_id", sa.String(length=36), nullable=True),
            sa.Column("tested_at", sa.DateTime(timezone=True), nullable=True),
            sa.Column("updated_by", sa.String(length=320), nullable=False, server_default=""),
            *_ts(),
        )
    if not inspector.has_table("scim_tokens"):
        op.create_table(
            "scim_tokens",
            sa.Column("id", sa.String(length=36), primary_key=True),
            sa.Column("tenant_id", sa.String(length=36), sa.ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False),
            sa.Column("name", sa.String(length=120), nullable=False),
            sa.Column("prefix", sa.String(length=24), nullable=False),
            sa.Column("token_hash", sa.String(length=64), nullable=False),
            sa.Column("created_by", sa.String(length=320), nullable=False),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("last_used_at", sa.DateTime(timezone=True), nullable=True),
            sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
            sa.UniqueConstraint("token_hash", name="uq_scim_tokens_hash"),
        )
    inspector = sa.inspect(op.get_bind())
    _index(inspector, "scim_tokens", "idx_scim_tokens_tenant", ["tenant_id"])
    if not inspector.has_table("scim_identities"):
        op.create_table(
            "scim_identities",
            sa.Column("id", sa.String(length=36), primary_key=True),
            sa.Column("tenant_id", sa.String(length=36), sa.ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False),
            sa.Column("user_id", sa.String(length=36), sa.ForeignKey("users.id", ondelete="CASCADE"), nullable=False),
            sa.Column("external_id", sa.String(length=255), nullable=True),
            sa.Column("user_name", sa.String(length=320), nullable=False),
            sa.Column("display_name", sa.String(length=255), nullable=False),
            sa.Column("given_name", sa.String(length=120), nullable=False),
            sa.Column("family_name", sa.String(length=120), nullable=False),
            sa.Column("emails", sa.JSON(), nullable=False),
            sa.Column("attributes", sa.JSON(), nullable=False),
            sa.Column("active", sa.Boolean(), nullable=False),
            sa.Column("source", sa.String(length=16), nullable=False),
            sa.Column("sso_groups", sa.JSON(), nullable=False),
            sa.Column("mapped_role", sa.String(length=32), nullable=True),
            sa.Column("mapped_team_id", sa.String(length=36), nullable=True),
            sa.Column("saved_role", sa.String(length=32), nullable=True),
            sa.Column("saved_team_id", sa.String(length=36), nullable=True),
            sa.Column("version", sa.Integer(), nullable=False, server_default=sa.text("1")),
            *_ts(),
            sa.UniqueConstraint("tenant_id", "user_id", name="uq_scim_identities_tenant_user"),
        )
    inspector = sa.inspect(op.get_bind())
    _index(inspector, "scim_identities", "idx_scim_identities_tenant_external", ["tenant_id", "external_id"])
    if not inspector.has_table("scim_groups"):
        op.create_table(
            "scim_groups",
            sa.Column("id", sa.String(length=36), primary_key=True),
            sa.Column("tenant_id", sa.String(length=36), sa.ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False),
            sa.Column("display_name", sa.String(length=255), nullable=False),
            sa.Column("external_id", sa.String(length=255), nullable=True),
            sa.Column("version", sa.Integer(), nullable=False, server_default=sa.text("1")),
            *_ts(),
        )
    inspector = sa.inspect(op.get_bind())
    _index(inspector, "scim_groups", "idx_scim_groups_tenant", ["tenant_id"])
    if not inspector.has_table("scim_group_members"):
        op.create_table(
            "scim_group_members",
            sa.Column("group_id", sa.String(length=36), sa.ForeignKey("scim_groups.id", ondelete="CASCADE"), primary_key=True),
            sa.Column("user_id", sa.String(length=36), sa.ForeignKey("users.id", ondelete="CASCADE"), primary_key=True),
            sa.Column("tenant_id", sa.String(length=36), nullable=False),
        )
    inspector = sa.inspect(op.get_bind())
    _index(inspector, "scim_group_members", "idx_scim_group_members_user", ["tenant_id", "user_id"])
    if not inspector.has_table("idp_group_mappings"):
        op.create_table(
            "idp_group_mappings",
            sa.Column("id", sa.String(length=36), primary_key=True),
            sa.Column("tenant_id", sa.String(length=36), sa.ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False),
            sa.Column("idp_group", sa.String(length=255), nullable=False),
            sa.Column("group_key", sa.String(length=255), nullable=False),
            sa.Column("team_id", sa.String(length=36), nullable=True),
            sa.Column("role", sa.String(length=32), nullable=True),
            sa.Column("priority", sa.Integer(), nullable=False, server_default=sa.text("100")),
            sa.Column("created_by", sa.String(length=320), nullable=False),
            *_ts(),
            sa.UniqueConstraint("tenant_id", "group_key", name="uq_idp_group_mappings_group"),
        )
    if not inspector.has_table("saml_pending"):
        op.create_table(
            "saml_pending",
            sa.Column("key_hash", sa.String(length=64), primary_key=True),
            sa.Column("kind", sa.String(length=16), nullable=False),
            sa.Column("tenant_id", sa.String(length=36), nullable=False),
            sa.Column("payload", sa.JSON(), nullable=False),
            sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        )
    inspector = sa.inspect(op.get_bind())
    _index(inspector, "saml_pending", "idx_saml_pending_expires", ["expires_at"])
    if not inspector.has_table("saml_seen_assertions"):
        op.create_table(
            "saml_seen_assertions",
            sa.Column("id_hash", sa.String(length=64), primary_key=True),
            sa.Column("tenant_id", sa.String(length=36), nullable=False),
            sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        )
    inspector = sa.inspect(op.get_bind())
    _index(inspector, "saml_seen_assertions", "idx_saml_seen_expires", ["expires_at"])


def downgrade() -> None:
    for table in ("saml_seen_assertions", "saml_pending", "idp_group_mappings", "scim_group_members", "scim_groups", "scim_identities", "scim_tokens", "tenant_sso"):
        op.drop_table(table)
