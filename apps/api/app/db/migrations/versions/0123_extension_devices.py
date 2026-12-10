"""Silent rollout of the browser extension (app/db/models/extension_device.py; app/services/extension_device_service.py).

- extension_enrollment_tokens: a tenant's enrolment tokens (SHA-256 hash and prefix only), put in the browsers' managed
  policy by IT; created, rotated and revoked in the console.
- extension_device_credentials: each browser install's device credential (hash and prefix only), expiring and revocable.
- deployment_endpoints: the machine and the person: serial number, asset tag, OS user, browser profile email, where the
  identity and the hardware facts came from, last policy version, when it enrolled and last checked in.
- ai_account_observations: the device (and its host name) an AI account was last seen on.

down_revision is 0122_compliance_region.
"""

from alembic import op
import sqlalchemy as sa


revision = "0123_extension_devices"
down_revision = "0122_compliance_region"
branch_labels = None
depends_on = None


_ENDPOINT_COLUMNS = (
    ("serial_number", 128),
    ("asset_tag", 128),
    ("os_user", 128),
    ("profile_email", 320),
    ("identity_source", 32),
    ("hardware_source", 32),
    ("last_policy_version", 128),
)


def upgrade() -> None:
    op.create_table(
        "extension_enrollment_tokens",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column("tenant_id", sa.String(length=36), sa.ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False),
        sa.Column("label", sa.String(length=128), nullable=False),
        sa.Column("token_prefix", sa.String(length=32), nullable=False),
        sa.Column("token_hash", sa.String(length=64), nullable=False),
        sa.Column("created_by_user_id", sa.String(length=36), sa.ForeignKey("users.id", ondelete="SET NULL"), nullable=True),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revoked_by_user_id", sa.String(length=36), sa.ForeignKey("users.id", ondelete="SET NULL"), nullable=True),
        sa.Column("last_used_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("use_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.UniqueConstraint("token_hash", name="uq_extension_enrollment_token_hash"),
    )
    op.create_index("idx_extension_enrollment_tokens_tenant", "extension_enrollment_tokens", ["tenant_id", "revoked_at"])

    with op.batch_alter_table("deployment_endpoints") as batch:
        for name, length in _ENDPOINT_COLUMNS:
            batch.add_column(sa.Column(name, sa.String(length=length), nullable=True))
        batch.add_column(sa.Column("enrolled_at", sa.DateTime(timezone=True), nullable=True))
        batch.add_column(sa.Column("last_heartbeat_at", sa.DateTime(timezone=True), nullable=True))

    op.create_table(
        "extension_device_credentials",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column("tenant_id", sa.String(length=36), sa.ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False),
        sa.Column(
            "endpoint_id",
            sa.String(length=64),
            sa.ForeignKey("deployment_endpoints.endpoint_id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "enrollment_token_id",
            sa.String(length=36),
            sa.ForeignKey("extension_enrollment_tokens.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column("credential_prefix", sa.String(length=32), nullable=False),
        sa.Column("credential_hash", sa.String(length=64), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_used_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revocation_reason", sa.String(length=64), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.UniqueConstraint("credential_hash", name="uq_extension_device_credential_hash"),
    )
    op.create_index("idx_extension_device_credentials_endpoint", "extension_device_credentials", ["tenant_id", "endpoint_id"])

    with op.batch_alter_table("ai_account_observations") as batch:
        batch.add_column(sa.Column("device_id", sa.String(length=128), nullable=True))
        batch.add_column(sa.Column("hostname", sa.String(length=255), nullable=True))


def downgrade() -> None:
    with op.batch_alter_table("ai_account_observations") as batch:
        batch.drop_column("hostname")
        batch.drop_column("device_id")
    op.drop_index("idx_extension_device_credentials_endpoint", table_name="extension_device_credentials")
    op.drop_table("extension_device_credentials")
    with op.batch_alter_table("deployment_endpoints") as batch:
        batch.drop_column("last_heartbeat_at")
        batch.drop_column("enrolled_at")
        for name, _length in reversed(_ENDPOINT_COLUMNS):
            batch.drop_column(name)
    op.drop_index("idx_extension_enrollment_tokens_tenant", table_name="extension_enrollment_tokens")
    op.drop_table("extension_enrollment_tokens")
