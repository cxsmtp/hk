"""Application keys act as their own service principal (app/services/gateway_app_key_service.py).

- users.is_service_account: a service principal, not a person. It has no password, no tenant membership and no
  sign-in, and is in no people list or licence seat count.
- gateway_app_keys.service_user_id: the key's service principal (unique), the identity its calls act as and its
  evidence names (``service:app-key:<prefix>``), in place of the person who made the key (created_by_user_id stays).

Upgrade gives every existing key a principal (turned off for a revoked key), or links the one an earlier upgrade left.
Downgrade unlinks the principals and turns them off but keeps their rows: the append-only audit log may name them.

down_revision is 0118_output_drift.
"""

from __future__ import annotations

import secrets
import uuid
from datetime import datetime, timezone

from alembic import op
import sqlalchemy as sa


revision = "0119_app_key_service_principals"
down_revision = "0118_output_drift"
branch_labels = None
depends_on = None

#: As gateway_app_key_service.SERVICE_EMAIL_DOMAIN (a migration does not import application code).
SERVICE_EMAIL_DOMAIN = "app-keys.service.invalid"

_users = sa.table(
    "users",
    sa.column("id", sa.String),
    sa.column("email", sa.String),
    sa.column("hashed_password", sa.String),
    sa.column("full_name", sa.String),
    sa.column("is_active", sa.Boolean),
    sa.column("is_service_account", sa.Boolean),
    sa.column("created_at", sa.DateTime(timezone=True)),
    sa.column("updated_at", sa.DateTime(timezone=True)),
)
_keys = sa.table(
    "gateway_app_keys",
    sa.column("id", sa.String),
    sa.column("name", sa.String),
    sa.column("key_prefix", sa.String),
    sa.column("revoked_at", sa.DateTime(timezone=True)),
    sa.column("service_user_id", sa.String),
)


def upgrade() -> None:
    with op.batch_alter_table("users") as batch:
        batch.add_column(sa.Column("is_service_account", sa.Boolean(), nullable=False, server_default=sa.false()))
    with op.batch_alter_table("gateway_app_keys") as batch:
        batch.add_column(sa.Column("service_user_id", sa.String(length=36), nullable=True))
    op.create_index("uq_gateway_app_keys_service_user", "gateway_app_keys", ["service_user_id"], unique=True)

    connection = op.get_bind()
    now = datetime.now(timezone.utc)
    keys = connection.execute(sa.select(_keys.c.id, _keys.c.name, _keys.c.key_prefix, _keys.c.revoked_at)).all()
    for key_id, name, prefix, revoked_at in keys:
        email = f"{prefix}@{SERVICE_EMAIL_DOMAIN}"
        active = revoked_at is None
        existing = connection.execute(sa.select(_users.c.id).where(_users.c.email == email)).scalar()
        if existing is not None:
            # Left by an earlier upgrade and downgrade: the same principal again.
            user_id = existing
            connection.execute(
                _users.update().where(_users.c.id == user_id).values(is_service_account=True, is_active=active, updated_at=now)
            )
        else:
            user_id = str(uuid.uuid4())
            connection.execute(
                _users.insert().values(
                    id=user_id,
                    email=email,
                    # No password matches it (app/core/security.py verify_password answers False).
                    hashed_password="!service-" + secrets.token_hex(16),
                    full_name=f"Application key: {str(name or '').strip()}"[:255],
                    is_active=active,
                    is_service_account=True,
                    created_at=now,
                    updated_at=now,
                )
            )
        connection.execute(_keys.update().where(_keys.c.id == key_id).values(service_user_id=user_id))


def downgrade() -> None:
    connection = op.get_bind()
    # Off, and kept: audit entries (append-only) may name them. A new upgrade links them again.
    connection.execute(_users.update().where(_users.c.is_service_account.is_(True)).values(is_active=False))
    op.drop_index("uq_gateway_app_keys_service_user", table_name="gateway_app_keys")
    with op.batch_alter_table("gateway_app_keys") as batch:
        batch.drop_column("service_user_id")
    with op.batch_alter_table("users") as batch:
        batch.drop_column("is_service_account")
