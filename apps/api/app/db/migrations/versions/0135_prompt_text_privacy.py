"""Prompt text privacy (HK-00.03.73, app/services/activity_audit_service.py).

- prompt_payloads.prompt_length: the length of a prompt whose text is not kept (only its SHA-256 and length are).

prompt_payloads.raw_prompt keeps its type; from now on the application writes it encrypted (enc:v1:…), and only
when the organisation chose to keep prompt text (Settings → Prompt text). Rows written before this version are
left as they are: they are listed on that page, where an administrator can purge their text. Nothing is deleted
here. Idempotent: the column is added only when missing.
"""

from __future__ import annotations

from alembic import op
import sqlalchemy as sa


revision = "0135_prompt_text_privacy"
down_revision = "0134_defender_indicators"
branch_labels = None
depends_on = None


def upgrade() -> None:
    inspector = sa.inspect(op.get_bind())
    columns = {column["name"] for column in inspector.get_columns("prompt_payloads")}
    if "prompt_length" not in columns:
        with op.batch_alter_table("prompt_payloads") as batch_op:
            batch_op.add_column(sa.Column("prompt_length", sa.Integer(), nullable=True))


def downgrade() -> None:
    inspector = sa.inspect(op.get_bind())
    columns = {column["name"] for column in inspector.get_columns("prompt_payloads")}
    if "prompt_length" in columns:
        with op.batch_alter_table("prompt_payloads") as batch_op:
            batch_op.drop_column("prompt_length")
