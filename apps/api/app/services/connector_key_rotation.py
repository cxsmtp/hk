"""Re-wrap every stored connector secret with the newest connector key (HAWK_CONNECTOR_KEYS, newest first).

What is re-wrapped: monitoring connectors, Microsoft 365 and Drive agent-access connections, red-team targets, alert
destinations, SIEM streams, model-endpoint credentials, people's authenticator secrets and the saved email password.
A value that no configured key opens is counted and left as it is (it never becomes readable by guessing). Each run
writes one system audit entry with the counts; secret values never appear in it.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from cryptography.fernet import InvalidToken
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models import (
    AISystemModelEndpoint,
    AlertDestination,
    Connector,
    DriveAgentAccessConnection,
    M365AgentAccessConnection,
    RedTeamTarget,
    SiemStream,
    User,
)
from app.services.connector_secret_service import key_index, key_passphrases, rotate_token

#: (label, model, column) for every database column that holds a value encrypted with the connector key.
SEALED_COLUMNS: tuple[tuple[str, Any, str], ...] = (
    ("connectors", Connector, "encrypted_secrets"),
    ("m365_agent_access_connections", M365AgentAccessConnection, "encrypted_secrets"),
    ("drive_agent_access_connections", DriveAgentAccessConnection, "encrypted_secrets"),
    ("redteam_targets", RedTeamTarget, "encrypted_secrets"),
    ("alert_destinations", AlertDestination, "encrypted_secrets"),
    ("siem_streams", SiemStream, "encrypted_secrets"),
    ("ai_system_model_endpoints", AISystemModelEndpoint, "credential_encrypted"),
    ("users", User, "mfa_secret"),
)


@dataclass
class RotationReport:
    keys: int = 0
    dry_run: bool = False
    rewrapped: int = 0
    current: int = 0
    unreadable: int = 0
    by_store: dict[str, dict[str, int]] = field(default_factory=dict)

    def count(self, store: str, outcome: str) -> None:
        bucket = self.by_store.setdefault(store, {"rewrapped": 0, "current": 0, "unreadable": 0})
        bucket[outcome] += 1
        setattr(self, outcome, getattr(self, outcome) + 1)

    def as_dict(self) -> dict[str, Any]:
        return {
            "keys": self.keys,
            "dry_run": self.dry_run,
            "rewrapped": self.rewrapped,
            "current": self.current,
            "unreadable": self.unreadable,
            "by_store": self.by_store,
        }


def _rewrap(value: str | None, store: str, report: RotationReport) -> str | None:
    """The value re-wrapped with the newest key, or None when it needs no change (already current, or unreadable)."""

    index = key_index(value)
    if index is None:
        report.count(store, "unreadable")
        return None
    if index == 0:
        report.count(store, "current")
        return None
    report.count(store, "rewrapped")
    try:
        return rotate_token(str(value))
    except InvalidToken:  # pragma: no cover - key_index just opened it
        return None


def _rewrap_mail_password(report: RotationReport, *, data_dir: Path | None, dry_run: bool) -> None:
    from app.services import mailer

    saved = mailer.read_saved(data_dir)
    smtp = saved.get("smtp") if isinstance(saved, dict) else None
    sealed = str((smtp or {}).get("password") or "") if isinstance(smtp, dict) else ""
    if not sealed:
        return
    fresh = _rewrap(sealed, "mail_settings", report)
    if fresh and not dry_run:
        smtp["password"] = fresh
        mailer._write_saved(saved, data_dir)  # noqa: SLF001 - same module family, keeps the file format in one place


def rotate_connector_keys(
    db: Session,
    *,
    dry_run: bool = False,
    actor_user_id: str | None = None,
    data_dir: Path | None = None,
    batch_size: int = 500,
) -> RotationReport:
    """Re-wrap every sealed value with the newest key. With dry_run nothing is written (the counts say what would be)."""

    report = RotationReport(keys=len(key_passphrases()), dry_run=dry_run)
    for store, model, column in SEALED_COLUMNS:
        attribute = getattr(model, column)
        last_id = None
        while True:
            query = select(model).where(attribute.is_not(None)).order_by(model.id).limit(batch_size)
            if last_id is not None:
                query = query.where(model.id > last_id)
            rows = list(db.execute(query).scalars())
            if not rows:
                break
            for row in rows:
                fresh = _rewrap(getattr(row, column), store, report)
                if fresh and not dry_run:
                    setattr(row, column, fresh)
            last_id = rows[-1].id
            if not dry_run:
                db.flush()
    _rewrap_mail_password(report, data_dir=data_dir, dry_run=dry_run)
    if not dry_run:
        from app.services.audit_service import write_audit_log

        write_audit_log(
            db,
            tenant_id=None,
            actor_user_id=actor_user_id,
            actor_type="user" if actor_user_id else "system",
            action="connector_keys.rotated",
            resource_type="connector_keys",
            resource_id="connector-secrets",
            payload=report.as_dict(),
        )
        db.commit()
    return report


def key_status(db: Session) -> dict[str, Any]:
    """How many sealed values each configured key opens (0 = newest), and how many none opens. Read only."""

    keys = len(key_passphrases())
    by_key = [0] * keys
    unreadable = 0
    for _store, model, column in SEALED_COLUMNS:
        attribute = getattr(model, column)
        for (value,) in db.execute(select(attribute).where(attribute.is_not(None))):
            index = key_index(value)
            if index is None:
                unreadable += 1
            else:
                by_key[index] += 1
    return {"keys": keys, "by_key": by_key, "unreadable": unreadable, "needs_rotation": any(by_key[1:])}
