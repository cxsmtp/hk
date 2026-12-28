"""The private access gate from the server's command line (app/services/private_gate.py).

    python -m app.cli.private_gate new-setup-code   a new one-time setup code (24 hours), printed here once
    python -m app.cli.private_gate devices          the approved devices
    python -m app.cli.private_gate revoke-all       revoke every approved device (a new setup code is then needed)

In the one-container install: podman exec hawk-ai python -m app.cli.private_gate new-setup-code
Recorded in the audit log.
"""

from __future__ import annotations

import sys
from datetime import UTC, datetime

from app.services import private_gate


def _when(value: object) -> str:
    try:
        return datetime.fromtimestamp(float(value), tz=UTC).strftime("%Y-%m-%d %H:%M UTC")  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return "-"


def _audit(action: str, payload: dict) -> None:
    try:
        from app.db.session import SessionLocal
        from app.services.audit_service import write_audit_log

        with SessionLocal() as db:
            write_audit_log(db, tenant_id=None, actor_user_id=None, actor_type="system", action=action, resource_type="private_gate", resource_id="private-gate", payload={**payload, "via": "command line"})
            db.commit()
    except Exception as error:  # noqa: BLE001 - the command still did its work; say the audit failed
        print(f"! The audit log could not be written: {error}", file=sys.stderr)


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    command = args[0].strip() if args else ""
    if command == "new-setup-code":
        code = private_gate.new_setup_code()
        _audit("private_gate.setup_code.issued", {})
        print(f"Setup code: {code}")
        print("Valid for 24 hours, once. Enter it on the private access page of the browser to approve.")
        if not private_gate.enabled():
            print("Note: private access is off on this server (HAWK_PRIVATE_GATE is not on).")
        return 0
    if command == "devices":
        rows = private_gate.list_devices()
        if not rows:
            print("No approved devices.")
        for row in rows:
            print(f"{row['id']}  {row.get('name') or '-'}  last seen {_when(row.get('last_seen_at'))}  approved by {row.get('approved_by') or '-'}")
        return 0
    if command == "revoke-all":
        count = private_gate.revoke_all()
        _audit("private_gate.device.revoked_all", {"revoked": count})
        print(f"Revoked {count} device(s). Run new-setup-code to approve a browser again.")
        return 0
    print(__doc__.strip(), file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
