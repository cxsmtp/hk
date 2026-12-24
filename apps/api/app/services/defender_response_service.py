"""Microsoft Defender for Endpoint response actions from Hawk AI findings (HK-00.03.76).

Off until an administrator turns it on per Defender connector ("Response actions"), and never automatic: every action
is requested by one administrator and runs only when an administrator approves it (a second administrator unless
"Allow the requester to approve" is on). The approved action passes Hawk AI's execution-authority seam
("defender.machine_action", like the endpoint and remediation seams) before the call to Defender.

The device is never chosen by the request: the request names a device of Hawk AI's own copy of the Defender device
list (connector items of type "device", this tenant and this connector), or a Hawk AI finding whose enrolled Hawk AI
device carries a Microsoft Entra device id that exactly one Defender device has (aadDeviceId). A host name reported by a
device never chooses the target. Defender's machine id (40 hexadecimal characters) comes from that row and nothing else.

Who may approve is fixed when the action is asked for ("Allow the requester to approve" is copied onto the request),
and the request's parameters are sealed by a hash then and checked again at approval. Approving moves the request to
"approving" with a conditional update before anything is sent, so two approvals of the same request run it once, and
a partial unique index keeps one open request per connector, device and action.

Machine actions (Defender for Endpoint API, learn.microsoft.com/defender-endpoint/api/…; checked December 2026):

- isolate (selective or full)           POST /api/machines/{id}/isolate                {Comment, IsolationType}  Machine.Isolate
- release_isolation                     POST /api/machines/{id}/unisolate              {Comment}                 Machine.Isolate
- restrict_app_execution                POST /api/machines/{id}/restrictCodeExecution  {Comment}                 Machine.RestrictExecution
- remove_app_restriction                POST /api/machines/{id}/unrestrictCodeExecution {Comment}                Machine.RestrictExecution
- antivirus_scan (quick or full)        POST /api/machines/{id}/runAntiVirusScan       {Comment, ScanType}       Machine.Scan
- collect_investigation_package         POST /api/machines/{id}/collectInvestigationPackage {Comment}            Machine.CollectForensics

Each answers a machineAction whose status (Pending, InProgress, Succeeded, Failed, TimeOut, Cancelled) Hawk AI reads
with GET /api/machineactions/{id} (Machine.Read.All) until it is final. Each step is an evidence node and an audit entry.
"""

from __future__ import annotations

import logging
import re
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.db.models.connector_push import DefenderResponseAction
from app.db.models.monitoring import Connector, ConnectorItem

logger = logging.getLogger(__name__)

SEAM_REF = "defender.machine_action"
_MACHINE_ID_RE = re.compile(r"^[0-9a-f]{40}$")
_ACTION_ID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")

#: Hawk AI's action → (Defender path, permission, label, body extras allowed).
ACTIONS: dict[str, dict[str, Any]] = {
    "isolate": {"path": "isolate", "permission": "Machine.Isolate", "label": "Isolate device"},
    "release_isolation": {"path": "unisolate", "permission": "Machine.Isolate", "label": "Release from isolation"},
    "restrict_app_execution": {"path": "restrictCodeExecution", "permission": "Machine.RestrictExecution", "label": "Restrict app execution"},
    "remove_app_restriction": {"path": "unrestrictCodeExecution", "permission": "Machine.RestrictExecution", "label": "Remove app restriction"},
    "antivirus_scan": {"path": "runAntiVirusScan", "permission": "Machine.Scan", "label": "Run antivirus scan"},
    "collect_investigation_package": {"path": "collectInvestigationPackage", "permission": "Machine.CollectForensics", "label": "Collect investigation package"},
}
#: What undoes an action (shown on the action, offered as the next request).
REVERSES = {"isolate": "release_isolation", "restrict_app_execution": "remove_app_restriction"}
PERMISSIONS = sorted({spec["permission"] for spec in ACTIONS.values()})
OPEN_STATES = ("pending_approval", "approving", "submitted", "in_progress")
PARAMETER_DOMAIN = "hawk:defender-machine-action:v1"
APPROVAL_DOMAIN = "hawk:defender-machine-action-approved:v1"
FINAL_MDE = {"Succeeded": "succeeded", "Failed": "failed", "TimeOut": "timed_out", "Cancelled": "cancelled"}
RUNNING_MDE = {"Pending": "submitted", "InProgress": "in_progress"}


class ResponseActionError(Exception):
    def __init__(self, message: str, *, status: int = 400) -> None:
        super().__init__(message)
        self.message = message
        self.status = status


def _now() -> datetime:
    return datetime.now(timezone.utc)


# ── Settings ─────────────────────────────────────────────────────────────────────────────────────────────────────


def settings_of(connector_config: dict[str, Any] | None) -> dict[str, Any]:
    raw = (connector_config or {}).get("defender_response")
    raw = raw if isinstance(raw, dict) else {}

    def flag(key: str, default: bool) -> bool:
        value = raw.get(key, default)
        return value if isinstance(value, bool) else str(value).strip().lower() in {"1", "true", "yes", "on"}

    allowed = raw.get("allowed_actions")
    allowed = [a for a in allowed if a in ACTIONS] if isinstance(allowed, list) else list(ACTIONS)
    return {"enabled": flag("enabled", False), "allow_self_approval": flag("allow_self_approval", False), "allowed_actions": allowed}


def clean_settings(payload: dict[str, Any], current: dict[str, Any] | None = None) -> dict[str, Any]:
    merged = settings_of({"defender_response": current or {}})
    unknown = set(payload) - {"enabled", "allow_self_approval", "allowed_actions"}
    if unknown:
        raise ValueError(f"Unknown setting: {', '.join(sorted(unknown))}")
    for key in ("enabled", "allow_self_approval"):
        if key in payload and payload[key] is not None:
            if not isinstance(payload[key], bool):
                raise ValueError(f"{key} must be true or false")
            merged[key] = payload[key]
    if "allowed_actions" in payload and payload["allowed_actions"] is not None:
        actions = payload["allowed_actions"]
        if not isinstance(actions, list) or any(a not in ACTIONS for a in actions):
            raise ValueError(f"allowed_actions: each one of {', '.join(ACTIONS)}")
        merged["allowed_actions"] = list(dict.fromkeys(actions))
    return merged


# ── Which device ─────────────────────────────────────────────────────────────────────────────────────────────────


def _devices(db: Session, connector: Connector) -> list[ConnectorItem]:
    return list(
        db.scalars(
            select(ConnectorItem).where(
                ConnectorItem.tenant_id == connector.tenant_id, ConnectorItem.connector_id == connector.id, ConnectorItem.item_type == "device"
            )
        ).all()
    )


def _machine_of(item: ConnectorItem) -> tuple[str, str]:
    details = dict(item.details or {})
    machine_id = str(details.get("id") or item.external_id or "").strip().lower()
    if not _MACHINE_ID_RE.match(machine_id):
        raise ResponseActionError("This Defender device has no Defender machine id Hawk AI can use; pull the connector again.")
    return machine_id, str(details.get("computerDnsName") or item.title or "")[:255]


def resolve_device(db: Session, *, connector: Connector, device_id: str | None = None, finding_id: str | None = None) -> tuple[str, str, str | None]:
    """(machine id, device name, finding id) from Hawk AI's own records of this tenant and connector."""

    if bool(device_id) == bool(finding_id):
        raise ResponseActionError("Name either the Defender device (device_id) or the Hawk AI finding (finding_id).")
    devices = _devices(db, connector)
    if device_id:
        wanted = str(device_id).strip().lower()
        for item in devices:
            if str(item.external_id or "").strip().lower() == wanted or str((item.details or {}).get("id") or "").strip().lower() == wanted:
                machine_id, name = _machine_of(item)
                return machine_id, name, None
        raise ResponseActionError("Defender device not found in this connector's device list.", status=404)

    from app.db.models.activity_audit import DeploymentEndpoint
    from app.db.models.finding import Finding
    from app.services.defender_coverage_service import normalize_entra_id

    finding = db.scalar(select(Finding).where(Finding.finding_id == str(finding_id), Finding.tenant_id == connector.tenant_id))
    if finding is None:
        raise ResponseActionError("Finding not found.", status=404)
    # The finding's device is Hawk AI's own enrolled device (the endpoint id the agent signs in with), never the host
    # name the device reports: a host name is chosen on the device and can name any other machine.
    reported = str(finding.machine_id or "").strip()
    if not reported:
        raise ResponseActionError("This finding names no device.")
    endpoint = db.scalar(
        select(DeploymentEndpoint).where(DeploymentEndpoint.tenant_id == connector.tenant_id, DeploymentEndpoint.endpoint_id == reported[:64])
    )
    entra = normalize_entra_id((endpoint.metadata_json or {}).get("entra_device_id")) if endpoint is not None and endpoint.status != "revoked" else ""
    if entra:
        matches = [item for item in devices if normalize_entra_id((item.details or {}).get("aadDeviceId")) == entra]
        if len(matches) == 1:
            machine_id, name = _machine_of(matches[0])
            return machine_id, name, finding.finding_id
        if len(matches) > 1:
            raise ResponseActionError("More than one Defender device has this device's Microsoft Entra device id: name the device instead.", status=409)
    # No binding Hawk AI can trust: the administrator names the Defender device. A Defender device whose full DNS name
    # is exactly the reported name is offered as a hint, never chosen.
    wanted = reported.lower().rstrip(".")
    hints = [item for item in devices if str((item.details or {}).get("computerDnsName") or "").strip().lower().rstrip(".") == wanted]
    hint = f" Defender has a device named {_machine_of(hints[0])[1]}: check it is this one and name it." if len(hints) == 1 else ""
    raise ResponseActionError(
        "Hawk AI cannot tie this finding to a Defender device by its Microsoft Entra device id (the device is not enrolled with one, "
        "or Defender has no device with it): name the Defender device (device_id)." + hint,
        status=409,
    )


# ── Request, approve, reject ─────────────────────────────────────────────────────────────────────────────────────


def _clean_params(action: str, params: dict[str, Any] | None) -> dict[str, Any]:
    params = dict(params or {})
    if action == "isolate":
        isolation = str(params.get("isolation_type") or "Selective")
        if isolation not in {"Selective", "Full"}:
            raise ResponseActionError("isolation_type must be Selective or Full.")
        return {"isolation_type": isolation}
    if action == "antivirus_scan":
        scan = str(params.get("scan_type") or "Quick")
        if scan not in {"Quick", "Full"}:
            raise ResponseActionError("scan_type must be Quick or Full.")
        return {"scan_type": scan}
    if params:
        raise ResponseActionError(f"{ACTIONS[action]['label']} takes no options.")
    return {}


def _evidence(db: Session, row: DefenderResponseAction, *, step: str, extra: dict[str, Any] | None = None) -> str:
    from app.services.evidence_service import create_evidence_node

    node = create_evidence_node(
        db,
        tenant_id=row.tenant_id,
        node_type="defender_response_action",
        signal_type=f"connector.microsoft_defender.response.{step}",
        label=f"Defender response action {step}: {ACTIONS[row.action]['label']} on {row.device_name or row.machine_id}",
        payload={
            "action_id": row.id,
            "connector_id": row.connector_id,
            "machine_id": row.machine_id,
            "device_name": row.device_name,
            "action": row.action,
            "params": row.params,
            "finding_id": row.finding_id,
            "state": row.state,
            "mde_action_id": row.mde_action_id,
            "mde_status": row.mde_status,
            **(extra or {}),
        },
    )
    return node.id


def _audit(db: Session, row: DefenderResponseAction, *, action: str, actor_user_id: str | None, extra: dict[str, Any] | None = None) -> None:
    from app.services.audit_service import write_audit_log

    write_audit_log(
        db,
        tenant_id=row.tenant_id,
        actor_user_id=actor_user_id,
        actor_type="user" if actor_user_id else "system",
        action=action,
        resource_type="defender_response_action",
        resource_id=row.id,
        payload={"connector_id": row.connector_id, "machine_id": row.machine_id, "action": row.action, "params": row.params, "state": row.state, **(extra or {})},
    )


def request_action(
    db: Session,
    *,
    connector: Connector,
    action: str,
    device_id: str | None,
    finding_id: str | None,
    comment: str,
    params: dict[str, Any] | None,
    actor_user_id: str | None,
) -> DefenderResponseAction:
    settings = settings_of(connector.config)
    if not settings["enabled"]:
        raise ResponseActionError("Response actions are off for this Defender connector (Response actions → turn on).", status=409)
    if action not in ACTIONS:
        raise ResponseActionError(f"action must be one of {', '.join(ACTIONS)}.")
    if action not in settings["allowed_actions"]:
        raise ResponseActionError(f"{ACTIONS[action]['label']} is not allowed on this connector.", status=403)
    text = " ".join(str(comment or "").split())
    if not 3 <= len(text) <= 1000:
        raise ResponseActionError("Say why, in 3 to 1000 characters (Defender shows the comment on the action).")
    clean = _clean_params(action, params)
    machine_id, device_name, finding = resolve_device(db, connector=connector, device_id=device_id, finding_id=finding_id)
    open_row = db.scalar(
        select(DefenderResponseAction).where(
            DefenderResponseAction.tenant_id == connector.tenant_id,
            DefenderResponseAction.connector_id == connector.id,
            DefenderResponseAction.machine_id == machine_id,
            DefenderResponseAction.action == action,
            DefenderResponseAction.state.in_(OPEN_STATES),
        )
    )
    if open_row is not None:
        raise ResponseActionError("The same action on this device is already waiting or running.", status=409)
    row = DefenderResponseAction(
        tenant_id=connector.tenant_id,
        connector_id=connector.id,
        machine_id=machine_id,
        device_name=device_name,
        action=action,
        params=clean,
        comment=text,
        finding_id=finding,
        requested_by=actor_user_id,
        requested_at=_now(),
        state="pending_approval",
        allow_self_approval=bool(settings["allow_self_approval"]),
    )
    row.parameter_hash = parameter_hash(row)
    try:
        with db.begin_nested():
            db.add(row)
            db.flush()
    except IntegrityError:
        raise ResponseActionError("The same action on this device is already waiting or running.", status=409) from None
    row.evidence_node_id = _evidence(db, row, step="requested")
    _audit(db, row, action="defender.response.requested", actor_user_id=actor_user_id)
    return row


def _row(db: Session, connector: Connector, action_id: str) -> DefenderResponseAction:
    row = db.scalar(
        select(DefenderResponseAction).where(
            DefenderResponseAction.id == str(action_id), DefenderResponseAction.tenant_id == connector.tenant_id, DefenderResponseAction.connector_id == connector.id
        )
    )
    if row is None:
        raise ResponseActionError("Response action not found.", status=404)
    return row


def reject_action(db: Session, *, connector: Connector, action_id: str, actor_user_id: str | None, reason: str = "") -> DefenderResponseAction:
    row = _row(db, connector, action_id)
    if row.state != "pending_approval":
        raise ResponseActionError("Only an action waiting for approval can be rejected.", status=409)
    rejected_at = _now()
    done = db.execute(
        update(DefenderResponseAction)
        .where(DefenderResponseAction.id == row.id, DefenderResponseAction.tenant_id == row.tenant_id, DefenderResponseAction.state == "pending_approval")
        .values(state="rejected", error=" ".join(str(reason or "").split())[:500], updated_at=rejected_at)
        .execution_options(synchronize_session=False)
    )
    if done.rowcount != 1:
        raise ResponseActionError("Only an action waiting for approval can be rejected.", status=409)
    db.refresh(row)
    _evidence(db, row, step="rejected", extra={"by": actor_user_id})
    _audit(db, row, action="defender.response.rejected", actor_user_id=actor_user_id, extra={"reason": row.error})
    return row


def parameter_hash(row: DefenderResponseAction) -> str:
    """What the request asks Defender to do, sealed when it is asked for and checked again when it is approved."""

    from app.services.action_integrity.canonical_v2 import domain_hash

    return domain_hash(
        PARAMETER_DOMAIN,
        {"tenant": row.tenant_id, "connector": row.connector_id, "machine": row.machine_id, "action": row.action, "body": _body(row), "requested_by": row.requested_by or ""},
    )


def _body(row: DefenderResponseAction) -> dict[str, Any]:
    body: dict[str, Any] = {"Comment": f"Hawk AI: {row.comment}"[:1000]}
    if row.action == "isolate":
        body["IsolationType"] = row.params.get("isolation_type", "Selective")
    if row.action == "antivirus_scan":
        body["ScanType"] = row.params.get("scan_type", "Quick")
    return body


def _client(connector: Connector, secrets: dict[str, Any], destination_policy: Any) -> Any:
    from app.services.defender_endpoint_service import DefenderEndpointError, client_from_connector

    try:
        return client_from_connector(dict(connector.config or {}), secrets, destination_policy=destination_policy)
    except DefenderEndpointError as exc:
        raise ResponseActionError(exc.message, status=409) from None


def approve_action(
    db: Session, *, connector: Connector, action_id: str, actor_user_id: str | None, secrets: dict[str, Any], destination_policy: Any, client: Any = None
) -> DefenderResponseAction:
    """Run an approved action: through the execution-authority seam, then Defender's machine action API."""

    from app.services.action_integrity.canonical_v2 import domain_hash
    from app.services.action_integrity.execution_authority import install_generic_seam_authority, invoke_final_seam
    from app.services.defender_endpoint_service import DefenderEndpointError

    settings = settings_of(connector.config)
    row = _row(db, connector, action_id)
    if row.state != "pending_approval":
        raise ResponseActionError("This action is not waiting for approval.", status=409)
    if not settings["enabled"] or row.action not in settings["allowed_actions"]:
        raise ResponseActionError("Response actions (or this action) were turned off since the request.", status=409)
    if not actor_user_id:
        raise ResponseActionError("An administrator approves response actions.", status=403)
    # Who may approve was fixed when the action was asked for: turning "Allow the requester to approve" on later does
    # not let the requester approve a request made while it was off.
    if (not row.requested_by or row.requested_by == actor_user_id) and not row.allow_self_approval:
        raise ResponseActionError("Another administrator approves this action (Allow the requester to approve was off when it was asked for).", status=403)
    if not _MACHINE_ID_RE.match(row.machine_id):
        raise ResponseActionError("The stored Defender machine id is not one Hawk AI uses.", status=409)
    if not row.parameter_hash or row.parameter_hash != parameter_hash(row):
        raise ResponseActionError("This request changed after it was asked for; reject it and ask again.", status=409)
    path = f"/api/machines/{row.machine_id}/{ACTIONS[row.action]['path']}"
    body = _body(row)
    approved_at = _now()
    owned = client is None
    client = client or _client(connector, secrets, destination_policy)  # refused before the request is claimed

    # Claim the request: only one approval moves it out of pending_approval, and it is saved before Defender is called,
    # so a second approval (another tab, another administrator, a retry) finds it taken and sends nothing.
    claimed = db.execute(
        update(DefenderResponseAction)
        .where(
            DefenderResponseAction.id == row.id,
            DefenderResponseAction.tenant_id == row.tenant_id,
            DefenderResponseAction.state == "pending_approval",
        )
        .values(state="approving", approved_by=actor_user_id, approved_at=approved_at, updated_at=approved_at)
        .execution_options(synchronize_session=False)
    )
    if claimed.rowcount != 1:
        db.rollback()
        if owned:
            client.close()
        raise ResponseActionError("This action is not waiting for approval.", status=409)
    db.commit()
    db.refresh(row)

    def executor() -> dict[str, Any]:
        return client.post(path, body, part="machineactions")

    try:
        install_generic_seam_authority(
            db,
            tenant_id=row.tenant_id,
            seam_ref=SEAM_REF,
            action_id=f"defender:{row.id}",
            chain_id=row.connector_id,
            actor_principal=f"user:{actor_user_id}",
            executing_principal="service:defender-response",
            operation=row.action,
            tool_or_service_ref=f"mde:machineactions:{ACTIONS[row.action]['path']}",
            # The authority is bound to the sealed request and to the human approval of it (who asked, who approved).
            parameter_hash=domain_hash(
                APPROVAL_DOMAIN,
                {"request": row.parameter_hash, "requested_by": row.requested_by or "", "approved_by": actor_user_id, "approved_at": approved_at.isoformat()},
            ),
            target_ref=f"mde-machine:{row.machine_id}",
        )
        answer = invoke_final_seam(db, seam_ref=SEAM_REF, executor=executor)
    except DefenderEndpointError as exc:
        row.state = "failed"
        row.error = exc.message.replace("machineactions:", f"{ACTIONS[row.action]['label']}:")
        if exc.status == 403 and not exc.licence:
            row.error = f"{ACTIONS[row.action]['label']}: Missing {ACTIONS[row.action]['permission']} (WindowsDefenderATP application permission, admin consent)."
        if exc.status == 400 and "already" in exc.message.lower():
            row.error = f"{exc.message} (Defender refuses an action of the same kind while one is running on the device.)"
        answer = None
    except PermissionError as exc:
        row.state = "failed"
        row.error = f"Hawk AI's execution authority refused the action: {exc}"
        answer = None
    except Exception as exc:  # noqa: BLE001 - the request never stays "approving"; the type is enough
        logger.warning("Defender response action failed: %s", type(exc).__name__)
        row.state = "failed"
        row.error = f"{ACTIONS[row.action]['label']}: Defender could not be reached ({type(exc).__name__}); check the action in Defender before asking again."
        answer = None
    finally:
        if owned:
            try:
                client.close()
            except Exception:  # noqa: BLE001
                pass
    if answer is not None:
        _apply_status(row, answer)
    row.updated_at = _now()
    _evidence(db, row, step="approved", extra={"approved_by": actor_user_id, "error": row.error})
    _audit(db, row, action="defender.response.approved", actor_user_id=actor_user_id, extra={"mde_action_id": row.mde_action_id, "error": row.error[:300]})
    return row


def _apply_status(row: DefenderResponseAction, answer: Any) -> None:
    answer = answer if isinstance(answer, dict) else {}
    action_id = str(answer.get("id") or "").strip().lower()
    if action_id and _ACTION_ID_RE.match(action_id):
        row.mde_action_id = action_id
    status_text = str(answer.get("status") or "")
    row.mde_status = status_text[:32]
    if status_text in FINAL_MDE:
        row.state = FINAL_MDE[status_text]
    elif status_text in RUNNING_MDE or row.mde_action_id:
        row.state = RUNNING_MDE.get(status_text, "submitted")
    else:
        row.state = "failed"
        row.error = "Defender accepted the request but answered no machine action id."
    if row.state == "failed" and not row.error:
        row.error = str(answer.get("errorHResult") or answer.get("cancellationComment") or "Defender says the action failed.")[:500]


def poll_action(db: Session, *, connector: Connector, action_id: str, secrets: dict[str, Any], destination_policy: Any, client: Any = None) -> DefenderResponseAction:
    """Read the action's status in Defender (its id from Hawk AI's own row); an evidence node when it changes."""

    from app.services.defender_endpoint_service import DefenderEndpointError

    row = _row(db, connector, action_id)
    if row.state not in {"submitted", "in_progress"} or not row.mde_action_id:
        return row
    if not _ACTION_ID_RE.match(row.mde_action_id):
        raise ResponseActionError("The stored Defender action id is not one Hawk AI uses.", status=409)
    owned = client is None
    client = client or _client(connector, secrets, destination_policy)
    before = (row.state, row.mde_status)
    try:
        answer = client.get(f"/api/machineactions/{row.mde_action_id}", part="machineactions")
        _apply_status(row, answer)
    except DefenderEndpointError as exc:
        row.error = exc.message.replace("machineactions:", "Machine action status:")
        if exc.status == 403 and not exc.licence:
            row.error = "Machine action status: Missing Machine.Read.All (WindowsDefenderATP application permission, admin consent)."
    finally:
        if owned:
            try:
                client.close()
            except Exception:  # noqa: BLE001
                pass
    row.last_polled_at = _now()
    if (row.state, row.mde_status) != before:
        row.updated_at = row.last_polled_at
        _evidence(db, row, step=row.state)
        if row.state in FINAL_MDE.values():
            _audit(db, row, action=f"defender.response.{row.state}", actor_user_id=None)
    return row


def poll_open(db: Session, *, connector: Connector, secrets: dict[str, Any], destination_policy: Any, limit: int = 50) -> int:
    """After each Defender pull: read the status of the actions still running (one client for all)."""

    rows = db.scalars(
        select(DefenderResponseAction).where(
            DefenderResponseAction.tenant_id == connector.tenant_id,
            DefenderResponseAction.connector_id == connector.id,
            DefenderResponseAction.state.in_(("submitted", "in_progress")),
        ).limit(limit)
    ).all()
    if not rows:
        return 0
    try:
        client = _client(connector, secrets, destination_policy)
    except ResponseActionError:
        return 0
    try:
        for row in rows:
            try:
                poll_action(db, connector=connector, action_id=row.id, secrets=secrets, destination_policy=destination_policy, client=client)
            except ResponseActionError:
                continue
    finally:
        client.close()
    return len(rows)


def public(row: DefenderResponseAction) -> dict[str, Any]:
    return {
        "id": row.id,
        "action": row.action,
        "label": ACTIONS[row.action]["label"],
        "permission": ACTIONS[row.action]["permission"],
        "reverse": REVERSES.get(row.action),
        "machine_id": row.machine_id,
        "device_name": row.device_name,
        "params": row.params,
        "comment": row.comment,
        "finding_id": row.finding_id,
        "state": row.state,
        "mde_action_id": row.mde_action_id,
        "mde_status": row.mde_status,
        "error": row.error,
        "requested_by": row.requested_by,
        "allow_self_approval": bool(row.allow_self_approval),
        "requested_at": row.requested_at.isoformat() if row.requested_at else None,
        "approved_by": row.approved_by,
        "approved_at": row.approved_at.isoformat() if row.approved_at else None,
        "last_polled_at": row.last_polled_at.isoformat() if row.last_polled_at else None,
        "evidence_node_id": row.evidence_node_id,
    }


def overview(db: Session, *, connector: Connector, limit: int = 200) -> dict[str, Any]:
    rows = db.scalars(
        select(DefenderResponseAction)
        .where(DefenderResponseAction.tenant_id == connector.tenant_id, DefenderResponseAction.connector_id == connector.id)
        .order_by(DefenderResponseAction.requested_at.desc())
        .limit(limit)
    ).all()
    return {
        "settings": settings_of(connector.config),
        "actions": {key: {"label": spec["label"], "permission": spec["permission"], "reverse": REVERSES.get(key)} for key, spec in ACTIONS.items()},
        "permissions": PERMISSIONS,
        "pending": sum(1 for r in rows if r.state == "pending_approval"),
        "running": sum(1 for r in rows if r.state in {"approving", "submitted", "in_progress"}),
        "items": [public(r) for r in rows],
    }
