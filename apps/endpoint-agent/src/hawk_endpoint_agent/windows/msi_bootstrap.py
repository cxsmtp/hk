"""User-mode Windows MSI tier: stage the enrolment at install, finish it in the service.

The MSI (packaging/windows/msi) installs three user-mode executables to
``%ProgramFiles%\\Hawk\\EndpointAgent`` and runs, as a deferred SYSTEM custom action
whose command line the installer does not log::

    hawk-endpoint-agent-runtime.exe --msi-stage-enrollment --config <ProgramData>\\...\\endpoint-agent.json
        --api-url [SERVER_URL] --security-profile [SECURITY_PROFILE] --enrollment-token [ENROLLMENT_TOKEN]

Staging (``stage``):

* takes over ``%ProgramData%\\Hawk`` and ``%ProgramData%\\Hawk\\EndpointAgent`` before any file is written there
  (secure_tree.take_over): owner SYSTEM, a protected SYSTEM + Administrators DACL, set through no-follow handles; a
  link anywhere refuses the install and anything a user created there beforehand is removed;
* writes the non-secret agent configuration (server, tenant, AI system, TPM/CNG key provider, the identity
  helper pinned to the digest the build recorded in ``hawk-agent-package.json``);
* keeps the one-time enrolment token in ``state\\enrollment-pending.json``, never in the configuration.

The service (``wait_until_enrolled``, called before the agent loop) exchanges the token for a hardware-bound
identity through the normal ``/endpoint-agent/enroll`` path, then deletes the token file. A token that is expired,
already used or refused is deleted as well; one that failed for a network reason is kept and retried until it
expires. ``state\\enrollment-status.json`` says where it stands, with reason codes only.

Every value that decides the identity comes from the server-issued token (tenant, AI system, optional endpoint id)
or from fixed install paths; nothing on the device chooses them.

This tier has no kernel driver. The kernel floor (minifilter + WFP) is the separate managed package
(scripts/windows/build_managed_agent.ps1), which needs a Microsoft-allocated altitude and Hardware Dev Center
signing; the MSI refuses to install over it.
"""

from __future__ import annotations

import base64
import binascii
import json
import ntpath
import os
import platform
import re
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from . import secure_tree

TOKEN_PREFIX = "hawkenr1."
PENDING_NAME = "enrollment-pending.json"
STATUS_NAME = "enrollment-status.json"
MARKER_NAME = "msi-install.json"
PACKAGE_MANIFEST_NAME = "hawk-agent-package.json"
MAX_TOKEN_LENGTH = 2048
SECURITY_PROFILES = ("bank", "development")
_ID = re.compile(r"^[A-Za-z0-9_.:-]{1,128}$")
_SECRET = re.compile(r"^[A-Za-z0-9_-]{20,256}$")
# Reason codes from enroll._SAFE_ENROLLMENT_ERRORS / _report_enrollment_failure that will never succeed on retry.
_FINAL_REASONS = {
    "authorization_invalid_or_expired",
    "identity_already_active",
    "identity_conflict",
    "unsupported_key_provider",
    "invalid_public_key",
    "identity_verification_failed",
    "identity_helper_untrusted",
    "identity_helper_missing",
    "request_validation_failed",
    "config_persistence_failed",
    "invalid_enrollment_response",
}


class StageError(ValueError):
    """Install-time refusal. The message is static and safe to show in the MSI log."""


@dataclass(frozen=True)
class MsiEnrollmentToken:
    authorization_id: str
    enrollment_code: str
    enrollment_nonce: str
    tenant_id: str
    ai_system_id: str
    endpoint_id: str
    expires_at: int

    def bundle(self) -> dict[str, str]:
        return {
            "authorization_id": self.authorization_id,
            "enrollment_code": self.enrollment_code,
            "enrollment_nonce": self.enrollment_nonce,
        }


def parse_token(token: str) -> MsiEnrollmentToken:
    """Decode the console's token (``hawkenr1.`` + base64url JSON). Raises StageError, never echoing the value."""

    text = str(token or "").strip()
    if not text.startswith(TOKEN_PREFIX) or len(text) > MAX_TOKEN_LENGTH:
        raise StageError("ENROLLMENT_TOKEN is not a Hawk AI endpoint enrolment token")
    body = text[len(TOKEN_PREFIX):]
    try:
        raw = json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))
    except (binascii.Error, ValueError, UnicodeDecodeError) as exc:
        raise StageError("ENROLLMENT_TOKEN is damaged; copy it again from the console") from exc
    if not isinstance(raw, dict):
        raise StageError("ENROLLMENT_TOKEN is damaged; copy it again from the console")
    fields = {key: str(raw.get(key) or "").strip() for key in ("a", "c", "n", "t", "s", "e")}
    try:
        expires_at = int(raw.get("x") or 0)
    except (TypeError, ValueError):
        expires_at = 0
    if not (_ID.match(fields["a"]) and _ID.match(fields["t"]) and _ID.match(fields["s"])):
        raise StageError("ENROLLMENT_TOKEN is damaged; copy it again from the console")
    if not (_SECRET.match(fields["c"]) and _SECRET.match(fields["n"])):
        raise StageError("ENROLLMENT_TOKEN is damaged; copy it again from the console")
    if fields["e"] and not _ID.match(fields["e"]):
        raise StageError("ENROLLMENT_TOKEN is damaged; copy it again from the console")
    if expires_at <= 0:
        raise StageError("ENROLLMENT_TOKEN is damaged; copy it again from the console")
    return MsiEnrollmentToken(
        authorization_id=fields["a"],
        enrollment_code=fields["c"],
        enrollment_nonce=fields["n"],
        tenant_id=fields["t"],
        ai_system_id=fields["s"],
        endpoint_id=fields["e"],
        expires_at=expires_at,
    )


def install_dir() -> Path:
    """Where the frozen runtime runs from (the MSI's INSTALLFOLDER)."""

    return Path(sys.executable).resolve().parent


def load_package_manifest(directory: Path) -> dict[str, Any]:
    try:
        raw = json.loads((directory / PACKAGE_MANIFEST_NAME).read_text(encoding="utf-8-sig"))
    except (OSError, ValueError) as exc:
        raise StageError("the package manifest is missing; reinstall the MSI") from exc
    if not isinstance(raw, dict) or raw.get("schema") != "hawk.windows-user-mode-package":
        raise StageError("the package manifest is invalid; reinstall the MSI")
    files = raw.get("files") if isinstance(raw.get("files"), dict) else {}
    helper = str(files.get("hawk-device-identity.exe") or "").lower()
    if not re.fullmatch(r"[0-9a-f]{64}", helper):
        raise StageError("the package manifest is invalid; reinstall the MSI")
    return raw


def secure_data_folder(data_dir: Path, *, ops: secure_tree.TreeOps | None = None) -> dict[str, int]:
    """SYSTEM-owned, SYSTEM + Administrators only, no links, nothing a user planted (see secure_tree)."""

    try:
        return secure_tree.take_over(data_dir, ops=ops)
    except secure_tree.TreeError as exc:
        raise StageError(str(exc)) from exc
    except (OSError, AttributeError, ValueError) as exc:  # ctypes/advapi32 failures included
        raise StageError("the data folder could not be locked to SYSTEM and Administrators") from exc


def _write(path: Path, payload: dict[str, Any]) -> None:
    from ..enroll import _write_secure

    _write_secure(path, json.dumps(payload, indent=2, sort_keys=True))


def write_status(state_dir: Path, status: str, reason: str = "", **extra: Any) -> None:
    _write(state_dir / STATUS_NAME, {"status": status, "reason": reason, "at": int(time.time()), **extra})


def read_status(state_dir: Path) -> dict[str, Any]:
    try:
        raw = json.loads((state_dir / STATUS_NAME).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return raw if isinstance(raw, dict) else {}


def _build_config(
    *,
    api_url: str,
    token: MsiEnrollmentToken,
    security_profile: str,
    helper_path: str,
    helper_sha256: str,
    hostname: str,
) -> dict[str, Any]:
    from ..config import AgentConfig, _stable_endpoint_id
    from ..enroll import _persisted_config

    cfg = AgentConfig(
        api_base_url=api_url,
        tenant_id=token.tenant_id,
        endpoint_id=token.endpoint_id or _stable_endpoint_id(hostname),
        default_ai_system_id=token.ai_system_id,
        deployment_mode="managed_machine",
        agent_mode="monitor",
        security_profile=security_profile,
        key_provider="windows_tpm_cng",
        identity_helper_path=helper_path,
        device_key_tag="HawkEndpointAgentDeviceKey",
        local_operator_changes_allowed=False,
        fail_secure_mode="warn",
    )
    cfg.identity_helper_sha256 = helper_sha256
    cfg.windows_native_enforcement_enabled = False
    cfg.proxy_enabled = False
    cfg.tls_intercept_enabled = False
    # The local control socket is a Unix-domain adapter (browser bridge, operator CLI); this tier ships neither.
    cfg.ipc_enabled = False
    return _persisted_config(cfg)


def stage(
    *,
    config_path: Path,
    api_url: str,
    token_text: str,
    security_profile: str,
    package_dir: Path | None = None,
    hostname: str | None = None,
    tree_ops: secure_tree.TreeOps | None = None,
    now: Callable[[], float] = time.time,
) -> dict[str, Any]:
    """The MSI custom action. Returns a summary without secrets; raises StageError to fail the install."""

    profile = str(security_profile or "bank").strip().lower()
    if profile not in SECURITY_PROFILES:
        raise StageError("SECURITY_PROFILE must be bank or development")
    url = str(api_url or "").strip().rstrip("/")
    if url and not re.fullmatch(r"https?://[A-Za-z0-9.\-]+(:\d{1,5})?(/[A-Za-z0-9._~/-]*)?", url):
        raise StageError("SERVER_URL must be the Hawk AI server address, e.g. https://hawk.example.com")
    if url and profile == "bank" and not url.lower().startswith("https://"):
        raise StageError("SERVER_URL must use https:// (the bank profile refuses plain HTTP)")

    directory = package_dir or install_dir()
    manifest = load_package_manifest(directory)
    if profile == "bank" and manifest.get("signed") is not True:
        raise StageError(
            "this MSI is unsigned: the bank profile needs the signed release "
            "(install it with SECURITY_PROFILE=development only for an evaluation)"
        )
    data_dir = config_path.parent
    state_dir = data_dir / "state"
    takeover = secure_data_folder(data_dir, ops=tree_ops)
    if secure_tree.is_reparse(state_dir):
        raise StageError("the Hawk data folder contains a link; delete C:\\ProgramData\\Hawk and install again")
    state_dir.mkdir(exist_ok=True)
    _write(data_dir / MARKER_NAME, {
        "schema": "hawk.windows-user-mode-install",
        "version": str(manifest.get("version") or ""),
        "signed": manifest.get("signed") is True,
        "security_profile": profile,
        "kernel_floor": False,
    })

    text = str(token_text or "").strip()
    if not text:
        if is_enrolled(config_path):
            write_status(state_dir, "enrolled", "kept_existing_identity")
            return {"ok": True, "staged": False, "reason": "kept_existing_identity", **takeover}
        write_status(state_dir, "awaiting_token", "no_enrollment_token")
        return {"ok": True, "staged": False, "reason": "no_enrollment_token", **takeover}
    if not url:
        raise StageError("SERVER_URL is required with ENROLLMENT_TOKEN")
    token = parse_token(text)
    if token.expires_at <= int(now()):
        raise StageError("ENROLLMENT_TOKEN has expired; make a new one in the console")

    helper_path = ntpath.join(str(directory), "hawk-device-identity.exe") if sys.platform == "win32" else str(
        directory / "hawk-device-identity.exe"
    )
    config = _build_config(
        api_url=url,
        token=token,
        security_profile=profile,
        helper_path=helper_path,
        helper_sha256=str(manifest["files"]["hawk-device-identity.exe"]).lower(),
        hostname=hostname or platform.node(),
    )
    _write(config_path, config)
    _write(state_dir / PENDING_NAME, {"token": text, "staged_at": int(now())})
    write_status(state_dir, "pending", "staged", expires_at=token.expires_at, endpoint_id=config["endpoint_id"])
    return {
        "ok": True,
        "staged": True,
        "endpoint_id": config["endpoint_id"],
        "expires_at": token.expires_at,
        **takeover,
    }


def _delete(path: Path) -> None:
    try:
        size = path.stat().st_size
        with path.open("r+b") as handle:
            handle.write(b"\0" * size)
            handle.flush()
            os.fsync(handle.fileno())
    except OSError:
        pass
    try:
        path.unlink()
    except FileNotFoundError:
        pass


def complete_pending(
    config_path: Path,
    *,
    enroll_fn: Callable[..., Any] | None = None,
    now: Callable[[], float] = time.time,
) -> str:
    """One attempt. Returns enrolled | pending | expired | failed | none."""

    state_dir = config_path.parent / "state"
    pending = state_dir / PENDING_NAME
    if not pending.exists():
        return "none"
    try:
        raw = json.loads(pending.read_text(encoding="utf-8"))
        token = parse_token(str(raw.get("token") or "")) if isinstance(raw, dict) else parse_token("")
    except (OSError, ValueError):
        _delete(pending)
        write_status(state_dir, "failed", "pending_token_unreadable")
        return "failed"
    if token.expires_at <= int(now()):
        _delete(pending)
        write_status(state_dir, "expired", "enrollment_token_expired")
        return "expired"
    if enroll_fn is None:
        from ..auth.session import EnrollmentBundle
        from ..enroll import enroll_existing_config

        def enroll_fn(**kwargs: Any) -> Any:
            return enroll_existing_config(
                config_path=kwargs["config_path"],
                enrollment_bundle=EnrollmentBundle.from_mapping(kwargs["bundle"]),
            )

    bundle = token.bundle()
    try:
        report = enroll_fn(config_path=config_path, bundle=bundle).as_dict()
    finally:
        bundle.clear()
    if report.get("ok"):
        _delete(pending)
        write_status(state_dir, "enrolled", "")
        return "enrolled"
    failed = [step for step in report.get("steps") or [] if step.get("status") == "failed"]
    reason = next((str(step.get("reason")) for step in failed if step.get("reason")), "") or (
        "configuration_invalid" if any(step.get("step") == "config" for step in failed) else "enrollment_failed"
    )
    if reason in _FINAL_REASONS or reason in {"configuration_invalid", "enrollment_failed"}:
        _delete(pending)
        write_status(state_dir, "failed", reason)
        return "failed"
    write_status(state_dir, "pending", reason, expires_at=token.expires_at)
    return "pending"


def is_enrolled(config_path: Path) -> bool:
    """The configuration holds the enrolled key's thumbprint (enroll.py writes it only after the server accepted)."""

    try:
        raw = json.loads(config_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return False
    thumbprint = str(raw.get("ipc_trusted_device_thumbprint") or "") if isinstance(raw, dict) else ""
    return bool(re.fullmatch(r"[0-9a-f]{64}", thumbprint))


def is_msi_install(config_path: Path) -> bool:
    return (config_path.parent / MARKER_NAME).is_file()


def wait_until_enrolled(
    config_path: Path,
    *,
    enroll_fn: Callable[..., Any] | None = None,
    sleep: Callable[[float], None] = time.sleep,
    now: Callable[[], float] = time.time,
    max_rounds: int | None = None,
) -> bool:
    """Block the service until this endpoint holds an identity. Returns True once enrolled.

    With no token (installed offline, or the token was used up or refused) the service stays running and says so in
    enrollment-status.json; installing the MSI again with a new ENROLLMENT_TOKEN restarts it.
    """

    delay = 30.0
    rounds = 0
    state_dir = config_path.parent / "state"
    while True:
        result = complete_pending(config_path, enroll_fn=enroll_fn, now=now)
        if result == "enrolled":
            return True
        if result == "none":
            if is_enrolled(config_path):
                return True
            if read_status(state_dir).get("status") not in {"failed", "expired", "awaiting_token"}:
                write_status(state_dir, "awaiting_token", "no_enrollment_token")
        rounds += 1
        if max_rounds is not None and rounds >= max_rounds:
            return False
        sleep(delay if result == "pending" else 300.0)
        delay = min(delay * 2, 600.0) if result == "pending" else 30.0


DEVICE_KEY_NAME = "HawkEndpointAgentDeviceKey"


def delete_device_key(
    package_dir: Path | None = None,
    *,
    runner: Callable[[list[str]], int] | None = None,
) -> str:
    """Best effort: delete the TPM/CNG device key with the installed identity helper. Returns a reason code."""

    directory = package_dir or install_dir()
    helper = directory / "hawk-device-identity.exe"
    try:
        manifest = load_package_manifest(directory)
    except StageError:
        return "device_key_helper_manifest_missing"
    if not helper.is_file() or secure_tree.is_reparse(helper):
        return "device_key_helper_missing"
    import hashlib

    digest = hashlib.sha256(helper.read_bytes()).hexdigest()
    if digest != str(manifest["files"]["hawk-device-identity.exe"]).lower():
        return "device_key_helper_untrusted"
    if runner is None:

        def runner(argv: list[str]) -> int:
            return subprocess.run(argv, capture_output=True, timeout=60, check=False).returncode

    try:
        code = runner([str(helper), "destroy", DEVICE_KEY_NAME])
    except (OSError, subprocess.SubprocessError):
        return "device_key_delete_failed"
    # The helper exits 5 when there is no key (never enrolled, or already gone).
    return {0: "device_key_deleted", 5: "device_key_absent"}.get(code, "device_key_delete_failed")


def remove_data(data_dir: Path, *, key_runner: Callable[[list[str]], int] | None = None,
                package_dir: Path | None = None) -> dict[str, str]:
    """Uninstall (not upgrade): the device key, the configuration, the token if any, and the state.

    Nothing is followed: a junction or symbolic link is removed as a link (secure_tree.remove_tree). The empty
    ``Hawk`` parent goes too. The server-side identity stays until an administrator revokes it in the console.
    """

    key = delete_device_key(package_dir, runner=key_runner) if sys.platform == "win32" or key_runner else "skipped"
    pending = data_dir / "state" / PENDING_NAME
    if not any(secure_tree.is_reparse(path) for path in (data_dir, pending.parent, pending)) and pending.is_file():
        _delete(pending)
    try:
        secure_tree.remove_tree(data_dir)
    except OSError:
        pass
    if data_dir.parent.name.lower() == "hawk":
        try:
            os.rmdir(data_dir.parent)  # only when empty
        except OSError:
            pass
    return {"device_key": key}
