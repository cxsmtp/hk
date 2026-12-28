"""The private access gate: an approved-device check in front of everything Hawk AI serves (HAWK_PRIVATE_GATE=on).

For an installation that only its owner should be able to reach (a personal Hawk AI on a public address). Off by
default. When it is on, the front proxy (app/services/https_proxy.py) asks the API, before every request, whether this
browser is an approved device (Caddy ``forward_auth`` → ``GET /private-gate/check``). An unapproved browser only ever
sees a minimal page with no product name or version (``/__gate/``); Hawk AI's own sign-in, with MFA, is behind it.

How a device is approved:
- The first one, with the one-time setup code printed in the server log at start-up next to the first administrator's
  sign-in (and kept in ``<HAWK_DATA_DIR>/private-gate-setup-code.txt``, 0600). Single use, valid for 24 hours, a new
  one with ``python -m app.cli.private_gate new-setup-code``. Five wrong codes in a row lock the code for 15 minutes;
  twenty burn it (a new one is then needed from the command line).
- Every other one, from a device that is already approved: the new browser shows a request code, and an administrator
  approves or denies it in Settings → Private access. If a mail server is set, the request page can also email the
  administrators a single-use approval link (valid 30 minutes).

An approved device holds a cookie (``__Host-hk_gate``: Secure, HttpOnly, SameSite=Lax, 180 days) signed with a key kept
in ``<HAWK_DATA_DIR>/private-gate/key`` (0600, rotatable). The cookie names a device in the gate's state, so a device
can be renamed, revoked, or all of them revoked at once; a revoked device's cookie stops working at its next request.

Machines that are not browsers (the browser extension, the endpoint agent, the MCP proxy, applications calling the
gateway) keep working behind the gate, by this rule: a request to the API (``/api/...``) passes the gate only when it
carries a credential the API recognises as valid here and now — an enrolled extension device's credential on one of
the extension's own routes, an application key on a gateway route, an endpoint agent's access token, or a signed-in
user's access token. That is checked again, fully, by the route itself. Enrolment requests carry their one-time
token in the body, which the gate cannot see; for those, an administrator opens an enrolment window (at most 24 hours,
from Settings → Private access) during which the enrolment routes alone pass the gate.

The gate never harms or misleads anyone: an unapproved visitor gets the gate page (or a plain 401 for non-pages).

State is one JSON file (``<HAWK_DATA_DIR>/private-gate/state.json``), read and written under an exclusive file lock,
because several API processes share it. No database table: the gate works the same before the database is reachable.
"""

from __future__ import annotations

import base64
import contextlib
import fcntl
import hashlib
import hmac
import json
import os
import secrets
import threading
import time
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from app.core.config import settings
from app.services.state_file import write_bytes_atomic

DEVICE_COOKIE = "__Host-hk_gate"
REQUEST_COOKIE = "__Host-hk_gate_req"
DEVICE_LIFETIME_SECONDS = 180 * 24 * 3600
REQUEST_LIFETIME_SECONDS = 3600
SETUP_CODE_LIFETIME_SECONDS = 24 * 3600
EMAIL_LINK_LIFETIME_SECONDS = 30 * 60
MAX_ENROLMENT_WINDOW_SECONDS = 24 * 3600
LOCK_AFTER_FAILURES = 5
LOCK_SECONDS = 15 * 60
BURN_AFTER_FAILURES = 20
MAX_PENDING = 20
MAX_DEVICES = 50
LAST_SEEN_EVERY_SECONDS = 300
SETUP_CODE_FILE = "private-gate-setup-code.txt"
#: Request codes and setup codes avoid letters people confuse (0/O, 1/I/L).
_ALPHABET = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"
#: The enrolment routes an open enrolment window lets through (their own one-time token is checked by the route).
ENROLMENT_ROUTES: frozenset[tuple[str, str]] = frozenset(
    {
        ("POST", "/extension/enroll"),
        ("POST", "/endpoint-agent/enroll"),
        ("POST", "/endpoint-agent/auth/token"),
    }
)
#: The remote MCP server's own OAuth endpoints (client registration, device flow, token), during an enrolment window.
ENROLMENT_PREFIXES: tuple[str, ...] = ("/mcp/executive/",)

_process_lock = threading.Lock()
_cache: dict[str, Any] = {"mtime": None, "state": None}
_key_cache: dict[str, Any] = {}


class GateError(ValueError):
    def __init__(self, status_code: int, message: str) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.message = message


def enabled(env: Mapping[str, str] | None = None) -> bool:
    env = os.environ if env is None else env
    return str(env.get("HAWK_PRIVATE_GATE") or "").strip().lower() in {"on", "1", "true", "yes"}


def gate_dir() -> Path:
    return Path(settings.hawk_data_dir) / "private-gate"


def setup_code_file() -> Path:
    return Path(settings.hawk_data_dir) / SETUP_CODE_FILE


def _now() -> float:
    return time.time()


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _unb64(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _digest(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _code(groups: int = 2, size: int = 4) -> str:
    return "-".join("".join(secrets.choice(_ALPHABET) for _ in range(size)) for _ in range(groups))


def normalize_code(value: str) -> str:
    text = "".join(ch for ch in str(value or "").upper() if ch.isalnum())
    return text


def _empty_state() -> dict[str, Any]:
    return {"version": 1, "devices": {}, "pending": {}, "setup": {}, "email_links": {}, "enrolment_until": 0}


def _prepare_dir() -> Path:
    directory = gate_dir()
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    with contextlib.suppress(OSError):
        directory.chmod(0o700)
    return directory


def _write_private(path: Path, data: bytes) -> None:
    write_bytes_atomic(path, data, mode=0o600)


def signing_key() -> bytes:
    """The cookie key: 32 random bytes made on first use, kept 0600 on the data volume."""

    path = gate_dir() / "key"
    try:
        mtime = path.stat().st_mtime_ns
        if _key_cache.get("mtime") == mtime and _key_cache.get("key"):
            return _key_cache["key"]
    except OSError:
        pass
    _prepare_dir()
    with _locked():
        try:
            raw = path.read_bytes()
        except OSError:
            raw = b""
        if len(raw) < 32:
            raw = secrets.token_bytes(32)
            _write_private(path, raw)
        _key_cache.update(mtime=path.stat().st_mtime_ns, key=raw)
        return raw


def rotate_key() -> None:
    """A new cookie key: every device cookie issued before stops working (devices stay listed, and are re-issued a
    cookie only by approving them again or by the administrator's own request, see the router)."""

    path = _prepare_dir() / "key"
    with _locked():
        _write_private(path, secrets.token_bytes(32))
    _key_cache.clear()


@contextlib.contextmanager
def _locked() -> Iterator[None]:
    """An exclusive lock across this machine's API processes (and threads)."""

    directory = _prepare_dir()
    with _process_lock:
        fd = os.open(directory / ".lock", os.O_RDWR | os.O_CREAT, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            yield
        finally:
            with contextlib.suppress(OSError):
                fcntl.flock(fd, fcntl.LOCK_UN)
            os.close(fd)


def _state_path() -> Path:
    return gate_dir() / "state.json"


def _read_unlocked() -> dict[str, Any]:
    try:
        raw = json.loads(_state_path().read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return _empty_state()
    if not isinstance(raw, dict):
        return _empty_state()
    state = _empty_state()
    for key in state:
        if key not in raw:
            continue
        if isinstance(state[key], (int, float)) and isinstance(raw[key], (int, float)) and not isinstance(raw[key], bool) or isinstance(raw[key], type(state[key])):
            state[key] = raw[key]
    return state


def _write_unlocked(state: dict[str, Any]) -> None:
    _prepare_dir()
    _write_private(_state_path(), json.dumps(state, sort_keys=True).encode("utf-8"))
    _cache["mtime"] = None


def read_state() -> dict[str, Any]:
    """The state for reading (cached until the file changes): the check runs before every request."""

    try:
        mtime = _state_path().stat().st_mtime_ns
    except OSError:
        return _empty_state()
    if _cache["mtime"] == mtime and _cache["state"] is not None:
        return _cache["state"]
    state = _read_unlocked()
    _cache["mtime"], _cache["state"] = mtime, state
    return state


@contextlib.contextmanager
def changing() -> Iterator[dict[str, Any]]:
    with _locked():
        state = _read_unlocked()
        _expire(state)
        try:
            yield state
        finally:
            # Written even when the change ends in a refusal: a wrong setup code is counted, then refused.
            _write_unlocked(state)


def _expire(state: dict[str, Any]) -> None:
    now = _now()
    state["pending"] = {k: v for k, v in state["pending"].items() if float(v.get("expires_at", 0)) > now}
    state["email_links"] = {k: v for k, v in state["email_links"].items() if float(v.get("expires_at", 0)) > now}
    state["devices"] = {k: v for k, v in state["devices"].items() if float(v.get("expires_at", 0)) > now}


# ---------------------------------------------------------------------------------------------------------------------
# Device cookies
# ---------------------------------------------------------------------------------------------------------------------


def _sign(payload: bytes, key: bytes | None = None) -> str:
    return _b64(hmac.new(key or signing_key(), payload, hashlib.sha256).digest())


def device_cookie_value(device_id: str, *, expires_at: float, key: bytes | None = None) -> str:
    payload = json.dumps({"d": device_id, "e": int(expires_at)}, separators=(",", ":")).encode("utf-8")
    return f"{_b64(payload)}.{_sign(payload, key)}"


def device_from_cookie(value: str | None, *, state: dict[str, Any] | None = None) -> dict[str, Any] | None:
    """The approved device this cookie names, or None (bad signature, expired, unknown or revoked device)."""

    text = str(value or "").strip()
    if not text or len(text) > 512 or "." not in text:
        return None
    body, _, signature = text.partition(".")
    try:
        payload = _unb64(body)
    except (ValueError, TypeError):
        return None
    if not hmac.compare_digest(_sign(payload), signature):
        return None
    try:
        data = json.loads(payload)
    except ValueError:
        return None
    if not isinstance(data, dict) or float(data.get("e", 0)) <= _now():
        return None
    state = state if state is not None else read_state()
    device = state["devices"].get(str(data.get("d") or ""))
    if not device or device.get("revoked_at") or float(device.get("expires_at", 0)) <= _now():
        return None
    return device


def touch(device_id: str) -> None:
    device = read_state()["devices"].get(device_id)
    if not device or _now() - float(device.get("last_seen_at", 0)) < LAST_SEEN_EVERY_SECONDS:
        return
    with changing() as state:
        if device_id in state["devices"]:
            state["devices"][device_id]["last_seen_at"] = _now()


def _new_device(state: dict[str, Any], *, name: str, user_agent: str, ip: str, approved_by: str) -> tuple[str, dict[str, Any]]:
    if len([d for d in state["devices"].values() if not d.get("revoked_at")]) >= MAX_DEVICES:
        raise GateError(409, "Too many approved devices: revoke some first.")
    device_id = secrets.token_hex(12)
    now = _now()
    device = {
        "id": device_id,
        "name": (name or _browser_name(user_agent))[:80],
        "user_agent": user_agent[:300],
        "ip": ip[:64],
        "approved_at": now,
        "approved_by": approved_by[:120],
        "last_seen_at": now,
        "expires_at": now + DEVICE_LIFETIME_SECONDS,
        "revoked_at": None,
    }
    state["devices"][device_id] = device
    return device_id, device


def _browser_name(user_agent: str) -> str:
    ua = user_agent or ""
    browser = next((b for b in ("Edg", "Firefox", "Chrome", "Safari") if b in ua), "Browser")
    browser = {"Edg": "Edge"}.get(browser, browser)
    system = next((s for s in ("Windows", "Mac OS X", "iPhone", "iPad", "Android", "Linux") if s in ua), "")
    system = {"Mac OS X": "macOS"}.get(system, system)
    return f"{browser} on {system}".strip() if system else browser


# ---------------------------------------------------------------------------------------------------------------------
# The setup code
# ---------------------------------------------------------------------------------------------------------------------


def new_setup_code() -> str:
    """A new one-time setup code (any earlier one stops working), kept 0600 next to the first administrator's file."""

    code = _code(3, 4)
    with changing() as state:
        state["setup"] = {"hash": _digest(normalize_code(code)), "expires_at": _now() + SETUP_CODE_LIFETIME_SECONDS, "failures": 0, "total_failures": 0, "locked_until": 0}
    Path(settings.hawk_data_dir).mkdir(parents=True, exist_ok=True, mode=0o700)
    _write_private(setup_code_file(), f"{code}\n".encode())
    return code


def setup_code_needed() -> bool:
    state = read_state()
    return not any(not d.get("revoked_at") for d in state["devices"].values())


def current_setup_code() -> str | None:
    """The setup code still valid (from its file), or None."""

    setup = read_state().get("setup") or {}
    if not setup.get("hash") or float(setup.get("expires_at", 0)) <= _now() or int(setup.get("total_failures", 0)) >= BURN_AFTER_FAILURES:
        return None
    try:
        code = setup_code_file().read_text(encoding="utf-8").strip()
    except OSError:
        return None
    return code if hmac.compare_digest(_digest(normalize_code(code)), str(setup["hash"])) else None


def ensure_setup_code() -> str | None:
    """At start-up, with the gate on and no approved device: the valid setup code, made if needed. Several API
    processes start at once: a lock of its own makes sure they all print the same code."""

    directory = _prepare_dir()
    fd = os.open(directory / ".setup.lock", os.O_RDWR | os.O_CREAT, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        if not setup_code_needed():
            return None
        return current_setup_code() or new_setup_code()
    finally:
        with contextlib.suppress(OSError):
            fcntl.flock(fd, fcntl.LOCK_UN)
        os.close(fd)


BANNER = "=" * 64


def announce(log: Callable[[str], None], *, command: str) -> str | None:
    """Print the setup code at start-up (HAWK_PRIVATE_GATE=on and no device approved yet), in a banner like the first
    administrator's, so the same log search shows both."""

    code = ensure_setup_code()
    if not code:
        return None
    log("")
    log(BANNER)
    log("  Private access is on: open Hawk AI from your browser and enter this one-time setup code")
    log("  on the page that asks for it, to approve that browser (valid 24 hours, once):")
    log(f"      Setup code: {code}")
    log(f"  It is also in {setup_code_file()} until it is used.")
    log(f"  A new one: {command}")
    log(BANNER)
    log("")
    return code


def _forget_setup_file() -> None:
    with contextlib.suppress(OSError):
        setup_code_file().unlink()


def use_setup_code(code: str, *, user_agent: str, ip: str) -> tuple[str, dict[str, Any], str]:
    """Approve this browser with the setup code. Returns (device id, device, outcome for the audit: 'approved')."""

    wanted = normalize_code(code)
    with changing() as state:
        setup = state.get("setup") or {}
        now = _now()
        if not setup.get("hash") or float(setup.get("expires_at", 0)) <= now:
            raise GateError(403, "This setup code is not valid. A new one: python -m app.cli.private_gate new-setup-code")
        if int(setup.get("total_failures", 0)) >= BURN_AFTER_FAILURES:
            raise GateError(403, "This setup code was tried too many times and no longer works. A new one: python -m app.cli.private_gate new-setup-code")
        if float(setup.get("locked_until", 0)) > now:
            raise GateError(429, "Too many wrong codes. Try again in 15 minutes.")
        if not wanted or not hmac.compare_digest(_digest(wanted), str(setup["hash"])):
            setup["failures"] = int(setup.get("failures", 0)) + 1
            setup["total_failures"] = int(setup.get("total_failures", 0)) + 1
            if setup["failures"] >= LOCK_AFTER_FAILURES:
                setup["failures"] = 0
                setup["locked_until"] = now + LOCK_SECONDS
            state["setup"] = setup
            raise GateError(403, "Wrong setup code.")
        state["setup"] = {}
        device_id, device = _new_device(state, name="", user_agent=user_agent, ip=ip, approved_by="setup code")
    _forget_setup_file()
    return device_id, device, "approved"


# ---------------------------------------------------------------------------------------------------------------------
# Requests from new devices
# ---------------------------------------------------------------------------------------------------------------------


@dataclass(frozen=True)
class Pending:
    request_id: str
    code: str
    status: str
    device_id: str | None


def pending_for(request_token: str | None) -> Pending | None:
    if not request_token or len(request_token) > 128:
        return None
    entry = read_state()["pending"].get(_digest(request_token))
    if not entry or float(entry.get("expires_at", 0)) <= _now():
        return None
    return Pending(request_id=str(entry["id"]), code=str(entry["code"]), status=str(entry.get("status") or "pending"), device_id=entry.get("device_id"))


def open_request(*, user_agent: str, ip: str) -> tuple[str, Pending]:
    """A new request from this browser: (the browser's secret request token, the request)."""

    token = secrets.token_urlsafe(32)
    with changing() as state:
        if len(state["pending"]) >= MAX_PENDING:
            # The oldest go first: a flood of requests cannot keep a real one out for long.
            for key, _ in sorted(state["pending"].items(), key=lambda kv: float(kv[1].get("created_at", 0)))[: len(state["pending"]) - MAX_PENDING + 1]:
                state["pending"].pop(key, None)
        entry = {
            "id": secrets.token_hex(8),
            "code": _code(2, 4),
            "user_agent": user_agent[:300],
            "ip": ip[:64],
            "created_at": _now(),
            "expires_at": _now() + REQUEST_LIFETIME_SECONDS,
            "status": "pending",
            "device_id": None,
            "emailed": False,
        }
        state["pending"][_digest(token)] = entry
    return token, Pending(request_id=entry["id"], code=entry["code"], status="pending", device_id=None)


def _find_pending(state: dict[str, Any], request_id: str) -> tuple[str, dict[str, Any]]:
    for key, entry in state["pending"].items():
        if hmac.compare_digest(str(entry.get("id")), str(request_id)):
            return key, entry
    raise GateError(404, "No such request (it may have expired after an hour).")


def decide(request_id: str, *, approve: bool, by: str) -> dict[str, Any]:
    with changing() as state:
        key, entry = _find_pending(state, request_id)
        if entry.get("status") != "pending":
            raise GateError(409, "This request has already been decided.")
        if approve:
            device_id, _ = _new_device(state, name="", user_agent=str(entry.get("user_agent") or ""), ip=str(entry.get("ip") or ""), approved_by=by)
            entry["status"], entry["device_id"] = "approved", device_id
        else:
            entry["status"] = "denied"
        state["pending"][key] = entry
        return dict(entry)


def claim(request_token: str) -> tuple[str, dict[str, Any]] | None:
    """The approved device for this browser's request, once (the request is then removed)."""

    with changing() as state:
        key = _digest(request_token)
        entry = state["pending"].get(key)
        if not entry or entry.get("status") != "approved" or not entry.get("device_id"):
            return None
        device = state["devices"].get(entry["device_id"])
        state["pending"].pop(key, None)
        if not device or device.get("revoked_at"):
            return None
        return str(entry["device_id"]), device


def email_link_for(request_id: str) -> str:
    """A single-use approval token for the email (stored hashed)."""

    token = secrets.token_urlsafe(32)
    with changing() as state:
        key, entry = _find_pending(state, request_id)
        if entry.get("emailed"):
            raise GateError(429, "An approval email was already sent for this request.")
        entry["emailed"] = True
        state["pending"][key] = entry
        state["email_links"][_digest(token)] = {"request_id": entry["id"], "expires_at": _now() + EMAIL_LINK_LIFETIME_SECONDS}
    return token


def approve_by_email(token: str) -> dict[str, Any]:
    with changing() as state:
        link = state["email_links"].pop(_digest(str(token or "")), None)
    if not link:
        raise GateError(403, "This approval link is not valid (already used, or older than 30 minutes).")
    return decide(str(link["request_id"]), approve=True, by="email link")


# ---------------------------------------------------------------------------------------------------------------------
# Devices (Settings → Private access)
# ---------------------------------------------------------------------------------------------------------------------


def list_devices() -> list[dict[str, Any]]:
    state = read_state()
    rows = [dict(d) for d in state["devices"].values() if not d.get("revoked_at")]
    return sorted(rows, key=lambda d: -float(d.get("last_seen_at", 0)))


def list_pending() -> list[dict[str, Any]]:
    state = read_state()
    now = _now()
    rows = [
        {k: v for k, v in entry.items() if k in {"id", "code", "user_agent", "ip", "created_at", "expires_at", "status"}}
        for entry in state["pending"].values()
        if entry.get("status") == "pending" and float(entry.get("expires_at", 0)) > now
    ]
    return sorted(rows, key=lambda d: -float(d.get("created_at", 0)))


def revoke(device_id: str) -> dict[str, Any]:
    with changing() as state:
        device = state["devices"].get(device_id)
        if not device or device.get("revoked_at"):
            raise GateError(404, "No such device.")
        device["revoked_at"] = _now()
        state["devices"].pop(device_id, None)
        return device


def revoke_all(*, keep: str | None = None) -> int:
    with changing() as state:
        gone = [k for k in state["devices"] if k != keep]
        for key in gone:
            state["devices"].pop(key, None)
        return len(gone)


def rename(device_id: str, name: str) -> dict[str, Any]:
    clean = " ".join(str(name or "").split())[:80]
    if not clean:
        raise GateError(422, "A name is needed.")
    with changing() as state:
        device = state["devices"].get(device_id)
        if not device:
            raise GateError(404, "No such device.")
        device["name"] = clean
        return dict(device)


def open_enrolment(seconds: int) -> float:
    seconds = max(0, min(int(seconds), MAX_ENROLMENT_WINDOW_SECONDS))
    with changing() as state:
        state["enrolment_until"] = _now() + seconds if seconds else 0
        return float(state["enrolment_until"])


def enrolment_open() -> bool:
    return float(read_state().get("enrolment_until") or 0) > _now()


def enrolment_route(method: str, path: str) -> bool:
    method = str(method or "").upper()
    path = path.rstrip("/") or "/"
    if (method, path) in ENROLMENT_ROUTES:
        return True
    return any(path.startswith(prefix) or path + "/" == prefix for prefix in ENROLMENT_PREFIXES)
