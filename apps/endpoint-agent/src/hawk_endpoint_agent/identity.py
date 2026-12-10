"""AI identity resolution.

Every decision the agent requests carries an identity block so Hawk AI-IAM can bind
the action to a human or non-human identity — no separate identity provider is
needed on the endpoint. Human actions carry the enrolled user; autonomous agent /
MCP actions are marked non-human and tied to the initiating user when known.
"""

from __future__ import annotations

import getpass
import platform
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .config import AgentConfig


@dataclass
class Identity:
    endpoint_id: str
    hostname: str
    os_user: str
    user_id: str | None = None
    user_email: str | None = None
    serial_number: str | None = None

    def actor_block(self, *, actor_type: str = "human", agent_id: str | None = None) -> dict[str, Any]:
        """Identity fields to merge into a control-decision payload."""
        block: dict[str, Any] = {
            "endpoint_id": self.endpoint_id,
            "hostname": self.hostname,
            "actor_type": actor_type,
            "initiating_user_id": self.user_id,
            "user_email": self.user_email,
            "os_user": self.os_user,
            "serial_number": self.serial_number,
        }
        if actor_type != "human":
            block["identity_type"] = "non_human"
            if agent_id:
                block["agent_id"] = agent_id
        else:
            block["identity_type"] = "human"
        return {k: v for k, v in block.items() if v is not None}


def resolve_identity(config: AgentConfig) -> Identity:
    try:
        os_user = getpass.getuser()
    except Exception:  # noqa: BLE001 - getuser can fail on headless hosts
        os_user = "unknown"
    return Identity(
        endpoint_id=config.endpoint_id,
        hostname=config.hostname,
        os_user=os_user,
        user_id=config.user_id or None,
        user_email=config.user_email or None,
        serial_number=resolve_serial_number(),
    )


# Values firmware ships when no serial was set: not a serial.
_PLACEHOLDER_SERIALS = {
    "", "0", "none", "unknown", "default string", "to be filled by o.e.m.", "system serial number", "not specified",
}
_serial_cache: list[str | None] = []


def _clean_serial(value: str | None) -> str | None:
    text = "".join(ch for ch in str(value or "").strip() if ch.isprintable())[:128]
    return None if text.lower() in _PLACEHOLDER_SERIALS else text


def _run(args: list[str]) -> str:
    try:
        completed = subprocess.run(args, capture_output=True, text=True, timeout=5, check=False)  # noqa: S603 - fixed argv
    except (OSError, subprocess.SubprocessError):
        return ""
    return completed.stdout if completed.returncode == 0 else ""


def read_serial_number(system: str | None = None) -> str | None:
    """The machine's serial number: Win32_BIOS.SerialNumber on Windows, IOPlatformSerialNumber on macOS,
    /sys/class/dmi/id/product_serial on Linux (readable by root only on most distributions). None when unknown."""

    system = (system or platform.system()).lower()
    if system == "windows":
        out = _run(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", "(Get-CimInstance -ClassName Win32_BIOS).SerialNumber"])
        return _clean_serial(out.strip().splitlines()[0] if out.strip() else "")
    if system == "darwin":
        out = _run(["/usr/sbin/ioreg", "-c", "IOPlatformExpertDevice", "-d", "2"])
        for line in out.splitlines():
            if "IOPlatformSerialNumber" in line:
                parts = line.split('"')
                return _clean_serial(parts[3] if len(parts) > 3 else "")
        return None
    if system == "linux":
        try:
            return _clean_serial(Path("/sys/class/dmi/id/product_serial").read_text(encoding="utf-8", errors="ignore"))
        except OSError:
            return None
    return None


def resolve_serial_number() -> str | None:
    """read_serial_number, once per process (it does not change while the agent runs)."""

    if not _serial_cache:
        try:
            _serial_cache.append(read_serial_number())
        except Exception:  # noqa: BLE001 - a serial is a nice-to-have, never a reason to fail
            _serial_cache.append(None)
    return _serial_cache[0]


def device_facts(config: AgentConfig) -> dict[str, str]:
    """What the agent tells the browser extension about this machine with its identity (native messaging): host
    name, serial number, OS user and OS. The extension prefers these attested values to what managed policy says."""

    try:
        os_user = getpass.getuser()
    except Exception:  # noqa: BLE001
        os_user = ""
    system = platform.system().lower()
    facts = {
        "hostname": str(getattr(config, "hostname", "") or ""),
        "serial_number": resolve_serial_number() or "",
        "os_user": os_user,
        "os_type": {"darwin": "macos"}.get(system, system),
    }
    return {key: value for key, value in facts.items() if value}
