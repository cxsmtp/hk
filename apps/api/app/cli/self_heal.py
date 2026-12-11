"""Self-heal for container health checks: a container that stays unhealthy is restarted, with Docker and Podman alike.

Neither engine restarts a container because its health check fails (``restart: unless-stopped`` acts on exit only).
So a health check given ``--heal-after N`` counts its consecutive failures in /tmp and, at the Nth, asks PID 1 to stop
(SIGTERM): the service shuts down cleanly, the container exits and its restart policy starts it again. A success
resets the count. Failures in the first ``HAWK_SELF_HEAL_GRACE`` seconds after PID 1 started (default 300: migrations,
a first start) are not counted. ``--heal-after 0`` (or leaving the flag out) only reports, as before.

Kept free of the application's imports, like the health checks that use it.
"""

from __future__ import annotations

import os
import re
import signal
from pathlib import Path

STATE_DIR = Path(os.environ.get("HAWK_SELF_HEAL_DIR") or "/tmp")  # nosec B108 - the container's own tmpfs (compose tmpfs: /tmp)
DEFAULT_GRACE_SECONDS = 300.0


def take_heal_after(argv: list[str]) -> tuple[int, list[str]]:
    """``--heal-after N`` out of argv: (N, the other arguments)."""

    rest: list[str] = []
    after = 0
    items = iter(argv)
    for item in items:
        if item == "--heal-after":
            after = int(next(items, "0") or 0)
        elif item.startswith("--heal-after="):
            after = int(item.split("=", 1)[1] or 0)
        else:
            rest.append(item)
    return max(0, after), rest


def pid1_uptime_seconds() -> float | None:
    try:
        stat = Path("/proc/1/stat").read_text()
        uptime = float(Path("/proc/uptime").read_text().split()[0])
        fields = stat[stat.rindex(")") + 2 :].split()
        started_ticks = int(fields[19])
        return uptime - started_ticks / os.sysconf("SC_CLK_TCK")
    except (OSError, ValueError, IndexError):
        return None


def _counter(name: str) -> Path:
    return STATE_DIR / f"hawk-health-{re.sub(r'[^A-Za-z0-9_.-]+', '_', name)[:80]}.failures"


def record(ok: bool, *, name: str, heal_after: int, kill=os.kill, uptime=pid1_uptime_seconds) -> bool:
    """Note one health check result. Returns True when PID 1 was asked to stop."""

    if heal_after <= 0:
        return False
    counter = _counter(name)
    try:
        if ok:
            counter.unlink(missing_ok=True)
            return False
        grace = float(os.environ.get("HAWK_SELF_HEAL_GRACE") or DEFAULT_GRACE_SECONDS)
        running_for = uptime()
        if running_for is not None and running_for < grace:
            return False
        try:
            failures = int(counter.read_text().strip() or 0) + 1
        except (OSError, ValueError):
            failures = 1
        if failures < heal_after:
            counter.write_text(str(failures))
            return False
        counter.unlink(missing_ok=True)
        print(f"[health] unhealthy {failures} times in a row: restarting the container ({name})", flush=True)
        kill(1, signal.SIGTERM)
        return True
    except OSError:
        return False

