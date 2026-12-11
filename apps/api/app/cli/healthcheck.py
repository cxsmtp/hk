"""Container health check: is the API answering and ready? Ported from CxMissionZero's scripts/healthcheck.mjs (which
asks /api/health on 127.0.0.1 with a 4-second timeout). Kept free of the application's imports so it is quick.

    python -m app.cli.healthcheck            # exit 0 when /health/ready answers 200
    python -m app.cli.healthcheck --heal-after 5 /health/ready
                                             # and restart the container at the 5th failure in a row (app/cli/self_heal.py)
"""

from __future__ import annotations

import os
import sys
import urllib.error
import urllib.request


def check(port: int, path: str) -> int:
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}{path}", timeout=4) as response:  # noqa: S310  # nosec B310 - fixed loopback http URL
            return 0 if response.status == 200 else 1
    except (urllib.error.URLError, OSError, ValueError):
        return 1


def main(argv: list[str] | None = None) -> int:
    from app.cli.self_heal import record, take_heal_after

    heal_after, args = take_heal_after(list(sys.argv[1:] if argv is None else argv))
    port = int(os.environ.get("HAWK_API_PORT") or 8000)
    path = args[0] if args else "/health/ready"
    code = check(port, path)
    record(code == 0, name=f"http-{port}{path}", heal_after=heal_after)
    return code


if __name__ == "__main__":
    raise SystemExit(main())
