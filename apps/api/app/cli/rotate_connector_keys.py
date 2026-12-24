"""Re-wrap every stored connector secret with the newest connector key (app/services/connector_key_rotation.py).

    docker compose -f deploy/compose.yaml exec api python -m app.cli.rotate_connector_keys --status
    docker compose -f deploy/compose.yaml exec api python -m app.cli.rotate_connector_keys --dry-run
    docker compose -f deploy/compose.yaml exec api python -m app.cli.rotate_connector_keys

To rotate: put the new passphrase first in HAWK_CONNECTOR_KEYS (keep the old ones after it), restart, run this, then
check --status shows nothing under the old keys before taking them off the list. Exits 0 when done, 1 when some values
could not be opened by any configured key (they are left as they are), 2 when it could not run.
"""

from __future__ import annotations

import argparse
import json
import sys

from app.db.session import SessionLocal
from app.services import connector_key_rotation


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="rotate_connector_keys", description=__doc__.splitlines()[0])
    parser.add_argument("--dry-run", action="store_true", help="count what would be re-wrapped; write nothing")
    parser.add_argument("--status", action="store_true", help="show how many values each key opens; write nothing")
    args = parser.parse_args(argv)
    try:
        with SessionLocal() as db:
            if args.status:
                print(json.dumps(connector_key_rotation.key_status(db), indent=2))
                return 0
            report = connector_key_rotation.rotate_connector_keys(db, dry_run=args.dry_run)
    except Exception as error:  # noqa: BLE001 - one line for the operator, never a stack trace with values in it
        print(f"Connector key rotation could not run: {type(error).__name__}", file=sys.stderr)
        return 2
    print(json.dumps(report.as_dict(), indent=2))
    return 1 if report.unreadable else 0


if __name__ == "__main__":
    sys.exit(main())
