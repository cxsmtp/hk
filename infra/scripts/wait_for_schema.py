"""Wait until the database is at this image's schema (Kubernetes: deploy/helm/hawk-ai).

In Kubernetes one migrate Job per release brings the database to this version (python -m app.cli.prestart, the same as
the compose file's ``migrate`` service). The api, worker and beat pods run this first, as an init container: it only
reads (alembic's current revision against this image's head) and returns 0 once they match, so several pods can wait
at once and none of them races the Job. It gives up after HAWK_SCHEMA_WAIT_SECONDS (default 900) with exit 1, and the
pod is started again by Kubernetes.

    python /workspace/infra/scripts/wait_for_schema.py
"""

from __future__ import annotations

import os
import sys
import time
from pathlib import Path

API_ROOT = Path(__file__).resolve().parents[2] / "apps" / "api"
if str(API_ROOT) not in sys.path:
    sys.path.insert(0, str(API_ROOT))

MIGRATIONS_ROOT = API_ROOT / "app" / "db" / "migrations"


def heads() -> set[str]:
    from alembic.config import Config
    from alembic.script import ScriptDirectory

    config = Config(str(MIGRATIONS_ROOT / "alembic.ini"))
    config.set_main_option("script_location", str(MIGRATIONS_ROOT))
    return set(ScriptDirectory.from_config(config).get_heads())


def current(database_url: str) -> set[str]:
    from alembic.runtime.migration import MigrationContext
    from sqlalchemy import create_engine

    engine = create_engine(database_url, pool_pre_ping=True)
    try:
        with engine.connect() as connection:
            return set(MigrationContext.configure(connection).get_current_heads())
    finally:
        engine.dispose()


def main(argv: list[str] | None = None, *, sleep=time.sleep, clock=time.monotonic, read_current=None, read_heads=None) -> int:
    del argv
    budget = float(os.environ.get("HAWK_SCHEMA_WAIT_SECONDS") or 900)
    if read_current is None:
        from app.core.config import settings

        def read_current() -> set[str]:
            return current(settings.database_url)

    wanted = (read_heads or heads)()
    deadline = clock() + budget
    last = ""
    while True:
        try:
            found = read_current()
            if found == wanted:
                print(f"[schema] The database is at {', '.join(sorted(wanted))}.", flush=True)
                return 0
            note = f"at {', '.join(sorted(found)) or 'nothing yet'}, waiting for {', '.join(sorted(wanted))} (the migrate Job)"
        except Exception as error:  # noqa: BLE001 - the database may not be up yet: keep waiting
            note = f"not reachable yet ({type(error).__name__})"
        if note != last:
            print(f"[schema] The database is {note}.", flush=True)
            last = note
        if clock() >= deadline:
            print(f"! [schema] Gave up after {int(budget)} s: the database is {note}.", flush=True)
            return 1
        sleep(5)


if __name__ == "__main__":
    raise SystemExit(main())
