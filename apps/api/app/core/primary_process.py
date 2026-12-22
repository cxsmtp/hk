"""Work that one API process does for the whole server, however many run (API_WORKERS).

Getting and renewing the Let's Encrypt certificate, self-recovery's guard and the integrity check at start each run in
one process: two would order two certificates or restart the worker twice. The process holding a PostgreSQL advisory
lock does them; the others wait for the lock, so when that process stops (its connection closes and PostgreSQL
releases the lock) the next one takes them over. Without PostgreSQL (tests, a laptop on SQLite) there is one process,
and the work starts at once."""

from __future__ import annotations

import logging
import threading
from typing import Any, Callable

from sqlalchemy import create_engine, text

from app.services.pg_tools import is_postgres

log = logging.getLogger("hawk.primary")

# Any constant unlike the instance lock's (app/services/backup_service.py): "hawk" "prim".
PRIMARY_LOCK_ID = 0x6861776B_7072696D
HEARTBEAT_SECONDS = 30.0

_started = False
_holds = False
_stopping = False
_lock = threading.Lock()


def holds() -> bool:
    """Whether this process does the server's one-process work (and its last words at a stop: one backup, not N)."""

    return _holds


def run_in_one_process(database_url: str, duties: list[tuple[str, Callable[[], None]]]) -> None:
    global _started, _holds
    if not is_postgres(database_url):
        _holds = True
        _run(duties)
        return
    with _lock:
        if _started:
            return
        _started = True
    threading.Thread(target=_hold_then_run, args=(database_url, duties), name="hawk-primary", daemon=True).start()


def _run(duties: list[tuple[str, Callable[[], None]]]) -> None:
    for name, duty in duties:
        try:
            duty()
        except Exception as error:  # noqa: BLE001 - one duty never stops the others or the API
            log.warning("[primary] %s could not start: %s", name, error)


def mark_stopping() -> None:
    """At the API's stop: no process takes the work over now (each stopping process would make its own backup)."""

    global _stopping
    _stopping = True


def _take(engine: Any) -> Any:
    """Wait for the lock on a new connection; None when the database cannot be reached (tried again later)."""

    try:
        connection = engine.connect()
        # Waits while another process holds it: that one does the work until it stops.
        connection.execute(text("SELECT pg_advisory_lock(:id)"), {"id": PRIMARY_LOCK_ID})
        connection.commit()
        return connection
    except Exception as error:  # noqa: BLE001 - the database is not up yet, or restarting
        log.warning("[primary] Waiting for the database: %s", error)
        return None


def _hold_then_run(database_url: str, duties: list[tuple[str, Callable[[], None]]]) -> None:
    import time

    global _holds
    engine = create_engine(database_url, pool_size=1, max_overflow=0, pool_pre_ping=True)
    started = False
    while not _stopping:
        connection = _take(engine)
        if connection is None:
            time.sleep(HEARTBEAT_SECONDS)
            continue
        if _stopping:
            connection.close()
            return
        _holds = True
        if not started:
            started = True
            print("[primary] This API process gets the certificate, runs self-recovery's guard and checks integrity.", flush=True)
            _run(duties)
        # Held while this process runs. A lost connection (a database restart) gives the lock up: another process
        # may take it, and its duties then run there too until this one stops (they were started once here and do
        # not stop); this one waits for the lock again, and only the holder makes the backup at a stop.
        while not _stopping:
            time.sleep(HEARTBEAT_SECONDS)
            try:
                connection.execute(text("SELECT 1"))
                connection.commit()
            except Exception as error:  # noqa: BLE001
                _holds = False
                log.warning("[primary] The lock's connection was lost (%s): waiting for the lock again.", error)
                break
