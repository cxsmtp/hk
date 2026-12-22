"""What lets one server carry 200 and more browsers (HK-00.03.67): the browser extension's calls and background steps
write their audit entries to a lane of the organisation's chain no other transaction holds; at most so many requests
inside at once; the
server's one-process work in one API process; Let's Encrypt's answers shared by the API's processes; an app's record
written when something on it changes."""

from __future__ import annotations

import asyncio
import datetime as dt

import pytest
from sqlalchemy import create_engine, func, select
from sqlalchemy.orm import sessionmaker

from app.core import primary_process
from app.core.admission import AdmissionLimitMiddleware, release_admission
from app.core.config import settings
from app.db.models.audit import AuditLog
from app.db.session import HIGH_VOLUME_PATHS, Base, get_db
from app.services import audit_chain
from app.services.acme_service import SharedChallenges
from app.services.audit_service import USE_AUDIT_LANES, use_audit_lanes, write_audit_log


@pytest.fixture()
def factory(tmp_path, monkeypatch):
    folder = tmp_path / "data"
    folder.mkdir()
    monkeypatch.setattr(settings, "hawk_data_dir", str(folder))
    audit_chain.forget_key()
    engine = create_engine(f"sqlite+pysqlite:///{tmp_path / 'capacity.sqlite3'}", connect_args={"check_same_thread": False})
    Base.metadata.create_all(bind=engine)
    yield sessionmaker(bind=engine, autocommit=False, autoflush=False)
    engine.dispose()
    audit_chain.forget_key()


def _audit(db, n: int):
    return write_audit_log(db, tenant_id=None, actor_user_id=None, actor_type="system", action="capacity.test", resource_type="test", resource_id=str(n), payload={"n": n})


def _count(db) -> int:
    return int(db.scalar(select(func.count()).select_from(AuditLog)) or 0)


# ---------------------------------------------------------------------------------------------------------------------
# Lanes of the audit chain
# ---------------------------------------------------------------------------------------------------------------------


def test_the_browser_extensions_entries_go_to_a_lane_checked_with_the_chain(factory):
    with factory() as db:
        _audit(db, 0)  # a person's action: the organisation's chain itself
        db.commit()
        use_audit_lanes(db)
        rows = [_audit(db, n) for n in range(1, 6)]
        db.commit()
        lane = rows[0].chain
        assert lane.startswith("system/") and all(r.chain == lane for r in rows)  # one lane per transaction
        assert [r.seq for r in rows] == [1, 2, 3, 4, 5]
        assert rows[0].prev_mac == "genesis" and all(rows[i].prev_mac == rows[i - 1].mac for i in range(1, 5))
        assert audit_chain.verify(db, "system")["entries"] == 1  # the organisation's own chain is untouched
        result = audit_chain.verify_all(db, "system")
    assert result["ok"] is True and result["entries"] == 6 and result["head"] == 6 and result["lanes"] == 1


def test_an_entry_changed_in_a_lane_is_found_and_its_lane_named(factory):
    from sqlalchemy import text

    with factory() as db:
        use_audit_lanes(db)
        for _ in range(6):
            _audit(db, 1)
            _audit(db, 2)
            db.commit()
        assert audit_chain.verify_all(db, "system")["ok"] is True
        victim = db.scalars(select(AuditLog).where(AuditLog.seq == 2)).first()
        db.execute(text("UPDATE audit_logs SET action = 'edited' WHERE id = :id"), {"id": victim.id})
        db.commit()
        db.expire_all()
        result = audit_chain.verify_all(db, "system")
    assert result["ok"] is False and result["entries"] == 12
    assert result["problems"][0]["chain"] == victim.chain and result["problems"][0]["seq"] == 2


def test_a_lane_taken_in_a_rolled_back_savepoint_is_taken_again(factory):
    with factory() as db:
        use_audit_lanes(db)
        with db.begin_nested() as savepoint:
            _audit(db, 1)
            savepoint.rollback()
        assert not db.info.get("hawk_audit_lane")
        _audit(db, 2)
        db.commit()
        assert audit_chain.verify_all(db, "system")["entries"] == 1


def test_a_rolled_back_lane_entry_leaves_no_gap(factory):
    with factory() as db:
        use_audit_lanes(db)
        _audit(db, 1)
        db.rollback()
        _audit(db, 2)
        db.commit()
        assert [r.seq for r in db.scalars(select(AuditLog))] == [1]
        assert audit_chain.verify_all(db, "system")["ok"] is True


def test_only_the_browser_extensions_calls_use_lanes(factory, monkeypatch):
    import app.db.session as session_module

    monkeypatch.setattr(session_module, "SessionLocal", factory)

    class _Url:
        def __init__(self, path):
            self.path = path

    class _Request:
        def __init__(self, path):
            self.url = _Url(path)

    for path, deferred in [("/telemetry/browser", True), ("/extension/heartbeat", True), ("/iam/people", False), ("/auth/login", False)]:
        gen = get_db(_Request(path))
        db = next(gen)
        assert bool(db.info.get(USE_AUDIT_LANES)) is deferred, path
        gen.close()
    assert "/telemetry/browser/interaction-eval" in HIGH_VOLUME_PATHS
    gen = get_db()
    assert not next(gen).info.get(USE_AUDIT_LANES)
    gen.close()


# ---------------------------------------------------------------------------------------------------------------------
# At most so many requests inside
# ---------------------------------------------------------------------------------------------------------------------


def test_requests_past_the_limit_wait_and_health_never_does():
    inside = 0
    most = 0
    gate = asyncio.Event()

    async def app(scope, receive, send):
        nonlocal inside, most
        inside += 1
        most = max(most, inside)
        if scope["path"] == "/release":
            release_admission(type("R", (), {"state": type("S", (), scope["state"])()})())
        await gate.wait()
        inside -= 1

    middleware = AdmissionLimitMiddleware(app, limit=2)

    async def run():
        calls = [asyncio.create_task(middleware({"type": "http", "path": f"/x{i}"}, None, None)) for i in range(5)]
        await asyncio.sleep(0.05)
        assert inside == 2  # the others wait at the door, holding nothing
        health = asyncio.create_task(middleware({"type": "http", "path": "/health/live"}, None, None))
        await asyncio.sleep(0.05)
        assert inside == 3  # answered even when the server is busy
        gate.set()
        await asyncio.gather(*calls, health)

    asyncio.run(run())
    assert most == 3


def test_a_request_that_gives_its_place_back_lets_the_next_one_in():
    entered: list[str] = []
    gate = asyncio.Event()

    class _State:
        pass

    async def app(scope, receive, send):
        entered.append(scope["path"])
        if scope["path"] == "/waits-for-the-writer":
            state = _State()
            state.release_admission = scope["state"]["release_admission"]
            release_admission(type("R", (), {"state": state})())
            release_admission(type("R", (), {"state": state})())  # twice: still one place
        await gate.wait()

    middleware = AdmissionLimitMiddleware(app, limit=1)

    async def run():
        first = asyncio.create_task(middleware({"type": "http", "path": "/waits-for-the-writer"}, None, None))
        await asyncio.sleep(0.02)
        second = asyncio.create_task(middleware({"type": "http", "path": "/next"}, None, None))
        third = asyncio.create_task(middleware({"type": "http", "path": "/after"}, None, None))
        await asyncio.sleep(0.05)
        assert entered == ["/waits-for-the-writer", "/next"]
        gate.set()
        await asyncio.gather(first, second, third)

    asyncio.run(run())
    assert entered == ["/waits-for-the-writer", "/next", "/after"]


def test_an_event_stream_gives_its_place_back_once_it_starts():
    entered: list[str] = []
    gate = asyncio.Event()

    async def app(scope, receive, send):
        entered.append(scope["path"])
        if scope["path"] == "/stream":
            await send({"type": "http.response.start", "status": 200, "headers": [(b"content-type", b"text/event-stream; charset=utf-8")]})
        await gate.wait()

    async def send(message):
        return None

    middleware = AdmissionLimitMiddleware(app, limit=1)

    async def run():
        stream = asyncio.create_task(middleware({"type": "http", "path": "/stream"}, None, send))
        await asyncio.sleep(0.02)
        other = asyncio.create_task(middleware({"type": "http", "path": "/page"}, None, send))
        await asyncio.sleep(0.05)
        assert entered == ["/stream", "/page"]  # the open stream keeps no place
        gate.set()
        await asyncio.gather(stream, other)

    asyncio.run(run())


# ---------------------------------------------------------------------------------------------------------------------
# One process's work, Let's Encrypt's answers
# ---------------------------------------------------------------------------------------------------------------------


def test_without_postgresql_the_one_process_work_starts_at_once(monkeypatch):
    monkeypatch.setattr(primary_process, "_holds", False)
    ran: list[str] = []

    def broken() -> None:
        raise RuntimeError("no")

    primary_process.run_in_one_process("sqlite:///x.db", [("a", lambda: ran.append("a")), ("b", broken), ("c", lambda: ran.append("c"))])
    assert ran == ["a", "c"] and primary_process.holds() is True


def test_challenge_answers_are_shared_by_the_api_processes(tmp_path):
    one = SharedChallenges(tmp_path / "challenges")
    other = SharedChallenges(tmp_path / "challenges")
    one["Token_abcdefgh"] = "Token_abcdefgh.thumbprint"
    assert other.get("Token_abcdefgh") == "Token_abcdefgh.thumbprint"
    one.pop("Token_abcdefgh", None)
    assert other.get("Token_abcdefgh") is None
    one["../../etc/passwd"] = "x"  # not a token: kept in this process only, never a file
    assert not any(p.name != "challenges" for p in (tmp_path / "challenges").parent.rglob("*") if p.is_file())


# ---------------------------------------------------------------------------------------------------------------------
# An app's record
# ---------------------------------------------------------------------------------------------------------------------


def test_an_apps_record_is_written_when_something_on_it_changes(factory):
    from sqlalchemy import event

    from app.db.models.discovery import DiscoveryApplication
    from app.services.ai_discovery import service as discovery

    now = dt.datetime(2026, 12, 22, 12, 0, tzinfo=dt.timezone.utc)
    updates: list[str] = []

    def event_at(user: str, at: dt.datetime) -> dict:
        return {"timestamp": at, "app_name": "ChatGPT", "user_id": user, "source_surface": "browser", "risk_level": "low", "action_type": "prompt", "metadata": {}}

    def writes(db, user: str, seconds: int) -> int:
        updates.clear()
        discovery._touch_discovery_application(db, tenant_id="t1", usage_event=event_at(user, now + dt.timedelta(seconds=seconds)))  # noqa: SLF001
        db.commit()
        return len(updates)

    with factory() as db:
        event.listen(db.get_bind(), "before_cursor_execute", lambda conn, cur, statement, *a: updates.append(statement) if statement.startswith("UPDATE discovery_applications") else None)
        row, created = discovery._touch_discovery_application(db, tenant_id="t1", usage_event=event_at("u1", now))  # noqa: SLF001
        db.commit()
        assert created and row.metadata_json["users"] == ["u1"]
        assert writes(db, "u1", 10) == 0  # the same person seconds later: nothing to write
        assert writes(db, "u2", 20) == 1  # someone new: written at once
        assert db.scalar(select(DiscoveryApplication)).metadata_json["users"] == ["u1", "u2"]
        assert writes(db, "u2", 40) == 0
        assert writes(db, "u2", 90) == 1  # a minute on: the time it was last seen moves on
        assert discovery._to_utc(db.scalar(select(DiscoveryApplication)).last_seen_at) == now + dt.timedelta(seconds=90)  # noqa: SLF001
        assert writes(db, "u1", 30) == 0  # an older event never moves it back
