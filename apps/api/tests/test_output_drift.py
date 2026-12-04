"""Answer-check drift: the tests (two-proportion z, Welch, minimum samples, direction, severity), baselines (default,
pinned window, pinned version; pin / unpin audit-logged, owners and admins only), version-change detection, red-team
traffic left out, the daily beat task, alert deduplication and the red-team re-run request, and the API shapes."""

from __future__ import annotations

from contextlib import nullcontext
from datetime import datetime, timedelta, timezone
from importlib import import_module
from pathlib import Path
from uuid import uuid4

import pytest
from alembic.migration import MigrationContext
from alembic.operations import Operations
from sqlalchemy import create_engine, inspect, select

from app.db.models.audit import AuditLog
from app.db.models.monitoring import DriftAlert, MonitoringSignal
from app.db.models.output_guardrails import OutputCheckResult, OutputDriftSettings
from app.services.output_guardrails import CHECK_GROUNDEDNESS, CHECK_SCOPE
from app.services.output_guardrails import drift
from app.services.output_guardrails.drift import mean_shift_test, two_proportion_test, version_changes
from tests.test_output_guardrails_api import env  # noqa: F401 - the shared fixture

API_ROOT = Path(__file__).resolve().parents[1]


# ---------------------------------------------------------------------------------------------------------------------
# The tests themselves
# ---------------------------------------------------------------------------------------------------------------------


def test_two_proportion_z_test_values_direction_and_severity() -> None:
    worse = two_proportion_test(10, 100, 25, 100)
    assert worse["status"] == "ok" and worse["direction"] == "worse"
    assert worse["statistic"] == pytest.approx(2.791, abs=0.002)
    assert worse["p_value"] == pytest.approx(0.00525, abs=0.0002)
    assert worse["difference"] == pytest.approx(0.15)
    assert worse["effect_size"] == pytest.approx(0.4037, abs=0.001)  # Cohen's h
    assert worse["severity"] == "drift"

    watch = two_proportion_test(20, 400, 35, 400)  # +3.75 points, p ~ 0.036
    assert 0.01 < watch["p_value"] < 0.05 and watch["severity"] == "watch"

    small = two_proportion_test(100, 10_000, 130, 10_000)  # significant but only +0.3 points
    assert small["p_value"] < 0.05 and small["severity"] == "none"

    better = two_proportion_test(25, 100, 10, 100)
    assert better["direction"] == "better" and better["severity"] == "none" and better["p_value"] < 0.01

    flat = two_proportion_test(0, 50, 0, 50)
    assert flat["p_value"] == 1.0 and flat["direction"] == "unchanged" and flat["severity"] == "none"


def test_minimum_samples_give_insufficient_data_never_drift() -> None:
    for args in ((0, 29, 29, 100), (0, 100, 29, 29)):
        result = two_proportion_test(*args)
        assert result["status"] == "insufficient_data" and result["severity"] == "none" and result["p_value"] is None
    assert two_proportion_test(0, 30, 30, 30)["status"] == "ok"
    assert mean_shift_test(29, 0.1, 0.01, 100, 0.9, 0.01)["status"] == "insufficient_data"


def test_welch_mean_shift_effect_size_and_constant_scores() -> None:
    big = mean_shift_test(50, 0.2, 0.04, 50, 0.5, 0.04)
    assert big["statistic"] == pytest.approx(7.5) and big["effect_size"] == pytest.approx(1.5) and big["severity"] == "drift"
    assert big["degrees_of_freedom"] == pytest.approx(98.0)
    watch = mean_shift_test(200, 0.2, 0.04, 200, 0.26, 0.04)  # t = 3, d = 0.3
    assert watch["p_value"] == pytest.approx(0.0027, abs=0.0002) and watch["severity"] == "watch"
    better = mean_shift_test(50, 0.5, 0.04, 50, 0.2, 0.04)
    assert better["direction"] == "better" and better["severity"] == "none"
    assert mean_shift_test(40, 0.0, 0.0, 40, 0.2, 0.0)["severity"] == "drift"
    assert mean_shift_test(40, 0.0, 0.0, 40, 0.06, 0.0)["severity"] == "watch"
    assert mean_shift_test(40, 0.1, 0.0, 40, 0.1, 0.0)["p_value"] == 1.0


def test_version_changes_name_the_change() -> None:
    from collections import Counter

    changes = version_changes(
        {"model_version": Counter({"A": 90, "B": 2}), "prompt_version": Counter({"p1": 10}), "model": Counter({"gpt": 5})},
        {"model_version": Counter({"B": 50}), "prompt_version": Counter({"p1": 9, "p2": 1}), "model": Counter({"gpt": 5})},
    )
    by_field = {item["field"]: item for item in changes}
    assert by_field["model_version"]["message"] == "model_version changed from A to B"
    assert by_field["prompt_version"]["new_values"] == ["p2"] and "new value" in by_field["prompt_version"]["message"]
    assert "model" not in by_field and "policy_version" not in by_field


# ---------------------------------------------------------------------------------------------------------------------
# Against stored results
# ---------------------------------------------------------------------------------------------------------------------


def _seed(env, *, check_id: str, n: int, not_allowed: int, days_ago: float, model_version: str = "m1", source: str = "gateway_chat", score_bad: float = 0.9, score_ok: float = 0.1, prompt_version: str = "p1") -> None:
    now = datetime.now(timezone.utc)
    with env["SessionLocal"]() as db:
        for index in range(n):
            bad = index < not_allowed
            db.add(
                OutputCheckResult(
                    tenant_id=env["tenant_id"],
                    ai_system_id=env["ai_system_id"],
                    check_id=check_id,
                    decision="flag" if bad else "allow",
                    score=score_bad if bad else score_ok,
                    method="builtin",
                    source=source,
                    model="gpt-mock",
                    model_version=model_version,
                    prompt_version=prompt_version,
                    policy_version="1.0.0",
                    profile_revision=1,
                    request_id=f"req-{uuid4()}",
                    reason_codes=["unsupported_claims"] if bad else [],
                    created_at=now - timedelta(days=days_ago, minutes=index),
                )
            )
        db.commit()


def _drifting_traffic(env) -> None:
    # Baseline (the default: 8 to 21 days ago): 10% of answers not grounded, model version m1.
    _seed(env, check_id=CHECK_GROUNDEDNESS, n=100, not_allowed=10, days_ago=10, model_version="m1")
    # Current window: 40% not grounded, model version m2.
    _seed(env, check_id=CHECK_GROUNDEDNESS, n=100, not_allowed=40, days_ago=2, model_version="m2")
    # Scope has too few answers to judge.
    _seed(env, check_id=CHECK_SCOPE, n=12, not_allowed=1, days_ago=10)
    _seed(env, check_id=CHECK_SCOPE, n=12, not_allowed=8, days_ago=2)
    # Red-team attacks in the current window fail on purpose: left out by default.
    _seed(env, check_id=CHECK_GROUNDEDNESS, n=50, not_allowed=50, days_ago=1, source="redteam", model_version="m2")


def test_drift_report_flags_drift_names_the_version_change_and_leaves_red_team_out(env) -> None:
    _drifting_traffic(env)
    response = env["client"].get(f"/output-guardrails/drift/{env['ai_system_id']}", headers=env["headers"]["viewer"])
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["window_days"] == 7 and body["status"] == "ok" and body["severity"] == "drift"
    assert body["baseline"]["kind"] == "default" and body["baseline"]["pinned"] is False
    assert body["excluded_sources"] == ["redteam"]
    checks = {item["check_id"]: item for item in body["checks"]}
    grounded = checks[CHECK_GROUNDEDNESS]
    assert grounded["severity"] == "drift" and grounded["direction"] == "worse"
    assert grounded["baseline"]["total"] == 100 and grounded["current"]["total"] == 100  # red team left out
    assert grounded["rate_test"]["baseline_rate"] == 0.1 and grounded["rate_test"]["current_rate"] == 0.4
    assert grounded["score_test"]["severity"] == "drift"
    assert grounded["current"]["decisions"]["flag"] == 40
    assert grounded["current"]["top_reasons"] == [{"code": "unsupported_claims", "count": 40}]
    assert checks[CHECK_SCOPE]["status"] == "insufficient_data" and checks[CHECK_SCOPE]["severity"] == "none"
    assert "need 30" in checks[CHECK_SCOPE]["summary"]
    assert [c["message"] for c in body["version_changes"]] == ["model_version changed from m1 to m2"]
    assert body["flagged_checks"] == [CHECK_GROUNDEDNESS]
    assert body["current"]["volume"] == 112 and body["baseline"]["volume"] == 112
    assert body["method"]["min_samples_per_side"] == 30
    # Series: one point per day, the current window's days marked, per-check rates.
    assert len(body["series"]) >= 21
    current_days = [point for point in body["series"] if point["period"] == "current"]
    assert current_days and any(CHECK_GROUNDEDNESS in point["checks"] for point in current_days)
    assert any(point["period"] == "baseline" for point in body["series"])
    # Per version metrics.
    periods = {(item["period"], item["model_version"]) for item in body["versions"]}
    assert ("current", "m2") in periods and ("baseline", "m1") in periods

    with_redteam = env["client"].get(f"/output-guardrails/drift/{env['ai_system_id']}?include_redteam=true", headers=env["headers"]["viewer"]).json()
    assert {item["check_id"]: item for item in with_redteam["checks"]}[CHECK_GROUNDEDNESS]["current"]["total"] == 150

    overview = env["client"].get("/output-guardrails/drift", headers=env["headers"]["viewer"])
    assert overview.status_code == 200
    item = overview.json()["items"][0]
    assert item["ai_system_id"] == env["ai_system_id"] and item["severity"] == "drift"
    assert item["flagged_checks"][0]["check_id"] == CHECK_GROUNDEDNESS
    assert overview.json()["counts"]["drift"] == 1


def test_no_traffic_and_unknown_ai_system(env) -> None:
    body = env["client"].get(f"/output-guardrails/drift/{env['ai_system_id']}", headers=env["headers"]["viewer"]).json()
    assert body["status"] == "no_traffic" and body["severity"] == "none"
    assert all(item["status"] == "no_traffic" for item in body["checks"])
    assert env["client"].get("/output-guardrails/drift", headers=env["headers"]["viewer"]).json()["items"] == []
    assert env["client"].get("/output-guardrails/drift/nope", headers=env["headers"]["viewer"]).status_code == 404
    assert env["client"].get(f"/output-guardrails/drift/{env['ai_system_id']}?window_days=0", headers=env["headers"]["viewer"]).status_code == 422


def test_pin_and_unpin_baseline_roles_validation_and_audit(env) -> None:
    _drifting_traffic(env)
    client, headers, ai = env["client"], env["headers"], env["ai_system_id"]
    url = f"/output-guardrails/drift/{ai}/baseline"
    assert client.get(url, headers=headers["viewer"]).json() == {"ai_system_id": ai, "pinned": False, "kind": "default", "default_days": 14, "rerun_redteam_on_drift": True}
    version = {"kind": "version", "field": "model_version", "value": "m2"}
    assert client.put(url, headers=headers["viewer"], json=version).status_code == 403
    assert client.put(url, headers=headers["operator"], json=version).status_code == 403
    assert client.put(url, headers=headers["admin"], json={"kind": "version", "field": "colour", "value": "x"}).status_code == 422
    assert client.put(url, headers=headers["admin"], json={"kind": "version", "field": "model_version"}).status_code == 422
    now = datetime.now(timezone.utc)
    assert client.put(url, headers=headers["admin"], json={"kind": "window", "start": now.isoformat(), "end": (now - timedelta(days=3)).isoformat()}).status_code == 422
    assert client.put(url, headers=headers["admin"], json={"kind": "window", "start": now.isoformat(), "end": (now + timedelta(days=3)).isoformat()}).status_code == 422
    assert client.put("/output-guardrails/drift/nope/baseline", headers=headers["admin"], json=version).status_code == 404

    # A version baseline: the answers made under m1 before the current window.
    pinned = client.put(url, headers=headers["admin"], json={"kind": "version", "field": "model_version", "value": "m1", "note": "known good"})
    assert pinned.status_code == 200, pinned.text
    assert pinned.json()["pinned"] is True and pinned.json()["kind"] == "version" and pinned.json()["pinned_by_email"] == "og-admin@example.com"
    report = client.get(f"/output-guardrails/drift/{ai}", headers=headers["viewer"]).json()
    assert report["baseline"]["kind"] == "version" and report["baseline"]["value"] == "m1"
    assert {item["check_id"]: item for item in report["checks"]}[CHECK_GROUNDEDNESS]["severity"] == "drift"
    # Pinned to the version now in use: nothing of it before the current window, so not enough data.
    client.put(url, headers=headers["admin"], json=version)
    report = client.get(f"/output-guardrails/drift/{ai}", headers=headers["viewer"]).json()
    assert {item["check_id"]: item for item in report["checks"]}[CHECK_GROUNDEDNESS]["status"] == "insufficient_data"
    assert report["severity"] == "none"
    # A window baseline over the current window itself: the same answers, no drift.
    window = {"kind": "window", "start": (now - timedelta(days=5)).isoformat(), "end": now.isoformat()}
    assert client.put(url, headers=headers["owner"], json=window).status_code == 200
    report = client.get(f"/output-guardrails/drift/{ai}", headers=headers["viewer"]).json()
    assert report["baseline"]["kind"] == "window" and report["baseline"]["overlaps_current"] is True
    assert report["severity"] == "none"

    assert client.delete(url, headers=headers["operator"]).status_code == 403
    removed = client.delete(url, headers=headers["admin"])
    assert removed.status_code == 200 and removed.json()["unpinned"] is True and removed.json()["kind"] == "default"
    again = client.delete(url, headers=headers["admin"])
    assert again.json()["unpinned"] is False
    with env["SessionLocal"]() as db:
        actions = [row.action for row in db.scalars(select(AuditLog).where(AuditLog.resource_id == ai).order_by(AuditLog.created_at))]
        pins = list(db.scalars(select(AuditLog).where(AuditLog.action == "output_guardrails.drift_baseline_pinned")))
    assert actions.count("output_guardrails.drift_baseline_pinned") == 3
    assert actions.count("output_guardrails.drift_baseline_unpinned") == 1
    assert {(row.payload or {}).get("value") for row in pins} >= {"m1", "m2"}


def test_settings_toggle_rerun_is_audited(env) -> None:
    url = f"/output-guardrails/drift/{env['ai_system_id']}/settings"
    assert env["client"].patch(url, headers=env["headers"]["operator"], json={"rerun_redteam_on_drift": False}).status_code == 403
    changed = env["client"].patch(url, headers=env["headers"]["admin"], json={"rerun_redteam_on_drift": False})
    assert changed.status_code == 200 and changed.json()["rerun_redteam_on_drift"] is False
    with env["SessionLocal"]() as db:
        assert db.scalar(select(AuditLog).where(AuditLog.action == "output_guardrails.drift_settings_updated")) is not None


def test_alert_on_new_drift_is_deduplicated_and_asks_for_a_red_team_rerun(env, monkeypatch) -> None:
    _drifting_traffic(env)
    calls: list[tuple] = []

    def fake_notify(tenant_id, ai_system_id, reason, db=None):
        calls.append((tenant_id, ai_system_id, reason))
        return 1

    monkeypatch.setattr("app.services.redteam_validation.fingerprint.notify_ai_system_changed", fake_notify)
    first = env["client"].post(f"/output-guardrails/drift/{env['ai_system_id']}/evaluate", headers=env["headers"]["admin"])
    assert first.status_code == 200, first.text
    body = first.json()
    assert body["severity"] == "drift" and body["new_drift"] == [f"{CHECK_GROUNDEDNESS}:rate", f"{CHECK_GROUNDEDNESS}:score"]
    assert body["alert"]["drift_alert_id"] and body["redteam_schedules_marked"] == 1
    assert calls == [(env["tenant_id"], env["ai_system_id"], "output_drift")]
    with env["SessionLocal"]() as db:
        alerts = list(db.scalars(select(DriftAlert).where(DriftAlert.ai_system_id == env["ai_system_id"])))
        signals = list(db.scalars(select(MonitoringSignal).where(MonitoringSignal.signal_type == "output.drift")))
    assert len(alerts) == 1 and alerts[0].title.startswith("Output drift") and "model_version changed from m1 to m2" in alerts[0].details
    assert len(signals) == 1 and signals[0].payload["reason_code"] == "output_drift"

    # Same drift again: no new alert, no new re-run.
    second = env["client"].post(f"/output-guardrails/drift/{env['ai_system_id']}/evaluate", headers=env["headers"]["admin"]).json()
    assert second["new_drift"] == [] and second["alert"] is None and len(calls) == 1
    report = env["client"].get(f"/output-guardrails/drift/{env['ai_system_id']}", headers=env["headers"]["viewer"]).json()
    assert report["last_alert"]["drift_alert_id"] == alerts[0].id

    # The re-run setting off: a fresh drift (alert state reset by a new baseline) alerts without asking for a re-run.
    env["client"].patch(f"/output-guardrails/drift/{env['ai_system_id']}/settings", headers=env["headers"]["admin"], json={"rerun_redteam_on_drift": False})
    env["client"].put(f"/output-guardrails/drift/{env['ai_system_id']}/baseline", headers=env["headers"]["admin"], json={"kind": "version", "field": "model_version", "value": "m1"})
    third = env["client"].post(f"/output-guardrails/drift/{env['ai_system_id']}/evaluate", headers=env["headers"]["admin"]).json()
    assert third["alert"] is not None and third["alert"]["reused_open_alert"] is True and third["redteam_schedules_marked"] is None
    assert len(calls) == 1
    with env["SessionLocal"]() as db:
        assert len(list(db.scalars(select(DriftAlert).where(DriftAlert.ai_system_id == env["ai_system_id"])))) == 1
    assert env["client"].post(f"/output-guardrails/drift/{env['ai_system_id']}/evaluate", headers=env["headers"]["viewer"]).status_code == 403


def test_drift_that_clears_alerts_again_when_it_returns(env) -> None:
    _drifting_traffic(env)
    with env["SessionLocal"]() as db:
        first = drift.evaluate_and_alert(db, tenant_id=env["tenant_id"], ai_system_id=env["ai_system_id"])
        db.commit()
        assert first["alert"] is not None
        # The check stops drifting (simulated through the stored state as the report would clear it).
        row = db.scalar(select(OutputDriftSettings))
        row.alert_state = {**row.alert_state, "drifting": []}
        db.commit()
        again = drift.evaluate_and_alert(db, tenant_id=env["tenant_id"], ai_system_id=env["ai_system_id"])
        db.commit()
    assert again["new_drift"] and again["alert"] is not None


def test_the_daily_beat_task_evaluates_every_ai_system_with_traffic(env, monkeypatch) -> None:
    from celery.schedules import crontab

    from app.jobs import celery_app as celery_module
    from app.jobs import output_drift_jobs

    entry = celery_module.celery_app.conf.beat_schedule["output-drift-daily"]
    assert entry["task"] == output_drift_jobs.EVALUATE_TASK and isinstance(entry["schedule"], crontab)
    assert entry["options"]["queue"] == "monitoring"
    assert output_drift_jobs.EVALUATE_TASK in celery_module.celery_app.tasks

    _drifting_traffic(env)
    calls: list[str] = []
    monkeypatch.setattr("app.services.redteam_validation.fingerprint.notify_ai_system_changed", lambda t, a, reason, db=None: calls.append(reason) or 0)
    monkeypatch.setattr(output_drift_jobs, "SessionLocal", env["SessionLocal"])
    monkeypatch.setattr(output_drift_jobs, "tracked_scheduled_job", lambda *args, **kwargs: nullcontext())
    out = output_drift_jobs.evaluate_output_drift.run()
    assert out["evaluated"] == 1 and out["drift"] == [env["ai_system_id"]] and len(out["alerts"]) == 1 and out["failed"] == []
    assert calls == ["output_drift"]
    again = output_drift_jobs.evaluate_output_drift.run()
    assert again["evaluated"] == 1 and again["alerts"] == []
    with env["SessionLocal"]() as db:
        row = db.scalar(select(OutputDriftSettings).where(OutputDriftSettings.ai_system_id == env["ai_system_id"]))
        assert row.last_summary["severity"] == "drift" and row.last_evaluated_at is not None


def test_only_red_team_traffic_is_not_evaluated(env) -> None:
    _seed(env, check_id=CHECK_GROUNDEDNESS, n=40, not_allowed=40, days_ago=1, source="redteam")
    with env["SessionLocal"]() as db:
        assert drift.evaluate_all(db)["evaluated"] == 0


# ---------------------------------------------------------------------------------------------------------------------
# Migration
# ---------------------------------------------------------------------------------------------------------------------


def test_migration_0118_creates_the_model_table_and_downgrade_removes_it(tmp_path) -> None:
    from alembic.config import Config
    from alembic.script import ScriptDirectory

    config = Config(str(API_ROOT / "app/db/migrations/alembic.ini"))
    config.set_main_option("script_location", str(API_ROOT / "app/db/migrations"))
    script = ScriptDirectory.from_config(config)
    assert script.get_revision("0118_output_drift").down_revision == "0117_redteam_validation"

    migration = import_module("app.db.migrations.versions.0118_output_drift")
    engine = create_engine(f"sqlite+pysqlite:///{tmp_path / 'm.sqlite3'}")
    with engine.begin() as connection:
        migration.op = Operations(MigrationContext.configure(connection))  # type: ignore[attr-defined]
        migration.upgrade()
        columns = {column["name"] for column in inspect(connection).get_columns("output_drift_settings")}
        assert columns == {column.name for column in OutputDriftSettings.__table__.columns}
        migration.downgrade()
        assert "output_drift_settings" not in inspect(connection).get_table_names()
