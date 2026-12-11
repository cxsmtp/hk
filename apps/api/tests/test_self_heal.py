"""A health check given --heal-after N stops PID 1 at the Nth failure in a row, so the restart policy starts the
container again (Docker and Podman alike); a success resets the count; the first minutes after a start are not
counted."""

from __future__ import annotations

import signal

import pytest

from app.cli import healthcheck, self_heal


@pytest.fixture()
def state(tmp_path, monkeypatch):
    monkeypatch.setattr(self_heal, "STATE_DIR", tmp_path)
    monkeypatch.delenv("HAWK_SELF_HEAL_GRACE", raising=False)
    return tmp_path


def test_heal_after_is_taken_out_of_the_arguments() -> None:
    assert self_heal.take_heal_after(["--heal-after", "5", "/health/ready"]) == (5, ["/health/ready"])
    assert self_heal.take_heal_after(["--heal-after=3"]) == (3, [])
    assert self_heal.take_heal_after(["/x"]) == (0, ["/x"])


def test_the_nth_failure_in_a_row_stops_pid_1_and_a_success_resets_the_count(state) -> None:
    kills: list[tuple[int, int]] = []

    def kill(pid: int, sig: int) -> None:
        kills.append((pid, sig))

    def check(ok: bool) -> bool:
        return self_heal.record(ok, name="api", heal_after=3, kill=kill, uptime=lambda: 10_000.0)

    assert not check(False) and not check(False)
    assert not check(True)  # reset
    assert not check(False) and not check(False)
    assert check(False)
    assert kills == [(1, signal.SIGTERM)]
    assert not list(state.iterdir())  # the count starts again after the restart


def test_failures_just_after_a_start_are_not_counted_and_zero_only_reports(state) -> None:
    kills: list[int] = []
    for _ in range(10):
        assert not self_heal.record(False, name="api", heal_after=2, kill=lambda p, s: kills.append(p), uptime=lambda: 30.0)
        assert not self_heal.record(False, name="other", heal_after=0, kill=lambda p, s: kills.append(p), uptime=lambda: 1e6)
    assert kills == []


def test_the_http_check_counts_its_failures_by_port_and_path(state, monkeypatch) -> None:
    seen: list[tuple[bool, str, int]] = []
    monkeypatch.setattr(healthcheck, "check", lambda port, path: 1)
    monkeypatch.setattr(self_heal, "record", lambda ok, *, name, heal_after: seen.append((ok, name, heal_after)))
    monkeypatch.setenv("HAWK_API_PORT", "8081")
    assert healthcheck.main(["--heal-after", "5", "/"]) == 1
    assert seen == [(False, "http-8081/", 5)]
