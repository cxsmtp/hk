"""The user-mode MSI's stage / enrol / remove logic (hawk_endpoint_agent.windows.msi_bootstrap), platform-neutral.

The MSI itself (service, recovery, ACLs, silent install and uninstall) is proven on Windows by
scripts/windows/test_user_mode_msi.ps1 in .github/workflows/endpoint-windows-msi.yml.
"""

from __future__ import annotations

import base64
import hashlib
import os
import json
import secrets
import time
from pathlib import Path

import pytest

from hawk_endpoint_agent import __main__ as cli
from hawk_endpoint_agent.windows import msi_bootstrap as mb
from hawk_endpoint_agent.windows import secure_tree

HELPER_SHA = "ab" * 32


def _token(**overrides) -> tuple[str, dict]:
    body = {
        "a": "auth-1",
        "c": secrets.token_urlsafe(32),
        "n": secrets.token_urlsafe(32),
        "t": "tenant-1",
        "s": "ai-system-1",
        "e": "",
        "x": int(time.time()) + 3600,
    }
    body.update(overrides)
    raw = base64.urlsafe_b64encode(json.dumps(body).encode()).rstrip(b"=").decode()
    return mb.TOKEN_PREFIX + raw, body


def _package(tmp_path: Path, *, signed: bool) -> Path:
    directory = tmp_path / "program"
    directory.mkdir()
    (directory / mb.PACKAGE_MANIFEST_NAME).write_text(
        "\ufeff" + json.dumps({
            "schema": "hawk.windows-user-mode-package",
            "version": "0.3.77",
            "signed": signed,
            "files": {"hawk-device-identity.exe": HELPER_SHA},
        }),
        encoding="utf-8",
    )
    return directory


class FakeOps:
    """secure_tree.TreeOps stand-in: owners by path, records what was locked."""

    def __init__(self, owners: dict | None = None, links: dict | None = None) -> None:
        self.owners = {Path(k): v for k, v in (owners or {}).items()}
        self.links = {Path(k): v for k, v in (links or {}).items()}
        self.secured: list[Path] = []

    def _info(self, path: Path) -> secure_tree.EntryInfo:
        return secure_tree.EntryInfo(
            is_dir=path.is_dir() and not path.is_symlink(),
            is_reparse=secure_tree.is_reparse(path),
            owner_sid=self.owners.get(path, secure_tree.SYSTEM_SID),
            links=self.links.get(path, 1),
        )

    def inspect(self, path: Path) -> secure_tree.EntryInfo:
        return self._info(path)

    def secure(self, path: Path) -> secure_tree.EntryInfo:
        info = self._info(path)
        self.secured.append(path)
        if not info.is_reparse:
            self.owners[path] = secure_tree.SYSTEM_SID
        return info


class Report:
    def __init__(self, ok: bool, reason: str = "", step: str = "device_identity") -> None:
        self._ok = ok
        self._reason = reason
        self._step = step

    def as_dict(self):
        if self._ok:
            return {"ok": True, "steps": [{"step": "device_identity", "status": "ok"}]}
        return {"ok": False, "steps": [{"step": self._step, "status": "failed", "reason": self._reason}]}


def _stage(tmp_path: Path, token: str, *, profile: str = "development", url: str = "https://hawk.example.com",
           signed: bool = False, tree_ops=None):
    (tmp_path / "ProgramData").mkdir(exist_ok=True)
    config = tmp_path / "ProgramData" / "Hawk" / "EndpointAgent" / "endpoint-agent.json"
    summary = mb.stage(
        config_path=config,
        api_url=url,
        token_text=token,
        security_profile=profile,
        package_dir=_package(tmp_path, signed=signed),
        hostname="LAPTOP-1",
        tree_ops=tree_ops,
    )
    return config, summary


def test_parse_token_round_trip_and_refuses_damage():
    token, body = _token(e="ep-7")
    parsed = mb.parse_token(token)
    assert parsed.tenant_id == "tenant-1" and parsed.ai_system_id == "ai-system-1" and parsed.endpoint_id == "ep-7"
    assert parsed.bundle() == {"authorization_id": "auth-1", "enrollment_code": body["c"], "enrollment_nonce": body["n"]}
    for bad in ("", "nothawk.abc", mb.TOKEN_PREFIX + "!!!", mb.TOKEN_PREFIX + "x" * 3000, _token(c="short")[0],
                _token(t="../etc")[0], _token(x=0)[0], _token(s="")[0]):
        with pytest.raises(mb.StageError) as error:
            mb.parse_token(bad)
        assert body["c"] not in str(error.value)


def test_stage_writes_config_without_secrets_and_parks_the_token(tmp_path):
    token, body = _token()
    ops = FakeOps()
    config, summary = _stage(tmp_path, token, tree_ops=ops)
    assert summary["staged"] is True
    text = config.read_text()
    assert body["c"] not in text and body["n"] not in text and mb.TOKEN_PREFIX not in text
    data = json.loads(text)
    assert data["tenant_id"] == "tenant-1"
    assert data["default_ai_system_id"] == "ai-system-1"
    assert data["key_provider"] == "windows_tpm_cng"
    assert data["identity_helper_sha256"] == HELPER_SHA
    assert data["deployment_mode"] == "managed_machine"
    assert data["windows_native_enforcement_enabled"] is False
    assert data["ipc_enabled"] is False  # the Unix-domain control socket does not exist on Windows
    assert data["endpoint_id"]  # derived from the host name when the token pins none
    pending = json.loads((config.parent / "state" / mb.PENDING_NAME).read_text())
    assert pending["token"] == token
    assert mb.is_msi_install(config)
    # Both folder levels are taken over (owner SYSTEM, protected DACL) before anything is written in them.
    assert ops.secured[:2] == [config.parent.parent, config.parent]
    assert summary["data_folder_was_untrusted"] == 0 and summary["untrusted_entries_removed"] == 0
    status = json.loads((config.parent / "state" / mb.STATUS_NAME).read_text())
    assert status["status"] == "pending" and body["c"] not in json.dumps(status)


def test_token_endpoint_id_wins_over_the_device(tmp_path):
    token, _ = _token(e="finance-laptop-12")
    config, _ = _stage(tmp_path, token)
    assert json.loads(config.read_text())["endpoint_id"] == "finance-laptop-12"


@pytest.mark.parametrize(
    "kwargs, message",
    [
        ({"profile": "bank", "signed": False}, "unsigned"),
        ({"profile": "bank", "signed": True, "url": "http://hawk.example.com"}, "https"),
        ({"profile": "lab"}, "SECURITY_PROFILE"),
        ({"url": "https://hawk.example.com/a b"}, "SERVER_URL"),
        ({"url": ""}, "SERVER_URL is required"),
    ],
)
def test_stage_refusals_fail_the_install(tmp_path, kwargs, message):
    token, body = _token()
    with pytest.raises(mb.StageError) as error:
        _stage(tmp_path, token, **kwargs)
    assert message in str(error.value)
    assert body["c"] not in str(error.value)


def test_expired_token_fails_the_install(tmp_path):
    token, _ = _token(x=int(time.time()) - 5)
    with pytest.raises(mb.StageError, match="expired"):
        _stage(tmp_path, token)


def test_bank_profile_accepts_a_signed_package(tmp_path):
    token, _ = _token()
    config, summary = _stage(tmp_path, token, profile="bank", signed=True)
    assert summary["staged"] and json.loads(config.read_text())["security_profile"] == "bank"


def test_install_without_token_waits_and_upgrade_keeps_identity(tmp_path):
    config, summary = _stage(tmp_path, "")
    assert summary == {
        "ok": True, "staged": False, "reason": "no_enrollment_token",
        "data_folder_was_untrusted": 0, "untrusted_entries_removed": 0,
    }
    assert json.loads((config.parent / "state" / mb.STATUS_NAME).read_text())["status"] == "awaiting_token"
    config.write_text(json.dumps({"ipc_trusted_device_thumbprint": "c" * 64}))
    (tmp_path / "program").rename(tmp_path / "old")
    _, summary = _stage(tmp_path, "")
    assert summary["reason"] == "kept_existing_identity"
    assert json.loads(config.read_text())["ipc_trusted_device_thumbprint"] == "c" * 64


def test_complete_pending_success_deletes_the_token(tmp_path):
    token, body = _token()
    config, _ = _stage(tmp_path, token)
    seen = {}

    def enroll_fn(*, config_path, bundle):
        seen.update(bundle)
        return Report(True)

    assert mb.complete_pending(config, enroll_fn=enroll_fn) == "enrolled"
    assert seen["enrollment_code"] == body["c"] and seen["authorization_id"] == "auth-1"
    assert not (config.parent / "state" / mb.PENDING_NAME).exists()
    assert json.loads((config.parent / "state" / mb.STATUS_NAME).read_text())["status"] == "enrolled"


def test_network_failure_keeps_the_token_and_refusal_deletes_it(tmp_path):
    token, _ = _token()
    config, _ = _stage(tmp_path, token)
    pending = config.parent / "state" / mb.PENDING_NAME
    assert mb.complete_pending(config, enroll_fn=lambda **_: Report(False, "service_unavailable")) == "pending"
    assert pending.exists()
    status = json.loads((config.parent / "state" / mb.STATUS_NAME).read_text())
    assert status == {**status, "status": "pending", "reason": "service_unavailable"}
    assert mb.complete_pending(config, enroll_fn=lambda **_: Report(False, "authorization_invalid_or_expired")) == "failed"
    assert not pending.exists()
    assert json.loads((config.parent / "state" / mb.STATUS_NAME).read_text())["reason"] == "authorization_invalid_or_expired"


def test_token_expiring_while_waiting_is_deleted(tmp_path):
    token, _ = _token(x=int(time.time()) + 60)
    config, _ = _stage(tmp_path, token)
    result = mb.complete_pending(config, enroll_fn=lambda **_: Report(True), now=lambda: time.time() + 120)
    assert result == "expired"
    assert not (config.parent / "state" / mb.PENDING_NAME).exists()


def test_wait_until_enrolled_retries_then_returns(tmp_path):
    token, _ = _token()
    config, _ = _stage(tmp_path, token)
    answers = iter([Report(False, "connection_timeout"), Report(True)])
    sleeps: list[float] = []
    assert mb.wait_until_enrolled(config, enroll_fn=lambda **_: next(answers), sleep=sleeps.append) is True
    assert sleeps == [30.0]


def test_wait_without_token_stays_unenrolled(tmp_path):
    config, _ = _stage(tmp_path, "")
    sleeps: list[float] = []
    assert mb.wait_until_enrolled(config, sleep=sleeps.append, max_rounds=2) is False
    assert sleeps == [300.0]


def test_remove_data_removes_config_token_and_state(tmp_path):
    token, _ = _token()
    config, _ = _stage(tmp_path, token)
    deleted: list[list[str]] = []
    program = tmp_path / "program"
    (program / "hawk-device-identity.exe").write_bytes(b"helper")
    manifest = json.loads((program / mb.PACKAGE_MANIFEST_NAME).read_text(encoding="utf-8-sig"))
    manifest["files"]["hawk-device-identity.exe"] = hashlib.sha256(b"helper").hexdigest()
    (program / mb.PACKAGE_MANIFEST_NAME).write_text(json.dumps(manifest), encoding="utf-8")
    result = mb.remove_data(config.parent, package_dir=program, key_runner=lambda argv: deleted.append(argv) or 0)
    assert not config.parent.exists()
    assert not config.parent.parent.exists(), "the empty Hawk parent goes too"
    assert result == {"device_key": "device_key_deleted"}
    assert deleted and deleted[0][1:] == ["destroy", "HawkEndpointAgentDeviceKey"]


def test_cli_refuses_a_token_outside_the_installer(capsys):
    with pytest.raises(SystemExit, match="only accepted from the MSI"):
        cli.main(["--enrollment-token", "hawkenr1.x"])


def test_cli_stage_reports_refusal_without_the_token(tmp_path, capsys, monkeypatch):
    token, body = _token()
    monkeypatch.setattr(mb, "install_dir", lambda: _package(tmp_path, signed=False))
    code = cli.main([
        "--msi-stage-enrollment", "--config", str(tmp_path / "data" / "endpoint-agent.json"),
        "--api-url", "https://hawk.example.com", "--security-profile", "bank", "--enrollment-token", token,
    ])
    out = capsys.readouterr().out
    assert code == 1 and "unsigned" in out and body["c"] not in out


USERS_SID = "S-1-5-32-545"


def _data_dir(tmp_path: Path) -> Path:
    return tmp_path / "ProgramData" / "Hawk" / "EndpointAgent"


def test_a_user_precreated_data_folder_is_taken_over_and_emptied(tmp_path):
    # A standard user made the folders before the install and planted a configuration the SYSTEM service would
    # trust (development profile, own identity helper, an "enrolled" thumbprint) plus their own state folder.
    data = _data_dir(tmp_path)
    (data / "state").mkdir(parents=True)
    planted = data / "endpoint-agent.json"
    planted.write_text(json.dumps({"security_profile": "development", "ipc_trusted_device_thumbprint": "a" * 64}))
    (data / "state" / "x.json").write_text("{}")
    ops = FakeOps(owners={data.parent: USERS_SID, data: USERS_SID, planted: USERS_SID, data / "state": USERS_SID})
    config, summary = _stage(tmp_path, "", tree_ops=ops)
    assert summary["reason"] == "no_enrollment_token", "the planted 'enrolled' configuration is not kept"
    assert summary["data_folder_was_untrusted"] == 1 and summary["untrusted_entries_removed"] >= 2
    assert not planted.exists() and not (data / "state" / "x.json").exists()
    assert ops.owners[data.parent] == ops.owners[data] == secure_tree.SYSTEM_SID


def test_an_untrusted_file_in_a_trusted_folder_is_removed_and_ours_are_kept(tmp_path):
    data = _data_dir(tmp_path)
    data.mkdir(parents=True)
    ours = data / mb.MARKER_NAME
    ours.write_text("{}")
    theirs = data / "endpoint-agent.json"
    theirs.write_text("{}")
    linked = data / "hard.json"
    linked.write_text("{}")
    ops = FakeOps(owners={theirs: USERS_SID}, links={linked: 2})
    _, summary = _stage(tmp_path, "", tree_ops=ops)
    assert summary["untrusted_entries_removed"] == 2
    assert not theirs.exists() and not linked.exists() and ours.exists()


@pytest.mark.skipif(not hasattr(os, "symlink"), reason="needs symbolic links")
def test_a_link_for_the_data_folder_refuses_the_install(tmp_path):
    target = tmp_path / "victim"
    target.mkdir()
    (tmp_path / "ProgramData" / "Hawk").mkdir(parents=True)
    os.symlink(target, _data_dir(tmp_path), target_is_directory=True)
    token, _ = _token()
    with pytest.raises(mb.StageError, match="link"):
        _stage(tmp_path, token, tree_ops=FakeOps())
    assert list(target.iterdir()) == [], "nothing was written through the link"


@pytest.mark.skipif(not hasattr(os, "symlink"), reason="needs symbolic links")
def test_a_link_for_the_hawk_parent_refuses_the_install(tmp_path):
    target = tmp_path / "victim"
    target.mkdir()
    (tmp_path / "ProgramData").mkdir()
    os.symlink(target, tmp_path / "ProgramData" / "Hawk", target_is_directory=True)
    with pytest.raises(mb.StageError, match="link"):
        _stage(tmp_path, "", tree_ops=FakeOps())
    assert list(target.iterdir()) == []


@pytest.mark.skipif(not hasattr(os, "symlink"), reason="needs symbolic links")
def test_a_link_inside_the_data_folder_refuses_the_install(tmp_path):
    target = tmp_path / "victim"
    target.mkdir()
    data = _data_dir(tmp_path)
    data.mkdir(parents=True)
    os.symlink(target, data / "state", target_is_directory=True)
    with pytest.raises(mb.StageError, match="link"):
        _stage(tmp_path, "", tree_ops=FakeOps())
    assert list(target.iterdir()) == []


def test_a_folder_that_stays_untrusted_after_locking_refuses_the_install(tmp_path):
    class StubbornOps(FakeOps):
        def secure(self, path):
            info = self._info(path)
            self.secured.append(path)
            return info  # owner never changes

    data = _data_dir(tmp_path)
    data.mkdir(parents=True)
    with pytest.raises(mb.StageError, match="SYSTEM"):
        _stage(tmp_path, "", tree_ops=StubbornOps(owners={data: USERS_SID}))


@pytest.mark.skipif(not hasattr(os, "symlink"), reason="needs symbolic links")
def test_remove_data_removes_links_as_links(tmp_path):
    victim = tmp_path / "victim"
    victim.mkdir()
    (victim / "keep.txt").write_text("keep")
    data = _data_dir(tmp_path)
    (data / "state").mkdir(parents=True)
    os.symlink(victim, data / "state" / "junction", target_is_directory=True)
    os.symlink(victim / "keep.txt", data / "file-link")
    mb.remove_data(data, key_runner=lambda argv: 0, package_dir=tmp_path / "missing")
    assert not data.exists()
    assert (victim / "keep.txt").read_text() == "keep", "the link target is untouched"


def test_device_key_deletion_refuses_a_swapped_helper(tmp_path):
    program = _package(tmp_path, signed=True)
    (program / "hawk-device-identity.exe").write_bytes(b"not the built helper")
    calls: list = []
    assert mb.delete_device_key(program, runner=lambda argv: calls.append(argv) or 0) == "device_key_helper_untrusted"
    assert calls == []
