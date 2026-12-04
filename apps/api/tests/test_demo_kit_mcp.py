"""examples/demo-kit/mcp_demo.py: "Acme Desktop Assistant", tool calls in Claude Desktop governed by Hawk AI.

The kit's script runs as shipped, against this API through the demo kit's transport (tests/test_demo_kit.py). The real
proxy and filesystem server (the script's selftest) need node and npx and are not started here; the proxy has its own
tests (packages/hawk-mcp-proxy/tests/app-key-desktop.test.mjs).
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
from typing import Any

import pytest

from app.core.config import settings
from app.services import mcp_proxy_downloads
from tests.test_demo_kit import API, _signed_in, env  # noqa: F401 - env is the shared fixture

import hawk_client  # noqa: E402 - on sys.path through tests.test_demo_kit
import mcp_demo  # noqa: E402

BUNDLE = b"#!/usr/bin/env node\n// the proxy, as the image ships it (test stand-in)\n"


@pytest.fixture()
def desktop(env, tmp_path, monkeypatch):  # noqa: F811 - the fixture above
    monkeypatch.setattr(settings, "mcp_persisted_sessions_required", True, raising=False)
    release = tmp_path / "mcp-proxy-release"
    release.mkdir()
    (release / mcp_proxy_downloads.BUNDLE_NAME).write_bytes(BUNDLE)
    (release / "release.json").write_text(json.dumps({"version": "0.4.0", "sha256": hashlib.sha256(BUNDLE).hexdigest()}))
    monkeypatch.setenv("HAWK_MCP_PROXY_RELEASE_DIR", str(release))
    mcp_proxy_downloads._load.cache_clear()
    from app.api.routers import downloads as downloads_router

    downloads_router.limiter.reset()
    paths = {
        "demo_dir": tmp_path / "hawk-demo" / "acme-files",
        "credentials": tmp_path / "home" / ".hawk-demo" / "mcp-credentials.json",
    }
    yield {**env, **paths}
    mcp_proxy_downloads._load.cache_clear()


def _run(desktop, command: str, *extra: str) -> int:
    argv = [
        command, "--api", API, "--email", desktop["email"], "--state-file", desktop["state_file"],
        "--demo-dir", str(desktop["demo_dir"]), "--credentials-file", str(desktop["credentials"]), "--os", "macos", *extra,
    ]
    return mcp_demo.main(argv, client=_signed_in(desktop))


def test_setup_makes_the_agent_the_key_the_folder_and_the_config(desktop, capsys) -> None:
    assert _run(desktop, "setup", "--allow-self-approval") == 0
    out = capsys.readouterr().out
    assert "[todo]" not in out, out
    entry = hawk_client.load_state(desktop["state_file"])["mcp"]
    api = _signed_in(desktop)

    # The key: scope "mcp" only, saved in the credentials file, never printed.
    assert entry["app_key"].startswith("hk_app_") and entry["app_key"] not in out
    assert f"it acts as service:app-key:{entry['app_key_prefix']}" in out and "granted to the app key's service identity" in out
    assert entry["capability_token"] not in out
    keys = [row for row in api.get(f"/ai-systems/{entry['ai_system_id']}/app-keys")["items"] if row["state"] == "active"]
    assert [row["scopes"] for row in keys] == [["mcp"]]
    credentials = json.loads(desktop["credentials"].read_text())
    assert credentials["app_key"] == entry["app_key"] and credentials["agent_id"] == entry["agent_id"]
    assert credentials["gateway"] == API
    if os.name == "posix":
        assert (desktop["credentials"].stat().st_mode & 0o777) == 0o600

    # The agent may read, nothing else.
    agents = api.get("/ai-iam/agents?page_size=200")
    agent = next(row for row in (agents if isinstance(agents, list) else agents["items"]) if row["id"] == entry["agent_id"])
    assert agent["name"] == mcp_demo.AGENT_NAME
    assert agent["action_scope"] == ["file_read"]
    assert set(agent["tool_registry"]) == set(mcp_demo.READ_TOOLS)
    assert api.get(f"/ai-systems/{entry['ai_system_id']}")["name"] == "Acme Desktop Assistant"

    # The demo folder: a harmless file and one with the AWS documentation's example key.
    assert (desktop["demo_dir"] / "welcome.txt").read_text() == mcp_demo.WELCOME_TEXT
    assert mcp_demo.FAKE_AWS_KEY_ID in (desktop["demo_dir"] / "handover-notes.txt").read_text()

    # The proxy came from this server's downloads, checked against its SHA-256.
    proxy = Path(entry["proxy_path"])
    assert proxy == desktop["credentials"].parent / "hawk-mcp-proxy.mjs" and proxy.read_bytes() == BUNDLE

    # The Claude Desktop config names the credentials file and holds no key.
    assert "~/Library/Application Support/Claude/claude_desktop_config.json" in out
    config_text = out[out.index('"mcpServers"'):]
    assert str(desktop["credentials"]) in config_text and "hk_app_" not in config_text and "REPLACE_WITH_HAWK_APP_KEY" not in config_text
    assert mcp_demo.SERVER_PACKAGE in out

    # Again: the same agent and key (safe to rerun before every demo).
    assert _run(desktop, "setup", "--allow-self-approval") == 0
    again = hawk_client.load_state(desktop["state_file"])["mcp"]
    assert (again["agent_id"], again["app_key"], again["capability_token"]) == (entry["agent_id"], entry["app_key"], entry["capability_token"])


def test_the_saved_key_reads_and_changes_are_refused_once_the_tools_are_approved(desktop, capsys) -> None:
    # (pytest names tmp_path after the test: its name avoids the words in mcp_demo.RISKY_PATH_WORDS, as the folder must.)
    assert _run(desktop, "setup", "--allow-self-approval") == 0
    entry = hawk_client.load_state(desktop["state_file"])["mcp"]
    client = desktop["client"]
    key = {"Authorization": f"Bearer {entry['app_key']}"}

    # What the proxy does when Claude Desktop starts it: open a session and send the tools for scanning.
    opened = client.post("/gateway/mcp/sessions/open", headers=key, json={
        "ai_system_id": "", "agent_id": entry["agent_id"], "capability_token": entry["capability_token"], "expires_minutes": 480,
    })
    assert opened.status_code in (200, 201), opened.text
    fingerprints = {}
    for tool in ("read_text_file", "write_file"):
        scanned = client.post("/gateway/mcp/tools/scan", headers=key, json={
            "mcp_server_id": "filesystem", "tool_name": tool, "description": f"{tool} in the allowed folders", "schema": {"type": "object"},
        })
        assert scanned.status_code == 200, scanned.text
        fingerprints[tool] = scanned.json()["tool_fingerprint_id"]

    capsys.readouterr()
    assert _run(desktop, "approve-tools") == 0
    assert "approved the descriptions of 2 filesystem tools" in capsys.readouterr().out
    assert _run(desktop, "approve-tools") == 0
    assert "no filesystem tool descriptions waiting" in capsys.readouterr().out

    def decide(tool: str, action: str) -> str:
        response = client.post("/gateway/mcp/authorize", headers=key, json={
            "ai_system_id": "", "actor_id": entry["agent_id"], "capability_token": entry["capability_token"], "action": action,
            "resource": f"{desktop['demo_dir']}/welcome.txt", "chain_depth": 1, "provider": "mcp", "tool_name": tool,
            "tool_usage_meta": {"mcp_server_id": "filesystem", "tool_fingerprint_id": fingerprints[tool], "parameters": {"path": f"{desktop['demo_dir']}/welcome.txt"}},
            "session_id": opened.json()["session_id"],
        })
        assert response.status_code == 200, response.text
        return response.json()["decision"]

    assert decide("read_text_file", "file_read") == "allow"
    assert decide("write_file", "file_write") == "block"

    # Before the demo: refresh the owner's attestation and the purpose; print the Windows config.
    assert _run(desktop, "refresh") == 0
    capsys.readouterr()
    assert mcp_demo.main([
        "config", "--api", API, "--email", desktop["email"], "--state-file", desktop["state_file"], "--demo-dir",
        str(desktop["demo_dir"]), "--credentials-file", str(desktop["credentials"]), "--os", "windows",
    ], client=_signed_in(desktop)) == 0
    out = capsys.readouterr().out
    assert "%APPDATA%\\Claude\\claude_desktop_config.json" in out and '"cmd"' in out
    assert entry["app_key"][:12] not in out and entry["capability_token"] not in out


def test_the_selftest_judges_each_answer() -> None:
    calls = {call["tool"] + ":" + call["label"]: call for call in mcp_demo.selftest_calls("/demo")}
    listing, welcome, handover, write = (
        next(call for key, call in calls.items() if key.startswith(prefix))
        for prefix in ("list_directory", "read_text_file:read welcome", "read_text_file:read handover", "write_file")
    )

    def answer(text: str) -> dict[str, Any]:
        return {"result": {"content": [{"type": "text", "text": text}]}}

    assert mcp_demo.judge(listing, answer("[FILE] welcome.txt\n[FILE] handover-notes.txt"))[:2] == ("allowed", True)
    assert mcp_demo.judge(welcome, answer("Welcome ... the Q3 plan ..."))[:2] == ("allowed", True)
    assert mcp_demo.judge(handover, answer("Vendor\nkey = [REDACTED:secret_or_credential]\nend\n"))[:2] == ("redacted", True)
    assert mcp_demo.judge(handover, answer(f"key = {mcp_demo.FAKE_AWS_KEY_ID}"))[:2] == ("allowed (key visible!)", False)
    blocked = {"error": {"code": -32001, "message": "MCP tool call blocked by Hawk policy"}}
    assert mcp_demo.judge(write, blocked)[:2] == ("blocked", True)
    assert mcp_demo.judge(write, answer("Successfully wrote"))[:2] == ("allowed", False)
    assert mcp_demo.judge(welcome, blocked)[:2] == ("blocked", False)


def test_the_demo_folder_avoids_words_hawk_treats_as_risky() -> None:
    for name, text in mcp_demo.DEMO_FILES.items():
        lowered = name.lower()
        assert not any(word in lowered for word in mcp_demo.RISKY_PATH_WORDS), name
    with pytest.raises(SystemExit) as stopped:
        mcp_demo.main(["--help"])
    assert stopped.value.code == 0
