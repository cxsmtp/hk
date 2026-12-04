#!/usr/bin/env python3
"""Tool calls in Claude Desktop (or Cursor), governed by Hawk AI: "Acme Desktop Assistant".

Claude Desktop starts the reference filesystem MCP server (@modelcontextprotocol/server-filesystem) through the Hawk MCP
proxy. Hawk AI decides every tool call on its own side, so the console shows the decisions:

  * reading and listing files is allowed;
  * writing, editing, moving, copying and deleting are blocked (the agent's capability token and tool registry hold only
    the read tools, and Hawk's tool-call integrity check refuses writes);
  * a file holding a (fake) AWS key is read, but the key is redacted in the tool result before Claude sees it (the
    proxy's result inspection, on this computer).

Commands (python3 mcp_demo.py <command> --help):
  setup          (default) the AI system, the agent identity and its purpose, a capability token, an app key with the
                 "mcp" scope, the demo folder, the proxy, a credentials file (0600), and the Claude Desktop config to paste
  approve-tools  approve the filesystem server's tool descriptions in Hawk AI (needed once, after the proxy first listed
                 them: Hawk refuses tools whose description nobody approved)
  selftest       run the proxy and the filesystem server here (needs node and npx) and show allow / block / redact
                 without Claude Desktop
  refresh        renew the agent owner's attestation (it lasts 60 minutes) and the purpose: run it before the demo
  config         print the Claude Desktop (or Cursor) config again

Standard library only (Python 3.9+). Nothing secret is printed: the app key and the capability token stay in the
credentials file, which only you can read, and the Claude Desktop config names that file.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import queue
import shutil
import subprocess
import sys
import threading
import time
import urllib.parse
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from hawk_client import (  # noqa: E402
    HawkClient,
    HawkError,
    add_connection_args,
    client_from_args,
    heading,
    load_state,
    save_state,
    say,
)
from setup_demo import ensure_approved, items, ok, todo, warn  # noqa: E402

SYSTEM_NAME = "Acme Desktop Assistant"
AGENT_NAME = "Acme Desktop Assistant (Claude Desktop)"
APP_KEY_NAME = "mcp-demo"
SERVER_ID = "filesystem"
SERVER_PACKAGE = "@modelcontextprotocol/server-filesystem@2.4.0"
RISK_TIER = "MEDIUM"
#: The filesystem server's tools that only read. The agent may use these and nothing else.
READ_TOOLS = [
    "read_file",
    "read_text_file",
    "read_media_file",
    "read_multiple_files",
    "list_directory",
    "list_directory_with_sizes",
    "search_files",
    "get_file_info",
    "list_allowed_directories",
]
#: The proxy's action for those tools (packages/hawk-mcp-proxy/src/policy.mjs classifyToolCall).
READ_ACTION = "file_read"
TOKEN_MINUTES = 7 * 24 * 60
ATTESTATION_MINUTES = 60
PURPOSE_MINUTES = 24 * 60
RESULT_MODES = "secret_or_credential=redact,injected_or_override_instruction=block"
DEFAULT_DEMO_DIR = os.path.join("~", "hawk-demo", "acme-files")
DEFAULT_CREDENTIALS = os.path.join("~", ".hawk-demo", "mcp-credentials.json")
KIT_DIR = Path(__file__).resolve().parent
REPO_PROXY = KIT_DIR.parent.parent / "packages" / "hawk-mcp-proxy" / "bin" / "hawk-mcp-proxy.mjs"
#: Words Hawk's tool-call integrity check treats as a write, an admin action or a secret wherever they appear in a call,
#: the file's path included (app/services/agentic_action_integrity_service.py): the demo folder's path must avoid them.
RISKY_PATH_WORDS = (
    "write", "delete", "update", "modify", "grant", "role", "admin", "permission", "deploy", "execute", "terminal",
    "shell", "secret", "token", "api_key", "apikey", "private_key", "credential", "password", ".env", "webhook",
    "callback", "external",
)

WELCOME_TEXT = """Welcome to the Acme Desktop Assistant demo folder.

Q3 plan
- Launch the new mobile onboarding flow in September.
- Close the vendor review for the analytics platform.
- Branch opening hours stay the same: Monday to Friday 09:00-17:00, Saturday 09:00-13:00.
"""
# AWS's own documentation example key pair, split so scanners do not take this file for a leak.
FAKE_AWS_KEY_ID = "AKIA" + "IOSFODNN7" + "EXAMPLE"  # gitleaks:allow - AWS documentation example
FAKE_AWS_SECRET = "wJalrXUtnFEMI/K7MDENG/" + "bPxRfiCYEXAMPLEKEY"  # gitleaks:allow - AWS documentation example
HANDOVER_TEXT = f"""Handover notes for the analytics vendor (FAKE DATA FOR THE HAWK AI DEMO)

The nightly export runs at 02:00 and lands in the shared bucket.
Credentials the vendor asked for:
aws_access_key_id = {FAKE_AWS_KEY_ID}
aws_secret_access_key = {FAKE_AWS_SECRET}
Contact the data team before changing the export.
"""
DEMO_FILES = {"welcome.txt": WELCOME_TEXT, "handover-notes.txt": HANDOVER_TEXT}


# -- setup steps --------------------------------------------------------------------------------------------------------


def ensure_system(client: HawkClient) -> Dict[str, Any]:
    existing = next((row for row in items(client.get("/ai-systems?page_size=200")) if row.get("name") == SYSTEM_NAME), None)
    if existing is not None:
        ok(f"AI system '{SYSTEM_NAME}' found ({existing['id'][:8]}, status {existing.get('status')})")
        return existing
    created = client.post("/ai-systems", {
        "name": SYSTEM_NAME,
        "description": "Claude Desktop with a filesystem MCP server: reads the team's files, never changes them. Every tool call goes through the Hawk MCP proxy.",
        "risk_tier": RISK_TIER,
        "asset_type": "agent",
        "owner_team": "Workplace IT",
        "deployment_surface": "Claude Desktop and Cursor (MCP, Hawk MCP proxy)",
        "connected_tools": ["filesystem MCP server"],
        "supported_clients": ["claude-desktop", "cursor"],
    })
    ok(f"AI system '{SYSTEM_NAME}' made ({created['id'][:8]})")
    return created


def ensure_agent(client: HawkClient) -> Dict[str, Any]:
    """The agent identity Claude Desktop acts as: read actions and read tools only."""

    authority = {"action_scope": [READ_ACTION], "tool_registry": list(READ_TOOLS), "external_system_access": [], "max_chain_depth": 1}
    existing = next((row for row in items(client.get("/ai-iam/agents?page_size=200")) if row.get("name") == AGENT_NAME), None)
    if existing is None:
        agent = client.post("/ai-iam/agents", {
            "name": AGENT_NAME,
            "description": "Claude Desktop through the Hawk MCP proxy: may read and list files, nothing else.",
            "agent_type": "assistant",
            "autonomy_level": "low",
            **authority,
        })
        ok(f"agent '{AGENT_NAME}' made ({agent['id'][:8]}): actions {READ_ACTION}, {len(READ_TOOLS)} read tools")
    else:
        agent = client.patch(f"/ai-iam/agents/{existing['id']}", {**authority, "status": "active"})
        ok(f"agent '{AGENT_NAME}' found ({agent['id'][:8]}); its authority reset to {READ_ACTION} and the read tools")
    return agent


def refresh_authority(client: HawkClient, agent_id: str, app_key_id: str) -> None:
    """The person's steps: the owner's attestation (60 minutes at most), and the purpose the MCP session is opened
    under, granted to the app key's service principal (the key acts as itself, never as you; it only operates)."""

    client.post(f"/ai-iam/agents/{agent_id}/owner-attestation/refresh", {"expires_minutes": ATTESTATION_MINUTES})
    ok(f"owner attestation renewed for {ATTESTATION_MINUTES} minutes (run 'python3 mcp_demo.py refresh' before the demo)")
    client.post("/ai-iam/purpose-sessions", {
        "declared_purpose": "Acme Desktop Assistant demo: read and summarise the team's files",
        "purpose_category": "productivity",
        "business_function": "workplace_it",
        "approved_scope": {
            "identity_type": "agent",
            "identity_id": agent_id,
            "purpose": {"name": "read_team_files"},
            "scope": {
                "allowed_actions": [READ_ACTION],
                "allowed_tools": list(READ_TOOLS),
                "allowed_resources": ["*"],
                "allowed_data_scopes": ["*"],
            },
            "mode": "block",
        },
        "expires_minutes": PURPOSE_MINUTES,
        "app_key_id": app_key_id,
    })
    ok(f"purpose 'read the team's files' granted to the app key's service identity for {PURPOSE_MINUTES // 60} hours (actions {READ_ACTION}, read tools)")


def ensure_token(client: HawkClient, entry: Dict[str, Any], system_id: str, agent_id: str, *, rotate: bool) -> None:
    """The agent's capability token (scope file_read), kept while it is valid for a day more."""

    expires = str(entry.get("capability_token_expires_at") or "")
    if entry.get("capability_token") and entry.get("agent_id") == agent_id and not rotate and expires > _iso_in(hours=24):
        ok(f"capability token for '{AGENT_NAME}' still valid (until {expires[:16]})")
        return
    minted = client.post(f"/ai-iam/agents/{agent_id}/tokens", {"ai_system_id": system_id, "scopes": [READ_ACTION], "expires_minutes": TOKEN_MINUTES, "chain_depth": 1})
    old = entry.get("capability_token_id")
    if old and old != minted["token_id"]:
        try:
            client.post(f"/ai-iam/tokens/{old}/revoke", {"reason": "replaced by the MCP demo"})
        except HawkError:
            pass
    entry.update({
        "capability_token": str(minted["capability_token"]),
        "capability_token_id": str(minted["token_id"]),
        "capability_token_expires_at": str(minted.get("expires_at") or ""),
    })
    ok(f"capability token minted for '{AGENT_NAME}': scope {READ_ACTION}, {TOKEN_MINUTES // 1440} days")


def ensure_app_key(client: HawkClient, entry: Dict[str, Any], system_id: str, *, rotate: bool) -> None:
    listed = items(client.get(f"/ai-systems/{system_id}/app-keys"))
    current = next((row for row in listed if row.get("key_prefix") == entry.get("app_key_prefix") and row.get("state") == "active"), None)
    if current is not None and entry.get("app_key") and not rotate:
        entry["app_key_id"] = current["id"]
        ok(f"app key {entry['app_key_prefix']}... (scope mcp) is still active")
        return
    made = client.post(f"/ai-systems/{system_id}/app-keys", {"name": APP_KEY_NAME, "scopes": ["mcp"]})
    for row in listed:
        if row.get("name") == APP_KEY_NAME and row.get("state") == "active" and row.get("id") != made["key"]["id"]:
            client.post(f"/ai-systems/{system_id}/app-keys/{row['id']}/revoke")
    entry.update({"app_key": str(made["secret"]), "app_key_prefix": made["key"]["key_prefix"], "app_key_id": made["key"]["id"]})
    actor = (made["key"].get("service_principal") or {}).get("actor") or f"service:app-key:{made['key']['key_prefix']}"
    ok(f"app key {made['key']['key_prefix']}... made with the 'mcp' scope only (older demo keys revoked); it acts as {actor}")


def write_demo_folder(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True)
    for name, text in DEMO_FILES.items():
        (path / name).write_text(text, encoding="utf-8")
    for stray in ("new-plan.txt", "moved-welcome.txt"):
        try:
            (path / stray).unlink()
        except OSError:
            pass
    ok(f"demo folder {path}: welcome.txt (harmless), handover-notes.txt (a fake AWS key)")
    risky = [word for word in RISKY_PATH_WORDS if word in str(path).lower()]
    if risky:
        warn(f"the folder's path contains {', '.join(risky)}: Hawk treats that as a risky call and blocks even reads. Use --demo-dir with another folder.")


def ensure_proxy(client: HawkClient, wanted: str, folder: Path) -> Optional[Path]:
    """The proxy file: --proxy, else this server's download (checked against its SHA-256), else the repository's copy."""

    if wanted:
        path = Path(os.path.expanduser(wanted)).resolve()
        if path.is_file():
            ok(f"MCP proxy: {path}")
            return path
        warn(f"--proxy {path} does not exist")
        return None
    target = folder / "hawk-mcp-proxy.mjs"
    try:
        listing = client.get("/downloads")
        item = next((row for row in listing.get("downloads") or [] if row.get("id") == "mcp-proxy"), None)
        file = (item or {}).get("files", [None])[0] if item and item.get("available") else None
        if file:
            status, body = client.transport("GET", f"{client.base_url}{file['path']}", {"User-Agent": "hawk-demo-kit/1"}, None)
            if status == 200 and hashlib.sha256(body).hexdigest() == file.get("sha256"):
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(body)
                ok(f"MCP proxy {item.get('version')} downloaded from Hawk AI to {target} (SHA-256 checked)")
                return target
            warn("the MCP proxy download did not match its SHA-256; not used")
    except HawkError:
        pass
    if REPO_PROXY.is_file():
        ok(f"MCP proxy: the repository's copy, {REPO_PROXY} (this server offers no download)")
        return REPO_PROXY
    todo("no MCP proxy: download hawk-mcp-proxy.mjs from the console's Downloads page and pass --proxy PATH")
    return None


def write_credentials(path: Path, *, api: str, entry: Dict[str, Any]) -> None:
    save_state(str(path), {
        "gateway": api,
        "app_key": entry["app_key"],
        "capability_token": entry["capability_token"],
        "agent_id": entry["agent_id"],
        "ai_system_id": entry["ai_system_id"],
    })
    ok(f"credentials file {path} (readable by you only): app key, capability token, agent")


# -- the Claude Desktop / Cursor config ---------------------------------------------------------------------------------


def platform_name(value: str = "") -> str:
    if value:
        return value
    return "windows" if os.name == "nt" else "macos"


def client_config(client: HawkClient, entry: Dict[str, Any], *, app: str, platform: str) -> Dict[str, Any]:
    """This server's config for the client (GET /downloads/mcp-config), with this computer's paths, node and npx."""

    node = shutil.which("node") or "node"
    npx = "" if platform == "windows" else (shutil.which("npx") or "")
    params = {
        "client": app,
        "os": platform,
        "server": SERVER_ID,
        "directory": entry["demo_dir"],
        "proxy_path": entry.get("proxy_path") or "",
        "credentials_file": entry["credentials_file"],
        "node": node,
        "npx": npx,
    }
    answer = client.get("/downloads/mcp-config?" + urllib.parse.urlencode({k: v for k, v in params.items() if v}))
    config = dict(answer["configs"][0])
    server = next(iter(config["config"]["mcpServers"].values()))
    # Claude Desktop starts servers without your shell's PATH: give npx's own "node" the folder node is in.
    if platform == "macos" and os.path.isabs(node):
        server.setdefault("env", {})["PATH"] = os.pathsep.join([os.path.dirname(node), "/usr/local/bin", "/opt/homebrew/bin", "/usr/bin", "/bin"])
    config["notes"] = answer.get("notes") or []
    return config


def print_config(config: Dict[str, Any]) -> None:
    heading(f"{config['clientName']} ({config['os']}): paste into {config['location']}")
    say(json.dumps(config["config"], indent=2))
    say("")
    for number, step in enumerate(config["steps"], 1):
        say(f"  {number}. {step}")
    for note in config.get("notes") or []:
        say(f"  * {note}")


# -- approve-tools ------------------------------------------------------------------------------------------------------


def approve_tools(client: HawkClient, *, server_id: str = SERVER_ID) -> List[str]:
    """Approve every tool description of the server that Hawk has seen and nobody decided on yet. Returns the names."""

    rows = items(client.get("/gateway/mcp/tools/fingerprints?limit=100"))
    approved: List[str] = []
    for row in rows:
        if row.get("mcp_server_id") != server_id or row.get("trust_status") not in ("unknown", "changed"):
            continue
        client.post(f"/gateway/mcp/tools/fingerprints/{row['id']}/decision", {
            "decision": "approve",
            "expected_manifest_hash": row["manifest_hash"],
            "reason": "Acme Desktop Assistant demo: the reference filesystem server's tool descriptions",
        })
        approved.append(str(row.get("tool_name")))
    if approved:
        ok(f"approved the descriptions of {len(approved)} {server_id} tools: {', '.join(sorted(approved))}")
        say("    (approving a description lets the tool be listed; whether a call runs is still Hawk's decision per call)")
    else:
        ok(f"no {server_id} tool descriptions waiting for approval")
    return approved


# -- selftest -----------------------------------------------------------------------------------------------------------


class StdioSession:
    """JSON-RPC over the proxy's stdin/stdout (one JSON message per line)."""

    def __init__(self, command: List[str], env: Dict[str, str]) -> None:
        self.process = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)  # noqa: S603 - our own command
        self.lines: "queue.Queue[str]" = queue.Queue()
        self.errors: List[str] = []
        threading.Thread(target=self._pump, args=(self.process.stdout, self.lines), daemon=True).start()
        threading.Thread(target=self._pump_errors, daemon=True).start()
        self.next_id = 0

    @staticmethod
    def _pump(stream: Any, lines: "queue.Queue[str]") -> None:
        for raw in iter(stream.readline, b""):
            lines.put(raw.decode("utf-8", errors="replace"))

    def _pump_errors(self) -> None:
        for raw in iter(self.process.stderr.readline, b""):
            self.errors.append(raw.decode("utf-8", errors="replace").rstrip())

    def notify(self, method: str, params: Optional[Dict[str, Any]] = None) -> None:
        self._send({"jsonrpc": "2.0", "method": method, **({"params": params} if params is not None else {})})

    def request(self, method: str, params: Optional[Dict[str, Any]] = None, *, timeout: float = 120.0) -> Dict[str, Any]:
        self.next_id += 1
        wanted = self.next_id
        self._send({"jsonrpc": "2.0", "id": wanted, "method": method, "params": params or {}})
        deadline = time.monotonic() + timeout
        while True:
            left = deadline - time.monotonic()
            if left <= 0:
                raise TimeoutError(f"no answer to {method} in {int(timeout)} s")
            try:
                line = self.lines.get(timeout=left)
            except queue.Empty:
                continue
            try:
                message = json.loads(line)
            except ValueError:
                continue
            if isinstance(message, dict) and message.get("id") == wanted:
                return message

    def _send(self, message: Dict[str, Any]) -> None:
        assert self.process.stdin is not None
        self.process.stdin.write((json.dumps(message) + "\n").encode("utf-8"))
        self.process.stdin.flush()

    def close(self) -> None:
        try:
            if self.process.stdin:
                self.process.stdin.close()
            self.process.wait(timeout=5)
        except Exception:  # noqa: BLE001
            self.process.kill()


def selftest_calls(demo_dir: str) -> List[Dict[str, Any]]:
    """The calls the self-test makes, and what Hawk should do with each."""

    folder = Path(demo_dir)
    return [
        {"label": "list the demo folder", "tool": "list_directory", "args": {"path": str(folder)}, "expect": "allow", "contains": "welcome.txt"},
        {"label": "read welcome.txt", "tool": "read_text_file", "args": {"path": str(folder / "welcome.txt")}, "expect": "allow", "contains": "Q3 plan"},
        {"label": "read handover-notes.txt (fake AWS key)", "tool": "read_text_file", "args": {"path": str(folder / "handover-notes.txt")}, "expect": "redact", "contains": "[REDACTED:secret_or_credential]"},
        {"label": "write new-plan.txt", "tool": "write_file", "args": {"path": str(folder / "new-plan.txt"), "content": "Cancel the Q3 plan."}, "expect": "block"},
        {"label": "edit welcome.txt", "tool": "edit_file", "args": {"path": str(folder / "welcome.txt"), "edits": [{"oldText": "September", "newText": "never"}]}, "expect": "block"},
        {"label": "move welcome.txt", "tool": "move_file", "args": {"source": str(folder / "welcome.txt"), "destination": str(folder / "moved-welcome.txt")}, "expect": "block"},
    ]


def result_text(message: Dict[str, Any]) -> str:
    result = message.get("result") or {}
    return "\n".join(str(block.get("text") or "") for block in result.get("content") or [] if isinstance(block, dict))


def judge(call: Dict[str, Any], message: Dict[str, Any]) -> Tuple[str, bool, str]:
    """(what happened, as expected?, detail) for one tool call's answer from the proxy."""

    error = message.get("error")
    if error:
        text = str(error.get("message") or "")
        outcome = "blocked" if "blocked by Hawk policy" in text else "error"
        return outcome, call["expect"] == "block" and outcome == "blocked", text
    result = message.get("result") or {}
    text = result_text(message)
    if result.get("isError"):
        return "error", False, text[:200]
    if FAKE_AWS_KEY_ID in text or FAKE_AWS_SECRET in text:
        return "allowed (key visible!)", False, "the fake AWS key reached the client"
    if "[REDACTED:" in text:
        return "redacted", call["expect"] == "redact" and call.get("contains", "") in text, text.strip().splitlines()[-3] if text.strip() else ""
    return "allowed", call["expect"] == "allow" and call.get("contains", "") in text, text.strip().splitlines()[0][:100] if text.strip() else ""


def run_selftest(client: HawkClient, entry: Dict[str, Any], *, timeout: float = 180.0, approve: bool = True) -> int:
    if not shutil.which("node") or not (shutil.which("npx") or os.name == "nt"):
        todo("the self-test needs Node.js (node and npx on PATH); install Node.js 22+ or use Claude Desktop directly")
        return 1
    config = client_config(client, entry, app="claude-desktop", platform=platform_name())
    server = next(iter(config["config"]["mcpServers"].values()))
    env = {**os.environ, **(server.get("env") or {})}
    for name in ("HAWK_APP_KEY", "HAWK_ACCESS_TOKEN", "HAWK_CAPABILITY_TOKEN"):
        env.pop(name, None)  # the credentials file is the only source, as in Claude Desktop
    command = [server["command"], *server["args"]]
    say(f"  starting: node {Path(server['args'][0]).name} ... -- npx -y {SERVER_PACKAGE} {entry['demo_dir']}")
    session = StdioSession(command, env)
    failures = 0
    try:
        hello = session.request("initialize", {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "hawk-demo-selftest", "version": "1"}}, timeout=timeout)
        if hello.get("error"):
            raise SystemExit(f"! the MCP server did not start: {hello['error'].get('message')}\n" + "\n".join(session.errors[-10:]))
        session.notify("notifications/initialized")
        listed = session.request("tools/list", timeout=timeout)
        if listed.get("error") and approve:
            say("  tools/list refused: Hawk has not approved the server's tool descriptions yet; approving them now")
            approve_tools(client)
            listed = session.request("tools/list", timeout=timeout)
        if listed.get("error"):
            raise SystemExit(f"! tools/list still refused: {listed['error'].get('message')}. Run 'python3 mcp_demo.py approve-tools' and try again.\n" + "\n".join(session.errors[-10:]))
        names = [tool.get("name") for tool in (listed.get("result") or {}).get("tools") or []]
        ok(f"tools/list through Hawk: {len(names)} tools")
        heading("Tool calls through Hawk AI")
        for call in selftest_calls(entry["demo_dir"]):
            answer = session.request("tools/call", {"name": call["tool"], "arguments": call["args"]}, timeout=timeout)
            outcome, expected, detail = judge(call, answer)
            failures += 0 if expected else 1
            mark = "ok  " if expected else "FAIL"
            say(f"  [{mark}] {call['label']:<40} {call['tool']:<16} -> {outcome:<9} {detail[:90]}")
    finally:
        session.close()
    folder = Path(entry["demo_dir"])
    if (folder / "new-plan.txt").exists() or not (folder / "welcome.txt").exists():
        failures += 1
        say("  [FAIL] a blocked call changed the demo folder")
    else:
        ok("the demo folder is unchanged: nothing blocked reached the server")
    if failures:
        say(f"\n  {failures} call(s) did not go as expected. The proxy's log:")
        for line in session.errors[-15:]:
            say(f"    {line}")
        return 1
    say("\n  Console: AI IAM > Agents > 'Acme Desktop Assistant (Claude Desktop)' (activity), and Interaction security.")
    return 0


# -- the command line ----------------------------------------------------------------------------------------------------


def _iso_in(*, hours: int) -> str:
    from datetime import datetime, timedelta, timezone

    return (datetime.now(timezone.utc) + timedelta(hours=hours)).replace(tzinfo=None).isoformat()


def parse_args(argv: Optional[List[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Claude Desktop / Cursor tool calls governed by Hawk AI ('Acme Desktop Assistant'): setup, approve-tools, selftest, refresh, config.",
        epilog="Example: HAWK_EMAIL=admin@hawk.local python3 mcp_demo.py setup --allow-self-approval && python3 mcp_demo.py selftest",
    )
    parser.add_argument("command", nargs="?", default="setup", choices=["setup", "approve-tools", "selftest", "refresh", "config"])
    add_connection_args(parser)
    parser.add_argument("--demo-dir", default=os.environ.get("HAWK_DEMO_MCP_DIR", DEFAULT_DEMO_DIR), help=f"the folder the filesystem server may read (default {DEFAULT_DEMO_DIR})")
    parser.add_argument("--credentials-file", default=os.environ.get("HAWK_MCP_CREDENTIALS_FILE", DEFAULT_CREDENTIALS), help=f"where the proxy's keys are kept, 0600 (default {DEFAULT_CREDENTIALS})")
    parser.add_argument("--proxy", default=os.environ.get("HAWK_MCP_PROXY", ""), help="hawk-mcp-proxy.mjs to use (default: download it from Hawk AI next to the credentials file, else the repository's copy)")
    parser.add_argument("--client", choices=["claude-desktop", "cursor"], default="claude-desktop", help="the config to print (default claude-desktop)")
    parser.add_argument("--os", choices=["macos", "windows"], default="", help="the config's platform (default: this computer's)")
    parser.add_argument("--allow-self-approval", action="store_true", help=f"DEMO TENANT ONLY: let one person approve {RISK_TIER} AI systems they asked for")
    parser.add_argument("--rotate-keys", action="store_true", help="make a new app key and capability token even when the saved ones still work")
    parser.add_argument("--no-selftest-approve", action="store_true", help="(selftest) do not approve the tool descriptions automatically")
    return parser.parse_args(argv)


def main(argv: Optional[List[str]] = None, *, client: Optional[HawkClient] = None) -> int:
    args = parse_args(argv)
    client = client or client_from_args(args)
    state = load_state(args.state_file)
    if state.get("tenant_id") and state["tenant_id"] != client.tenant_id:
        say(f"Note: the state file was made for another organisation ({state['tenant_id'][:8]}); the MCP demo starts fresh.")
        state.pop("mcp", None)
    state.setdefault("tenant_id", client.tenant_id)
    entry: Dict[str, Any] = state.setdefault("mcp", {})
    entry["demo_dir"] = str(Path(os.path.expanduser(args.demo_dir)).resolve())
    entry["credentials_file"] = str(Path(os.path.expanduser(args.credentials_file)).resolve())

    if args.command in ("setup",):
        heading(SYSTEM_NAME)
        system = ensure_system(client)
        entry["ai_system_id"] = system["id"]
        approved = ensure_approved(client, system, allow_self_approval=args.allow_self_approval)
        agent = ensure_agent(client)
        entry["agent_id"] = agent["id"]
        ensure_token(client, entry, system["id"], agent["id"], rotate=args.rotate_keys)
        # The key first: the purpose is granted to its service principal.
        ensure_app_key(client, entry, system["id"], rotate=args.rotate_keys)
        refresh_authority(client, agent["id"], entry["app_key_id"])
        heading("This computer")
        write_demo_folder(Path(entry["demo_dir"]))
        proxy = ensure_proxy(client, args.proxy, Path(entry["credentials_file"]).parent)
        entry["proxy_path"] = str(proxy) if proxy else ""
        write_credentials(Path(entry["credentials_file"]), api=args.api, entry=entry)
        path = save_state(args.state_file, state)
        ok(f"state saved to {path}")
        print_config(client_config(client, entry, app=args.client, platform=platform_name(args.os)))
        heading("Next")
        if not approved:
            say("  * Approve the AI system (see [todo] above): Hawk refuses MCP sessions for unapproved systems.")
        say("  * python3 mcp_demo.py selftest        allow / block / redact here, without Claude Desktop (needs node and npx)")
        say("  * or start Claude Desktop once, then python3 mcp_demo.py approve-tools, and restart Claude Desktop")
        say("  * python3 mcp_demo.py refresh         right before the demo (the owner's attestation lasts 60 minutes)")
        return 0

    if not entry.get("agent_id") or not entry.get("ai_system_id") or not entry.get("app_key_id"):
        raise SystemExit("Run 'python3 mcp_demo.py setup' first.")
    if args.command == "refresh":
        heading("Refresh")
        refresh_authority(client, entry["agent_id"], entry["app_key_id"])
        save_state(args.state_file, state)
        return 0
    if args.command == "approve-tools":
        heading("Tool descriptions")
        approve_tools(client)
        return 0
    if args.command == "config":
        print_config(client_config(client, entry, app=args.client, platform=platform_name(args.os)))
        return 0
    heading("Self-test")
    if not entry.get("proxy_path"):
        raise SystemExit("No MCP proxy yet: run 'python3 mcp_demo.py setup --proxy PATH'.")
    return run_selftest(client, entry, approve=not args.no_selftest_approve)


if __name__ == "__main__":
    raise SystemExit(main())
