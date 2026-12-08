"""The MCP proxy for Claude Desktop and Cursor, offered for download by this server (app/api/routers/downloads.py; the
sign-in page's Downloads, apps/web/src/app/downloads/page.tsx).

What the image ships (infra/Dockerfile.api, stage ``mcp-proxy``; packages/hawk-mcp-proxy/scripts/build-bundle.mjs), in
HAWK_MCP_PROXY_RELEASE_DIR (default /workspace/mcp-proxy-release): ``hawk-mcp-proxy.mjs``, the proxy as one file for
Node.js 18+, and ``release.json`` (its version, size and SHA-256). The file is offered only when it matches its
release.json.

GET /downloads/mcp-config gives the Claude Desktop / Cursor configuration that runs an MCP server (today the reference
filesystem server) behind the proxy, pointed at this server, for macOS and Windows. It never holds a key: the app key
and the capability token are placeholders the user replaces on their own computer (or a credentials file the proxy
reads). packages/hawk-mcp-proxy/src/client-config.mjs builds the same configuration (``hawk-mcp-proxy config``): keep the
two in step.
"""

from __future__ import annotations

import functools
import hashlib
import json
import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from app.core.config import settings
from app.services.extension_downloads import Origin

BUNDLE_NAME = "hawk-mcp-proxy.mjs"
BUNDLE_PATH = "/downloads/hawk-mcp-proxy.mjs"
CONFIG_PATH = "/downloads/mcp-config"
MAX_BUNDLE_BYTES = 8 * 1024 * 1024
MISSING_MESSAGE = "This server has no MCP proxy package (it was built without one)."

FILESYSTEM_SERVER_PACKAGE = "@modelcontextprotocol/server-filesystem@2.4.0"
APP_KEY_PLACEHOLDER = "REPLACE_WITH_HAWK_APP_KEY"
CAPABILITY_TOKEN_PLACEHOLDER = "REPLACE_WITH_CAPABILITY_TOKEN"
AGENT_ID_PLACEHOLDER = "REPLACE_WITH_AGENT_ID"
DEFAULT_RESULT_INSPECTION_MODES = "secret_or_credential=redact,injected_or_override_instruction=block"
CLIENTS = ("claude-desktop", "cursor")
PLATFORMS = ("macos", "windows")
SERVERS = ("filesystem",)
CLIENT_NAMES = {"claude-desktop": "Claude Desktop", "cursor": "Cursor"}
CONFIG_LOCATIONS = {
    "claude-desktop": {
        "macos": "~/Library/Application Support/Claude/claude_desktop_config.json",
        "windows": "%APPDATA%\\Claude\\claude_desktop_config.json",
    },
    "cursor": {
        "macos": "~/.cursor/mcp.json",
        "windows": "%USERPROFILE%\\.cursor\\mcp.json",
    },
}
EXAMPLE_PATHS = {
    "macos": {"proxy": "/Users/YOUR_NAME/hawk/hawk-mcp-proxy.mjs", "directory": "/Users/YOUR_NAME/hawk-demo/acme-files"},
    "windows": {"proxy": "C:\\Users\\YOUR_NAME\\hawk\\hawk-mcp-proxy.mjs", "directory": "C:\\Users\\YOUR_NAME\\hawk-demo\\acme-files"},
}
_VERSION = re.compile(r"^\d+(\.\d+){0,3}([-+][0-9A-Za-z.-]{1,32})?$")
_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_ID = re.compile(r"^[A-Za-z0-9_.:-]{1,128}$")
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")


class ConfigRequestInvalid(ValueError):
    pass


@dataclass(frozen=True)
class ProxyRelease:
    root: Path
    version: str
    size: int
    sha256: str

    @property
    def file(self) -> Path:
        return self.root / BUNDLE_NAME


def release_dir() -> Path:
    return Path(str(os.environ.get("HAWK_MCP_PROXY_RELEASE_DIR") or settings.hawk_mcp_proxy_release_dir))


def _stamp(root: Path) -> str:
    parts = []
    for name in ("release.json", BUNDLE_NAME):
        try:
            stat = (root / name).stat()
            parts.append(f"{stat.st_mtime_ns}:{stat.st_size}")
        except OSError:
            parts.append("-")
    return "|".join(parts)


def load_release() -> ProxyRelease | None:
    """The bundle the image ships, or None (a build without the mcp-proxy stage, tests, or a file that does not match
    its release.json)."""

    root = release_dir()
    return _load(str(root), _stamp(root))


@functools.lru_cache(maxsize=4)
def _load(root_text: str, stamp: str) -> ProxyRelease | None:
    del stamp  # the cache key: a new release.json or bundle is read again
    root = Path(root_text)
    try:
        raw = json.loads((root / "release.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(raw, dict):
        return None
    version = str(raw.get("version") or "")
    expected = str(raw.get("sha256") or "").lower()
    if not _VERSION.match(version) or not _SHA256.match(expected):
        return None
    path = root / BUNDLE_NAME
    try:
        if path.is_symlink() or not path.is_file() or path.stat().st_size > MAX_BUNDLE_BYTES:
            return None
        body = path.read_bytes()
    except OSError:
        return None
    if hashlib.sha256(body).hexdigest() != expected:
        return None
    return ProxyRelease(root=root, version=version, size=len(body), sha256=expected)


def download_item(release: ProxyRelease | None, origin: Origin) -> dict[str, Any]:
    """The MCP proxy's entry in GET /downloads."""

    item: dict[str, Any] = {
        "id": "mcp-proxy",
        "kind": "mcp-proxy",
        "name": "MCP proxy for Claude Desktop / Cursor",
        "description": (
            "Puts Hawk AI between Claude Desktop (or Cursor) and an MCP server: Hawk decides every tool call, blocked "
            "calls never reach the server, and secrets in tool results are redacted."
        ),
        "clients": [CLIENT_NAMES[client] for client in CLIENTS],
        "available": release is not None,
        "version": release.version if release else None,
        "files": [],
        "configPath": CONFIG_PATH,
        "configUrl": origin.url(CONFIG_PATH),
        "steps": {
            "install": [
                "Install Node.js 22 or later on the computer that runs Claude Desktop or Cursor.",
                "Download hawk-mcp-proxy.mjs and save it in a folder you keep, e.g. ~/hawk (Windows: %USERPROFILE%\\hawk).",
                "Check its SHA-256 against the one shown here (macOS: shasum -a 256 hawk-mcp-proxy.mjs; Windows: certutil -hashfile hawk-mcp-proxy.mjs SHA256).",
                "Ask your Hawk AI administrator for an app key with the \"mcp\" scope, the agent ID and its capability token.",
                "Make the configuration below for your client and computer, replace the placeholders, and restart the client.",
            ],
        },
    }
    if release is None:
        item["message"] = MISSING_MESSAGE
        return item
    item["files"].append({
        "id": "mcp-proxy",
        "label": "Download hawk-mcp-proxy.mjs",
        "name": BUNDLE_NAME,
        "path": BUNDLE_PATH,
        "url": origin.url(BUNDLE_PATH),
        "size": release.size,
        "sha256": release.sha256,
        "contentType": "text/javascript",
    })
    return item


# ---- The Claude Desktop / Cursor configuration -------------------------------------------------------------------------


def _choose(value: str | None, allowed: tuple[str, ...], name: str, default: str) -> str:
    text = str(value or default).strip().lower()
    if text in ("mac", "darwin", "osx"):
        text = "macos"
    if text in ("win", "win32"):
        text = "windows"
    if text not in allowed:
        raise ConfigRequestInvalid(f"{name} must be one of: {', '.join(allowed)}.")
    return text


def _clean(value: str | None, name: str, *, max_length: int = 1024) -> str:
    text = str(value or "").strip()
    if len(text) > max_length or _CONTROL.search(text):
        raise ConfigRequestInvalid(f"{name} is not valid.")
    return text


def client_config(
    *,
    gateway: str,
    client: str = "claude-desktop",
    platform: str = "macos",
    server: str = "filesystem",
    directory: str = "",
    proxy_path: str = "",
    node_path: str = "",
    npx_path: str = "",
    agent_id: str = "",
    credentials_file: str = "",
) -> dict[str, Any]:
    """One server entry that starts the Hawk MCP proxy, which starts the MCP server (as client-config.mjs)."""

    client = _choose(client, CLIENTS, "client", "claude-desktop")
    platform = _choose(platform, PLATFORMS, "os", "macos")
    server = _choose(server, SERVERS, "server", "filesystem")
    examples = EXAMPLE_PATHS[platform]
    proxy = _clean(proxy_path, "proxy_path") or examples["proxy"]
    folder = _clean(directory, "directory") or examples["directory"]
    node = _clean(node_path, "node") or "node"
    npx = _clean(npx_path, "npx") or "npx"
    credentials = _clean(credentials_file, "credentials_file")
    agent = _clean(agent_id, "agent_id", max_length=128)
    if agent and not _ID.match(agent):
        raise ConfigRequestInvalid("agent_id is not valid.")
    args = [proxy, "--gateway", gateway.rstrip("/")]
    if credentials:
        args += ["--credentials-file", credentials]
        if agent:
            args += ["--agent-id", agent]
    else:
        args += ["--agent-id", agent or AGENT_ID_PLACEHOLDER]
    args += ["--server-id", server, "--client-app", client, "--result-inspection-modes", DEFAULT_RESULT_INSPECTION_MODES, "--"]
    # Windows: npx is a .cmd script, which Node starts only through the command interpreter.
    args += ["cmd", "/c", "npx"] if platform == "windows" and npx == "npx" else [npx]
    args += ["-y", FILESYSTEM_SERVER_PACKAGE, folder]
    entry: dict[str, Any] = {"command": node, "args": args}
    if not credentials:
        entry["env"] = {"HAWK_APP_KEY": APP_KEY_PLACEHOLDER, "HAWK_CAPABILITY_TOKEN": CAPABILITY_TOKEN_PLACEHOLDER}
    return {"mcpServers": {f"hawk-{server}": entry}}


def setup_steps(*, client: str, platform: str, credentials_file: str = "") -> list[str]:
    app = CLIENT_NAMES[client]
    return [
        f"Install Node.js 22 or later{' (node and npx on PATH)' if platform == 'windows' else ''}, and save hawk-mcp-proxy.mjs where the configuration's first argument says.",
        "Keep the credentials file readable by you only: it holds the app key and the capability token."
        if credentials_file
        else "Replace REPLACE_WITH_HAWK_APP_KEY, REPLACE_WITH_CAPABILITY_TOKEN and REPLACE_WITH_AGENT_ID with the values your Hawk administrator gave you.",
        f'Merge the "mcpServers" entry into {CONFIG_LOCATIONS[client][platform]} (create the file if it is missing).',
        f"Quit {app} completely and start it again; the server appears as "
        + ("an MCP server in Cursor's settings." if client == "cursor" else "a tool in the chat's tools menu."),
        'Every tool call is now decided by Hawk: allowed calls run, blocked calls return "MCP tool call blocked by Hawk policy", and secrets in results are redacted.',
    ]


def mcp_config(origin: Origin, params: dict[str, str | None], *, self_signed: bool = False) -> dict[str, Any]:
    """GET /downloads/mcp-config: the configuration for each client and platform asked for (all four by default)."""

    clients = [_choose(params.get("client"), CLIENTS, "client", "")] if params.get("client") else list(CLIENTS)
    platforms = [_choose(params.get("os"), PLATFORMS, "os", "")] if params.get("os") else list(PLATFORMS)
    server = _choose(params.get("server"), SERVERS, "server", "filesystem")
    gateway = origin.api
    configs = []
    for client in clients:
        for platform in platforms:
            config = client_config(
                gateway=gateway,
                client=client,
                platform=platform,
                server=server,
                directory=params.get("directory") or "",
                proxy_path=params.get("proxy_path") or "",
                node_path=params.get("node") or "",
                npx_path=params.get("npx") or "",
                agent_id=params.get("agent_id") or "",
                credentials_file=params.get("credentials_file") or "",
            )
            configs.append({
                "client": client,
                "clientName": CLIENT_NAMES[client],
                "os": platform,
                "location": CONFIG_LOCATIONS[client][platform],
                "config": config,
                "steps": setup_steps(client=client, platform=platform, credentials_file=params.get("credentials_file") or ""),
            })
    notes = [
        "The configuration holds no key: the credentials file on your own computer does (chmod 600)."
        if params.get("credentials_file")
        else "The configuration holds no key: replace the placeholders on your own computer, never in a shared file.",
        "Claude Desktop and Cursor start the proxy without your shell's PATH: if they report that node or npx was not "
        "found, use the full path (macOS: which node; Windows: where node).",
        f"The reference filesystem server is pinned ({FILESYSTEM_SERVER_PACKAGE}): Hawk approves each tool's description, "
        "so a newer version shows up as changed tools until they are approved again.",
    ]
    if self_signed and origin.scheme == "https":
        notes.append(
            "This server's HTTPS certificate is self-signed: add \"NODE_EXTRA_CA_CERTS\": \"<path to Hawk AI's CA "
            "certificate>\" to the entry's env, or Node.js will refuse the connection."
        )
    return {
        "server": server,
        "gateway": gateway,
        "serverPackage": FILESYSTEM_SERVER_PACKAGE,
        "proxyUrl": origin.url(BUNDLE_PATH),
        "configs": configs,
        "notes": notes,
    }
