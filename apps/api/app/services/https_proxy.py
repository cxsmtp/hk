"""How Hawk AI's front proxy (Caddy) is told what Settings → HTTPS decided.

CxMissionZero is one process: it serves HTTPS itself and changes its own TLS context. Hawk runs several containers and
terminates TLS in its front proxy (deploy/compose.yaml, infra/Dockerfile.proxy). So the API owns the HTTPS state
(app/services/https_manager.py) and drives the proxy this way, the one deviation from CxMissionZero's design:

- The API writes the proxy's whole configuration, a Caddyfile, and the certificate in use (with its key) into a folder
  shared with the proxy only (HAWK_PROXY_DIR, the ``hawk-proxy-config`` volume, mounted read-only in the proxy). Each
  file is written whole and flushed, then renamed into place; the certificate files are named after the certificate,
  so a new one is a new path.
- The proxy runs ``caddy run --watch`` on that Caddyfile: Caddy sees the change within a second and reloads with no
  restart, keeping open connections. A configuration Caddy cannot load leaves the one before in use.
- Caddy's admin API stays off: nothing on the network can reconfigure the proxy.

Ports (the proxy's, published by deploy/compose.yaml):
- 8443 (PORT, default 3000): HTTPS in the modes 'https' and 'both'; plain http sent there is answered with a 308
  redirect to https by Caddy's ``http_redirect`` listener wrapper. Plain http in the mode 'http'.
- 8080 (HTTP_REDIRECT_PORT, default 80): plain http. In 'https' it only redirects to https (308), except Let's
  Encrypt's checks; in 'both' and 'http' it serves Hawk AI. CxMissionZero answers both protocols on one port (the
  first byte of each connection decides); Caddy cannot serve plain http on its TLS port, so "http next to HTTPS"
  is on this second port.
- 8081: the container's health check.
"""

from __future__ import annotations

import ipaddress
import os
import re
from collections.abc import Mapping
from pathlib import Path

from app.services.state_file import write_bytes_atomic
from app.services.tls_service import Pem

CADDYFILE = "Caddyfile"
CHALLENGE_PREFIX = "/.well-known/acme-challenge/"
#: The evidence signing public keys (app/services/evidence_signing.py WELL_KNOWN_PATH), answered by the API.
EVIDENCE_KEYS_PATH = "/.well-known/hawk-evidence-keys.json"
# What the console never asks the browser for, on every response (the console's own copy: apps/web/src/lib/security-headers.mjs).
PERMISSIONS_POLICY = ", ".join(
    f"{feature}=()"
    for feature in (
        "accelerometer",
        "autoplay",
        "camera",
        "display-capture",
        "geolocation",
        "gyroscope",
        "magnetometer",
        "microphone",
        "midi",
        "payment",
        "usb",
        "serial",
        "hid",
        "bluetooth",
        "xr-spatial-tracking",
        "interest-cohort",
        "browsing-topics",
    )
)

_RANGES = {
    "loopback": ["127.0.0.0/8", "::1/128"],
    "linklocal": ["169.254.0.0/16", "fe80::/10"],
    "uniquelocal": ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7"],
}


#: Where the proxy finds the API and the console: deploy/compose.yaml's service names. The one-container install
#: (infra/Dockerfile.appliance) sets HAWK_PROXY_API_UPSTREAM and HAWK_PROXY_WEB_UPSTREAM to 127.0.0.1:8000 and :3000.
DEFAULT_API_UPSTREAM = "api:8000"
DEFAULT_WEB_UPSTREAM = "web:3000"
_UPSTREAM = re.compile(r"^[A-Za-z0-9.-]{1,253}:\d{1,5}$")


class ProxySettingError(ValueError):
    pass


def _upstream(value: str | None, default: str) -> str:
    """host:port only (it is written into the Caddyfile): anything else is the default."""

    text = str(value or "").strip()
    return text if _UPSTREAM.fullmatch(text) else default


def trust_proxy_ranges(value: str | None, serving_https: bool) -> list[str]:
    """Whose X-Forwarded-For / -Proto / -Host to believe (TRUST_PROXY), as CxMissionZero reads it: ``loopback``,
    ``linklocal``, ``uniquelocal``, IPs or CIDRs (comma-separated), ``on`` (everyone) or ``off`` (nobody). Unset: only
    a proxy on this machine (``loopback``), and nobody when Hawk serves HTTPS itself, because then it faces the clients
    directly. Applied at the front proxy: the API only ever hears from it."""

    text = str(value or "").strip()
    if not text:
        return [] if serving_https else list(_RANGES["loopback"])
    if re.match(r"^(off|false|no|0|none)$", text, re.I):
        return []
    if re.match(r"^(on|true|yes|all)$", text, re.I):
        return ["0.0.0.0/0", "::/0"]
    if re.match(r"^\d+$", text):
        raise ProxySettingError("TRUST_PROXY as a number of hops is not supported by Hawk's proxy: name the proxy's address or network instead.")
    out: list[str] = []
    for part in (p.strip() for p in text.split(",")):
        if not part:
            continue
        if part.lower() in _RANGES:
            out.extend(_RANGES[part.lower()])
            continue
        try:
            out.append(str(ipaddress.ip_network(part, strict=False)))
        except ValueError as error:
            raise ProxySettingError(f'TRUST_PROXY: "{part}" is not an address, a CIDR, loopback, linklocal or uniquelocal.') from error
    return list(dict.fromkeys(out))


def _quote(value: str) -> str:
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


def render_caddyfile(
    *,
    mode: str,
    cert_file: str | None,
    key_file: str | None,
    min_version: str = "TLSv1.2",
    hsts: str = "",
    trusted: list[str] | None = None,
    https_port: int = 443,
    note: str = "",
    api_upstream: str = DEFAULT_API_UPSTREAM,
    web_upstream: str = DEFAULT_WEB_UPSTREAM,
    private_gate: bool = False,
    hosts: list[str] | None = None,
) -> str:
    """The proxy's configuration for one HTTPS state. ``private_gate``: every request (but Let's Encrypt's checks
    and the gate page) is first put to the API's approved-device check (app/services/private_gate.py). ``hsts`` is the Strict-Transport-Security value ('' for none).
    ``api_upstream`` and ``web_upstream``: where the API and the console answer (their compose service names, or
    127.0.0.1 in the one-container install)."""

    api = _upstream(api_upstream, DEFAULT_API_UPSTREAM)
    web = _upstream(web_upstream, DEFAULT_WEB_UPSTREAM)
    # With the gate on, Hawk AI answers only to its own name (HAWK_HOST / PUBLIC_URL): any other Host header (or none,
    # or an address typed instead of the name) gets nothing but Let's Encrypt's check. The health check is its own
    # server (8081) and unaffected.
    names = [h for h in (hosts or []) if _HOST.fullmatch(h)] if private_gate else []

    secure = mode in ("https", "both") and bool(cert_file and key_file)
    trusted = trusted or []
    trust_line = f"\t\ttrusted_proxies static {' '.join(trusted)}\n" if trusted else ""
    port = "" if https_port == 443 else f":{https_port}"
    protocols = "tls1.3" if min_version == "TLSv1.3" else "tls1.2 tls1.3"
    lines = [
        "# Written by the Hawk AI API (app/services/https_proxy.py) from Settings → HTTPS. Do not edit: it is rewritten",
        "# at every change. To change HTTPS, use Settings → HTTPS, or: docker compose exec api python -m app.cli.https",
        f"# {note}".rstrip(),
        "{",
        "\tadmin off",
        "\tauto_https off",
        "\tskip_install_trust",
        "\tpersist_config off",
        "\tservers :8443 {",
        # No HTTP/3: deploy/compose.yaml publishes TCP only, and Caddy would advertise h3 on the container's port
        # (Alt-Svc: h3=":8443"), not the one people use.
        "\t\tprotocols h1 h2",
    ]
    if secure:
        lines += ["\t\tlistener_wrappers {", "\t\t\thttp_redirect", "\t\t\ttls", "\t\t}"]
    lines += [trust_line.rstrip("\n")] if trust_line else []
    lines += ["\t}", "\tservers :8080 {"]
    lines += [trust_line.rstrip("\n")] if trust_line else []
    lines += [
        "\t}",
        "}",
        "",
        "(acme_challenge) {",
        "\t# Let's Encrypt's check (HTTP-01), answered by the API in every mode.",
        f"\t@acme path {CHALLENGE_PREFIX}*",
        "\thandle @acme {",
        f"\t\treverse_proxy {api} {{",
        "\t\t\theader_up Host api",
        "\t\t}",
        "\t}",
        "}",
        "",
        "(hawk) {",
        "\timport acme_challenge",
        *(_gate_lines(api) if private_gate else []),
        "\t# The public keys evidence is signed with (app/services/evidence_signing.py), for auditors without an account.",
        f"\thandle {EVIDENCE_KEYS_PATH} {{",
        f"\t\treverse_proxy {api}",
        "\t}",
        "\thandle_path /api/* {",
        f"\t\treverse_proxy {api} {{",
        "\t\t\t# Where the browser reaches the API: the console's refresh cookie is scoped to it (app/core/session_cookies.py).",
        "\t\t\theader_up X-Forwarded-Prefix /api",
        "\t\t}",
        "\t}",
        "\thandle {",
        f"\t\treverse_proxy {web}",
        "\t}",
        "\theader {",
        "\t\tX-Content-Type-Options nosniff",
        "\t\tX-Frame-Options DENY",
        "\t\tReferrer-Policy no-referrer",
        f"\t\tPermissions-Policy {_quote(PERMISSIONS_POLICY)}",
        "\t\t-Server",
        "\t}",
        "}",
        "",
    ]
    def address(scheme: str, listen: str) -> str:
        return ", ".join(f"{scheme}://{name}{listen}" for name in names) if names else f"{scheme}://{listen}"

    tls_lines = [
        f"\ttls {_quote(str(cert_file))} {_quote(str(key_file))} {{",
        f"\t\tprotocols {protocols}",
        "\t}",
    ]
    if secure:
        lines += [f"{address('https', ':8443')} {{", *tls_lines, "\timport hawk"]
        if hsts:
            lines.append(f"\theader Strict-Transport-Security {_quote(hsts)}")
        lines += ["}", ""]
    else:
        lines += [f"{address('http', ':8443')} {{", "\timport hawk", "}", ""]
    if mode == "https" and secure:
        lines += [
            f"{address('http', ':8080')} {{",
            "\timport acme_challenge",
            "\thandle {",
            f"\t\tredir https://{{host}}{port}{{uri}} 308",
            "\t}",
            "}",
            "",
        ]
    else:
        lines += [f"{address('http', ':8080')} {{", "\timport hawk", "}", ""]
    if names:
        # Every other Host header: refused (the connection is closed), but Let's Encrypt's check still answers.
        lines += ["# Any other name (a forged Host header, a bare address): nothing is served.", "https://:8443 {" if secure else "http://:8443 {"]
        lines += tls_lines if secure else []
        lines += ["\timport acme_challenge", "\thandle {", "\t\tabort", "\t}", "}", ""]
        lines += ["http://:8080 {", "\timport acme_challenge", "\thandle {", "\t\tabort", "\t}", "}", ""]
    lines += ["# The container's health check only (not published).", "http://:8081 {", '\trespond "ok" 200', "}", ""]
    return "\n".join(lines)


#: Where the gate page is served (the API's /private-gate/ui/), and what the proxy asks before every other request.
GATE_PAGE_PATH = "/__gate/"
GATE_CHECK_URI = "/private-gate/check"
#: The gate's pages, exactly (the API's /private-gate/ui/, /setup and /email).
GATE_PAGES = (GATE_PAGE_PATH, f"{GATE_PAGE_PATH}setup", f"{GATE_PAGE_PATH}email")


_HOST = re.compile(r"^(?=.{1,253}$)[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$")


def _gate_setting(env: Mapping[str, str]) -> bool:
    from app.services import private_gate

    return private_gate.setting(env)


def _site_hosts(env: Mapping[str, str]) -> list[str]:
    """The names Hawk AI answers to: HAWK_HOST and PUBLIC_URL's host (not localhost or an address: those cannot be
    told apart from a forged Host header, so with them the Host header is not restricted)."""

    from urllib.parse import urlsplit

    names = [str(env.get("HAWK_HOST") or "").strip().lower()]
    public = str(env.get("PUBLIC_URL") or "").strip()
    if public:
        names.append((urlsplit(public).hostname or "").lower())
    out = []
    for name in names:
        if not name or name == "localhost" or not _HOST.fullmatch(name):
            continue
        try:
            ipaddress.ip_address(name)
            continue
        except ValueError:
            pass
        out.append(name)
    return list(dict.fromkeys(out))


def _gate_lines(api: str) -> list[str]:
    """The private access gate (HAWK_PRIVATE_GATE=on): Caddy's forward_auth runs before every handle below, so the
    console, the API and static files are all behind it. Not behind it: the gate page itself and Let's Encrypt's
    checks (handled above). The health check is on its own unpublished port (8081) and never passes here. A 2xx from
    the API's check lets the request through; anything else (a redirect to the gate page, or 401) goes to the client."""

    pages = " ".join(GATE_PAGES)
    return [
        "\t# The private access gate (app/services/private_gate.py): only approved devices get further.",
        f"\tredir /__gate {GATE_PAGE_PATH} 308",
        # Its pages by exact path only (no wildcard a crafted path could ride on).
        f"\t@hawk_gate_page path {pages}",
        "\thandle @hawk_gate_page {",
        f"\t\turi replace {GATE_PAGE_PATH} /private-gate/ui/ 1",
        f"\t\treverse_proxy {api}",
        "\t}",
        f"\t@hawk_gated not path {pages} {CHALLENGE_PREFIX}*",
        f"\tforward_auth @hawk_gated {api} {{",
        f"\t\turi {GATE_CHECK_URI}",
        "\t}",
    ]


def render_stopped(reason: str) -> str:
    """No HTTPS and no plain http either: the certificate cannot be used, so nothing is served (CxMissionZero stops
    rather than fall back to plain http). The health check fails with the reason."""

    reason = " ".join(str(reason).split())[:300].replace("`", "'")
    return "\n".join(
        [
            "# Written by the Hawk AI API: HTTPS is not set up correctly, so nothing is served (never plain http instead).",
            f"# {reason}",
            "{",
            "\tadmin off",
            "\tauto_https off",
            "\tpersist_config off",
            "}",
            "",
            "http://:8081 {",
            f"\trespond `HTTPS is not set up correctly: {reason}` 503",
            "}",
            "",
        ]
    )


class ProxyConfig:
    """The folder shared with the proxy (HAWK_PROXY_DIR). Without one (tests, a local run without the proxy) nothing
    is written."""

    def __init__(
        self,
        directory: str | Path | None,
        *,
        api_upstream: str = DEFAULT_API_UPSTREAM,
        web_upstream: str = DEFAULT_WEB_UPSTREAM,
        group_readable: bool = False,
        private_gate: bool = False,
        hosts: list[str] | None = None,
    ) -> None:
        self.directory = Path(directory) if directory else None
        self.private_gate = private_gate
        self.hosts = list(hosts or [])
        self.api_upstream = api_upstream
        self.web_upstream = web_upstream
        # The one-container install: the proxy runs as a user of its own, in the folder's group (setgid, 2750), so the
        # certificate's key is readable by that group (0640) instead of by the API's user only (0600).
        self.group_readable = group_readable

    @classmethod
    def from_env(cls, env: Mapping[str, str] = os.environ) -> "ProxyConfig":
        return cls(
            str(env.get("HAWK_PROXY_DIR") or "").strip() or None,
            api_upstream=str(env.get("HAWK_PROXY_API_UPSTREAM") or "").strip() or DEFAULT_API_UPSTREAM,
            web_upstream=str(env.get("HAWK_PROXY_WEB_UPSTREAM") or "").strip() or DEFAULT_WEB_UPSTREAM,
            group_readable=str(env.get("HAWK_PROXY_GROUP_READABLE") or "").strip().lower() in {"1", "true", "yes", "on"},
            private_gate=_gate_setting(env),
            hosts=_site_hosts(env),
        )

    @property
    def enabled(self) -> bool:
        return self.directory is not None

    def write(self, *, mode: str, pem: Pem | None, fingerprint: str, **options) -> None:
        if not self.directory:
            return
        self.directory.mkdir(parents=True, exist_ok=True, mode=0o700)
        cert_file = key_file = None
        if pem is not None and mode != "http":
            stem = f"live-{fingerprint[:16] or 'none'}"
            cert_file, key_file = self.directory / f"{stem}.crt", self.directory / f"{stem}.key"
            write_bytes_atomic(cert_file, pem.cert, mode=0o644)
            write_bytes_atomic(key_file, pem.key, mode=0o640 if self.group_readable else 0o600)
        options.setdefault("api_upstream", self.api_upstream)
        options.setdefault("web_upstream", self.web_upstream)
        options.setdefault("private_gate", self.private_gate)
        options.setdefault("hosts", self.hosts)
        text = render_caddyfile(mode=mode, cert_file=str(cert_file) if cert_file else None, key_file=str(key_file) if key_file else None, **options)
        write_bytes_atomic(self.directory / CADDYFILE, text.encode("utf-8"), mode=0o644)
        self._tidy(keep={p.name for p in (cert_file, key_file) if p})

    def write_stopped(self, reason: str) -> None:
        if not self.directory:
            return
        self.directory.mkdir(parents=True, exist_ok=True, mode=0o700)
        write_bytes_atomic(self.directory / CADDYFILE, render_stopped(reason).encode("utf-8"), mode=0o644)
        self._tidy(keep=set())

    def _tidy(self, keep: set[str]) -> None:
        """Certificates no longer named in the configuration are removed (keys never linger)."""

        assert self.directory is not None
        for path in self.directory.glob("live-*"):
            if path.name not in keep:
                try:
                    path.unlink()
                except OSError:
                    pass

    def caddyfile(self) -> str:
        if not self.directory:
            return ""
        try:
            return (self.directory / CADDYFILE).read_text(encoding="utf-8")
        except OSError:
            return ""
