"""Where alerts and SIEM events may go, and how their addresses and secrets are kept.

Every request goes through the connectors' HTTP layer (app/services/connector_http.py): the outbound destination
policy on every request and redirect (https only, the name resolved once and the connection pinned to the address
checked), a timeout, and a retry of a request that could not connect or was answered 429/503.

What each kind may reach:

- Slack: ``hooks.slack.com`` only.
- Microsoft Teams: Power Automate / Teams workflows (``*.logic.azure.com``, ``*.environment.api.powerplatform.com``)
  and the older incoming webhooks (``*.webhook.office.com``, ``outlook.office.com``).
- Microsoft Sentinel: the Entra sign-in hosts and data collection endpoints (``*.ingest.monitor.azure.com``, and the
  US Government and China clouds').
- A webhook, Splunk HEC (on-premises or ``*.splunkcloud.com``) and syslog: the address the administrator typed.

As for connectors, the address must resolve to public addresses only. A collector on the company network (10.x,
192.168.x, ...) is reached only when the server's administrator lists its origin in OUTBOUND_DESTINATION_ALLOWLIST
under ``alerts`` (Slack, Teams, webhooks) or ``siem`` (Splunk HEC, Sentinel, syslog: ``https://host:port`` names the
syslog collector too). Loopback, link-local and cloud metadata addresses are never reached, listed or not.
"""

from __future__ import annotations

import ipaddress
import socket
from typing import Any, Callable, Collection, Mapping
from urllib.parse import urlsplit

from app.services.connector_http import ConnectorHttp
from app.services.connector_secret_service import decrypt_connector_secrets, encrypt_connector_secrets
from app.services.outbound_destination_policy import (
    OutboundDestinationPolicy,
    OutboundDestinationPolicyError,
    ValidatedDestination,
    canonical_origin,
    parse_administrator_allowlist,
)
from app.services.outbound_url import blocked_host

#: The administrator allowlist's key for each family (OUTBOUND_DESTINATION_ALLOWLIST).
ALLOWLIST_KEYS = {"slack": "alerts", "teams": "alerts", "webhook": "alerts", "splunk_hec": "siem", "sentinel": "siem", "syslog": "siem"}

BUILT_IN_ORIGINS: dict[str, tuple[str, ...]] = {
    "slack": ("https://hooks.slack.com",),
    "teams": ("https://outlook.office.com",),
    "sentinel": ("https://login.microsoftonline.com", "https://login.microsoftonline.us", "https://login.chinacloudapi.cn"),
}
BUILT_IN_SUFFIXES: dict[str, tuple[str, ...]] = {
    "teams": ("webhook.office.com", "logic.azure.com", "environment.api.powerplatform.com"),
    "splunk_hec": ("splunkcloud.com",),
    "sentinel": ("ingest.monitor.azure.com", "ingest.monitor.azure.us", "ingest.monitor.azure.cn"),
}
#: Kinds whose address is whatever the administrator typed (still public-only unless allowlisted).
CUSTOM_ORIGIN_KINDS = frozenset({"webhook", "splunk_hec", "syslog"})

HTTP_TIMEOUT_SECONDS = 10.0
#: Tries inside one attempt (a refused connection, a 429 or 503); the queue's own backoff does the rest.
HTTP_TRIES = 2

#: Tests replace these: the DNS resolver, and how a client is made.
_resolver: Callable[[str, int], Any] | None = None
_sleep: Callable[[float], None] | None = None


class DestinationError(ValueError):
    """An address that may not be used, said in plain words."""


def source_for(kind: str) -> str:
    return f"notifications:{kind}"


def _system_resolve(hostname: str, port: int) -> tuple[str, ...]:
    return tuple(str(answer[4][0]) for answer in socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM))


def resolve(hostname: str, port: int) -> tuple[str, ...]:
    if _resolver is not None:
        answers = _resolver(hostname, port)
        out: list[str] = []
        for answer in answers:
            out.append(str(answer if isinstance(answer, str) else answer[4][0]))
        return tuple(out)
    return _system_resolve(hostname, port)


def _private_allowed_address(address: str) -> bool:
    """An address on the company network that an allowlisted origin may resolve to: never loopback, link-local,
    multicast, unspecified or a cloud metadata address."""

    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return False
    if ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_unspecified:
        return False
    return not blocked_host(address)


def allowlisted_private_origins(kind: str, raw_allowlist: str | None = None) -> frozenset[str]:
    if raw_allowlist is None:
        from app.core.config import settings

        raw_allowlist = settings.outbound_destination_allowlist
    try:
        listed = parse_administrator_allowlist(raw_allowlist or "")
    except OutboundDestinationPolicyError:
        return frozenset()
    out = set()
    for origin in listed.get(ALLOWLIST_KEYS.get(kind, ""), ()):
        try:
            out.add(canonical_origin(origin))
        except OutboundDestinationPolicyError:
            continue
    return frozenset(out)


class NotificationDestinationPolicy(OutboundDestinationPolicy):
    """The outbound destination policy, with one addition: an origin the server's administrator listed under
    ``alerts`` or ``siem`` may resolve to an address on the company network."""

    def __init__(
        self,
        allowed_origins: Mapping[str, Collection[str]],
        *,
        private_origins: Collection[str] = (),
        allowed_host_suffixes: Mapping[str, Collection[str]] | None = None,
    ) -> None:
        super().__init__(allowed_origins, resolver=lambda host, port: resolve(host, port), allowed_host_suffixes=allowed_host_suffixes)
        self._private_origins = frozenset(private_origins)

    def validate(self, url: str, *, source: str) -> ValidatedDestination:
        try:
            return super().validate(url, source=source)
        except OutboundDestinationPolicyError as error:
            if not str(error).startswith("non_public_address:"):
                raise
            origin = canonical_origin(url)
            if origin not in self._private_origins:
                raise
            parsed = urlsplit(url)
            hostname = str(parsed.hostname or "").rstrip(".").lower()
            port = parsed.port or 443
            if blocked_host(hostname):
                raise
            try:
                addresses = tuple(sorted(set(resolve(hostname, port))))
            except Exception as exc:  # noqa: BLE001
                raise OutboundDestinationPolicyError("dns_resolution_failed") from exc
            if not addresses or not all(_private_allowed_address(a) for a in addresses):
                raise
            return ValidatedDestination(url=str(url), origin=origin, hostname=hostname, port=port, addresses=addresses)


def policy_for(kind: str, url: str | None = None, *, extra_urls: Collection[str] = (), raw_allowlist: str | None = None) -> NotificationDestinationPolicy:
    source = source_for(kind)
    origins = list(BUILT_IN_ORIGINS.get(kind, ()))
    private = allowlisted_private_origins(kind, raw_allowlist)
    origins.extend(private)
    for candidate in [url, *extra_urls]:
        if candidate and kind in CUSTOM_ORIGIN_KINDS:
            try:
                origins.append(canonical_origin(candidate))
            except OutboundDestinationPolicyError:
                pass
    return NotificationDestinationPolicy(
        {source: origins},
        private_origins=private,
        allowed_host_suffixes={source: BUILT_IN_SUFFIXES.get(kind, ())},
    )


_POLICY_WORDS = {
    "https_required": "must be an https address",
    "malformed_destination": "is not a web address",
    "malformed_hostname": "has a host name that is not valid",
    "userinfo_not_allowed": "must not carry a user name or password",
    "fragment_not_allowed": "must not end with a #fragment",
    "invalid_port": "has a port that is not valid",
    "dns_resolution_failed": "does not resolve: check the host name",
}


def explain(error: BaseException, *, kind: str) -> str:
    """A policy refusal in plain words."""

    code = str(error)
    if code.startswith("destination_not_allowed"):
        return {
            "slack": "A Slack address must be an incoming webhook on hooks.slack.com.",
            "teams": "A Teams address must be a Teams workflow (logic.azure.com or powerplatform.com) or an incoming webhook (webhook.office.com).",
            "sentinel": "The data collection endpoint must be an Azure Monitor ingestion endpoint (….ingest.monitor.azure.com).",
        }.get(kind, "That address is not allowed.")
    if code.startswith("non_public_address"):
        return (
            "That address is on a private, loopback or link-local network. A collector on the company network can be "
            f"reached only when the server's administrator lists its origin in OUTBOUND_DESTINATION_ALLOWLIST under \"{ALLOWLIST_KEYS.get(kind, 'alerts')}\"."
        )
    for key, words in _POLICY_WORDS.items():
        if code.startswith(key):
            return f"The address {words}."
    return "That address is not allowed."


def check_url(kind: str, url: str, *, raw_allowlist: str | None = None, extra_urls: Collection[str] = ()) -> ValidatedDestination:
    """The address checked as a request to it would be (DNS included); DestinationError in plain words otherwise."""

    text = str(url or "").strip()
    if not text:
        raise DestinationError("Enter the address.")
    if len(text) > 2048:
        raise DestinationError("The address is too long.")
    try:
        return policy_for(kind, text, extra_urls=extra_urls, raw_allowlist=raw_allowlist).validate(text, source=source_for(kind))
    except OutboundDestinationPolicyError as error:
        raise DestinationError(explain(error, kind=kind)) from None


def http_client(kind: str, url: str, *, extra_urls: Collection[str] = ()) -> ConnectorHttp:
    return ConnectorHttp(
        policy=policy_for(kind, url, extra_urls=extra_urls),
        source=source_for(kind),
        timeout=HTTP_TIMEOUT_SECONDS,
        max_tries=HTTP_TRIES,
        sleep=_sleep,
    )


def display_url(url: str) -> str:
    """What the console shows of an address that is itself a secret (a Slack or Teams webhook): its host and the last
    four characters."""

    try:
        parsed = urlsplit(str(url or ""))
    except ValueError:
        return ""
    host = parsed.hostname or ""
    tail = (parsed.path or "").rstrip("/")[-4:]
    return f"{host}/…{tail}" if tail else host


def seal(secrets: dict[str, Any]) -> str | None:
    return encrypt_connector_secrets({k: v for k, v in secrets.items() if v})


def unseal(sealed: str | None) -> dict[str, Any]:
    return decrypt_connector_secrets(sealed)


def _public_address(address: str) -> bool:
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return False
    return bool(ip.is_global) and not (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast or ip.is_unspecified)


def check_socket_target(kind: str, host: str, port: int, *, raw_allowlist: str | None = None) -> str:
    """The address to connect to for a plain TLS connection (syslog), checked as an HTTPS request would be: public
    addresses only, or the company network when ``https://host:port`` is listed under ``siem``. Syslog always goes
    directly, never through the web proxy. Returns the first address; DestinationError in plain words otherwise."""

    name = str(host or "").strip().rstrip(".").lower()
    if not name or len(name) > 253 or any(ch in name for ch in "/@?#[] "):
        raise DestinationError("Enter the collector's host name or address.")
    if not 1 <= int(port) <= 65535:
        raise DestinationError("The port must be between 1 and 65535.")
    if blocked_host(name):
        raise DestinationError("That address is link-local or a cloud metadata address, which the server never calls.")
    try:
        addresses = tuple(sorted(set(resolve(name, int(port)))))
    except Exception:  # noqa: BLE001
        raise DestinationError("The host does not resolve: check its name.") from None
    if not addresses:
        raise DestinationError("The host does not resolve: check its name.")
    if all(_public_address(a) for a in addresses):
        return addresses[0]
    try:
        origin = canonical_origin(f"https://{name}:{int(port)}")
    except OutboundDestinationPolicyError:
        raise DestinationError("The host name is not valid.") from None
    if origin in allowlisted_private_origins(kind, raw_allowlist) and all(_private_allowed_address(a) for a in addresses):
        return addresses[0]
    raise DestinationError(explain(OutboundDestinationPolicyError("non_public_address"), kind=kind))
