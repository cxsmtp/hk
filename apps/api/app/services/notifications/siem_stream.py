"""SIEM streaming: a tenant's audit log, continuously, to syslog over TLS, Splunk HEC or Microsoft Sentinel.

Each stream keeps a cursor: the sequence number of the last audit entry its SIEM accepted, in the tenant's audit
chain (app/services/audit_chain.py numbers each chain's entries 1, 2, 3, ... under a lock, in commit order, so
nothing is skipped). Every minute the worker (app/jobs/notification_jobs.py) sends what follows the cursor, in
batches of :data:`BATCH`, and moves the cursor only once the batch was accepted (Splunk answered code 0, Sentinel
204, the syslog collector took the whole TLS write). A restart resumes from the cursor: nothing accepted is sent
again and nothing is lost. A batch that was sent but not acknowledged (a timeout) is sent again: delivery is
at-least-once, and every event carries its audit entry's id (``event_uid`` / ``EventId`` / CEF ``externalId``) and
its sequence number, so the SIEM can drop a duplicate. A stream that fails waits 30 seconds, then longer (up to an
hour) before the next try; its backlog (entries after the cursor) is shown in the console.

What is sent is the SIEM export's projection (app/services/siem_export_service.py: OCSF-aligned for syslog JSON and
Splunk, the Sentinel custom-log columns for Sentinel): the event, its decision, severity, surface and ids, actors and
identifiers pseudonymised (HMAC under SIEM_PSEUDONYMIZATION_KEY, or a key derived from the server's secret), never a
prompt or a detected value.

- **Syslog over TLS**: RFC 5424 messages framed as RFC 5425 says (``<length> <message>``), each message CEF or JSON as
  chosen; the server's certificate checked against the public roots, or only against the CA given (pinning), and
  optionally against its SHA-256 fingerprint; a client certificate when the collector asks for one.
- **Splunk HEC**: ``/services/collector/event`` with ``Authorization: Splunk <token>``, the index and sourcetype
  chosen.
- **Microsoft Sentinel**: the Logs Ingestion API: an Entra app's client credentials for ``https://monitor.azure.com``,
  then ``<DCE>/dataCollectionRules/<DCR immutable id>/streams/<stream>?api-version=2023-01-01``.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import socket
import ssl
import tempfile
import time
import uuid
from datetime import datetime, timedelta
from typing import Any, Callable, Mapping
from urllib.parse import quote, urlsplit

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core import tls
from app.db.models.audit import AuditChainHead, AuditLog
from app.db.models.notifications import SiemStream
from app.services import siem_export_service
from app.services.notifications import events, outbound

KINDS = {"syslog": "Syslog over TLS", "splunk_hec": "Splunk HEC", "sentinel": "Microsoft Sentinel"}
FORMATS = ("cef", "json")
MAX_STREAMS_PER_TENANT = 10
BATCH = 200
#: Batches one stream may send in one run (so a long backlog drains without holding the worker).
MAX_BATCHES_PER_RUN = 10
BACKOFF_SECONDS = (30, 60, 120, 300, 600, 1800, 3600)
SYSLOG_TIMEOUT_SECONDS = 10.0
SENTINEL_API_VERSION = "2023-01-01"
SENTINEL_SCOPE = "https://monitor.azure.com//.default"
DEFAULT_SOURCETYPE = "hawk:audit"
DEFAULT_SENTINEL_STREAM = "Custom-HawkAI_CL"
#: Syslog facility (local0) and the severity each Hawk severity maps to (RFC 5424 numeric).
DEFAULT_FACILITY = 16
_SYSLOG_SEVERITY = {"low": 6, "medium": 5, "high": 4, "critical": 2}
_CEF_SEVERITY = {"low": 3, "medium": 5, "high": 8, "critical": 10}
_SURFACES = (
    ("gateway.", "gateway"),
    ("telemetry.browser.", "browser_extension"),
    ("telemetry.desktop.", "desktop"),
    ("extension.", "browser_extension"),
    ("monitoring.", "connector"),
    ("discovery.", "discovery"),
    ("settings.", "console"),
    ("auth.", "console"),
)
_GUID = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
_DCR = re.compile(r"^dcr-[0-9a-fA-F]{32}$")
_STREAM_NAME = re.compile(r"^Custom-[A-Za-z0-9_]{1,60}$")
_SPLUNK_FIELD = re.compile(r"^[A-Za-z0-9_:.\-]{1,80}$")
_HOST_NAME = re.compile(r"^[A-Za-z0-9.\-]{1,255}$")


class StreamConfigError(ValueError):
    status_code = 400


class StreamSendError(RuntimeError):
    """A batch the SIEM did not accept; the message is safe to show (no secret, no address token)."""


# ---- Events ---------------------------------------------------------------------------------------------------------


def pseudonymization_key() -> str:
    """SIEM_PSEUDONYMIZATION_KEY when it is set safely, else a key derived from the server's secret (stable across
    restarts, never sent anywhere)."""

    from app.core.config import settings, siem_pseudonymization_key_is_obviously_predictable

    configured = str(settings.siem_pseudonymization_key or "").strip()
    if len(configured) >= 32 and not siem_pseudonymization_key_is_obviously_predictable(configured):
        return configured
    return hmac.new(str(settings.secret_key).encode("utf-8"), b"hawk-siem-stream-pseudonym:v1", hashlib.sha256).hexdigest()


def _surface(action: str) -> str:
    for prefix, surface in _SURFACES:
        if action.startswith(prefix):
            return surface
    return "platform"


def event_from_audit(row: AuditLog) -> dict[str, Any]:
    """The SIEM export's input for one audit entry: scalars only, never the payload's text."""

    payload = row.payload if isinstance(row.payload, dict) else {}
    alert = events.classify(row)
    decision = payload.get("final_decision") or payload.get("decision") or ""
    status = payload.get("status") or payload.get("outcome") or ""
    return {
        "tenant_id": row.tenant_id,
        "event_id": row.id,
        "event_type": row.action,
        "severity": alert.severity if alert else "low",
        "created_at": events.iso(row.created_at),
        "actor_user_id": row.actor_user_id or "",
        "decision": decision if isinstance(decision, str) else "",
        "status": status if isinstance(status, str) else "",
        "source_surface": _surface(str(row.action or "")),
        "correlation_id": row.correlation_id or "",
        "ai_system_id": row.resource_id if row.resource_type == "ai_system" else "",
    }


def project(tenant_id: str, rows: list[AuditLog], *, adapter: str) -> list[dict[str, Any]]:
    """The projected rows, each with the audit entry's sequence number and alert type (when it is one)."""

    projected = siem_export_service.project_events(
        tenant_id=tenant_id,
        events=[event_from_audit(row) for row in rows],
        adapter=adapter,
        pseudonymization_key=pseudonymization_key(),
    )
    out = []
    for row, item in zip(rows, projected):
        alert = events.classify(row)
        if adapter == "sentinel":
            item = {**item, "Sequence": int(row.seq or 0), "AlertType": alert.type if alert else ""}
        else:
            item = {**item, "sequence": int(row.seq or 0), "alert_type": alert.type if alert else "", "resource_type": events.safe_code(row.resource_type)}
        out.append(item)
    return out


# ---- Syslog: CEF, RFC 5424 and RFC 5425 -----------------------------------------------------------------------------


def cef_header_escape(value: Any) -> str:
    """CEF header fields: backslash and pipe escaped; no line breaks."""

    text = " ".join(str(value if value is not None else "").split())
    return text.replace("\\", "\\\\").replace("|", "\\|")


def cef_value_escape(value: Any) -> str:
    """CEF extension values: backslash, equals sign and line breaks escaped."""

    text = str(value if value is not None else "")
    text = text.replace("\\", "\\\\").replace("=", "\\=")
    return text.replace("\r\n", "\\n").replace("\n", "\\n").replace("\r", "\\r")


def _epoch_ms(iso_text: str) -> int:
    try:
        moment = datetime.fromisoformat(str(iso_text).replace("Z", "+00:00"))
    except ValueError:
        return 0
    return int(moment.timestamp() * 1000)


def cef_line(event: Mapping[str, Any], *, version: str) -> str:
    severity = str(event.get("severity") or "Unknown").lower()
    extension = {
        "rt": _epoch_ms(str(event.get("time") or "")),
        "externalId": event.get("event_uid"),
        "act": event.get("decision"),
        "suser": event.get("actor_uid"),
        "outcome": event.get("status"),
        "cat": event.get("alert_type") or event.get("category_name"),
        "request": event.get("resource_url") if event.get("resource_url") != "unknown" else "",
        "cs1Label": "tenant",
        "cs1": event.get("tenant_uid"),
        "cs2Label": "sourceSurface",
        "cs2": event.get("source_surface"),
        "cs3Label": "controlMode",
        "cs3": event.get("control_mode"),
        "cs4Label": "correlationId",
        "cs4": event.get("correlation_uid"),
        "cs5Label": "aiSystem",
        "cs5": event.get("ai_system_uid"),
        "cn1Label": "sequence",
        "cn1": event.get("sequence"),
    }
    parts = [f"{key}={cef_value_escape(value)}" for key, value in extension.items() if value not in (None, "", "unknown")]
    header = [
        "CEF:0",
        cef_header_escape("Hawk"),
        cef_header_escape("Hawk AI"),
        cef_header_escape(version),
        cef_header_escape(event.get("activity_name") or "event"),
        cef_header_escape(str(event.get("activity_name") or "event").replace(".", " ")),
        str(_CEF_SEVERITY.get(severity, 3)),
    ]
    return "|".join(header) + "|" + " ".join(parts)


def _ascii_token(value: Any, limit: int) -> str:
    text = "".join(ch for ch in str(value or "") if 33 <= ord(ch) <= 126)
    return text[:limit] or "-"


def syslog_message(event: Mapping[str, Any], *, fmt: str, hostname: str, facility: int = DEFAULT_FACILITY, version: str = "") -> bytes:
    """One RFC 5424 message: ``<PRI>1 TIMESTAMP HOSTNAME hawk-ai - MSGID - MSG``."""

    severity = _SYSLOG_SEVERITY.get(str(event.get("severity") or "").lower(), 6)
    pri = int(facility) * 8 + severity
    timestamp = str(event.get("time") or "") if event.get("time") not in (None, "", "unknown") else "-"
    msgid = _ascii_token(event.get("activity_name") or "-", 32)
    if fmt == "cef":
        body = cef_line(event, version=version)
    else:
        body = json.dumps(event, separators=(",", ":"), ensure_ascii=False, sort_keys=True)
    head = f"<{pri}>1 {_ascii_token(timestamp, 64)} {_ascii_token(hostname, 255)} hawk-ai - {msgid} - "
    return (head + body).encode("utf-8")


def frame(message: bytes) -> bytes:
    """RFC 5425 octet counting: ``MSG-LEN SP SYSLOG-MSG``."""

    return f"{len(message)} ".encode("ascii") + message


def tls_context(config: Mapping[str, Any], sealed: Mapping[str, Any]) -> ssl.SSLContext:
    """TLS 1.2 or later; the server's certificate checked against the CA given (only that one: pinning) or the public
    roots; the client certificate loaded when one is set."""

    ca_pem = str(config.get("ca_pem") or "").strip()
    try:
        context = tls.client_context(ssl.Purpose.SERVER_AUTH, cadata=ca_pem or None)
    except (ssl.SSLError, ValueError) as error:
        raise StreamConfigError("The CA certificate could not be read: paste it in PEM form (-----BEGIN CERTIFICATE-----).") from error
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    cert_pem = str(config.get("client_cert_pem") or "").strip()
    key_pem = str(sealed.get("client_key_pem") or "").strip()
    if cert_pem or key_pem:
        if not (cert_pem and key_pem):
            raise StreamConfigError("A client certificate needs both the certificate and its private key.")
        with tempfile.TemporaryDirectory(prefix="hawk-syslog-") as folder:
            cert_file = os.path.join(folder, "client.crt")
            key_file = os.path.join(folder, "client.key")
            for path, text in ((cert_file, cert_pem), (key_file, key_pem)):
                descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
                    handle.write(text + "\n")
            try:
                context.load_cert_chain(cert_file, key_file)
            except (ssl.SSLError, ValueError) as error:
                raise StreamConfigError("The client certificate and key could not be used: check they are PEM and belong together.") from error
    return context


#: Opens the TLS connection: (address, port, server_hostname, context) -> a socket-like object with sendall/close
#: and getpeercert. Tests replace it.
Connector = Callable[[str, int, str, ssl.SSLContext], Any]


def open_tls(address: str, port: int, server_hostname: str, context: ssl.SSLContext) -> Any:
    raw = socket.create_connection((address, port), timeout=SYSLOG_TIMEOUT_SECONDS)
    try:
        return context.wrap_socket(raw, server_hostname=server_hostname)
    except Exception:
        raw.close()
        raise


def send_syslog(stream: SiemStream, rows: list[dict[str, Any]], *, connect: Connector | None = None) -> None:
    config = stream.config or {}
    sealed = outbound.unseal(stream.encrypted_secrets)
    host = str(config.get("host") or "")
    port = int(config.get("port") or 6514)
    try:
        address = outbound.check_socket_target("syslog", host, port)
    except outbound.DestinationError as error:
        raise StreamSendError(str(error)) from None
    context = tls_context(config, sealed)
    from app.version import APP_VERSION

    hostname = str(config.get("hostname") or socket.gethostname() or "hawk-ai")
    data = b"".join(
        frame(syslog_message(row, fmt=str(config.get("format") or "cef"), hostname=hostname, facility=int(config.get("facility", DEFAULT_FACILITY)), version=APP_VERSION))
        for row in rows
    )
    try:
        connection = (connect or open_tls)(address, port, host, context)
    except ssl.SSLCertVerificationError as error:
        raise StreamSendError(f"The collector's certificate was not trusted ({error.verify_message or 'verification failed'}).") from None
    except (OSError, ssl.SSLError) as error:
        raise StreamSendError(f"Could not connect to {host}:{port} ({type(error).__name__}).") from None
    try:
        pinned = str(config.get("server_fingerprint") or "").replace(":", "").strip().lower()
        if pinned:
            seen = hashlib.sha256(connection.getpeercert(binary_form=True) or b"").hexdigest()
            if not hmac.compare_digest(seen, pinned):
                raise StreamSendError("The collector's certificate is not the one pinned (SHA-256 fingerprint differs).")
        connection.sendall(data)
    except StreamSendError:
        raise
    except (OSError, ssl.SSLError) as error:
        raise StreamSendError(f"The connection to {host}:{port} broke while sending ({type(error).__name__}).") from None
    finally:
        try:
            connection.close()
        except Exception:  # noqa: BLE001
            pass


# ---- Splunk HEC -----------------------------------------------------------------------------------------------------


def hec_url(base: str) -> str:
    text = str(base or "").strip().rstrip("/")
    if "/services/collector" in text:
        return text if text.endswith("/event") else text.split("/services/collector")[0] + "/services/collector/event"
    return text + "/services/collector/event"


def hec_body(stream: SiemStream, rows: list[dict[str, Any]], *, hostname: str = "") -> bytes:
    """One JSON object per event (HEC's batch form): time (epoch seconds), host, source, sourcetype, index, event."""

    config = stream.config or {}
    lines = []
    for row in rows:
        envelope: dict[str, Any] = {
            "time": round(_epoch_ms(str(row.get("time") or "")) / 1000, 3),
            "host": hostname or str(config.get("hostname") or "hawk-ai"),
            "source": "hawk-ai",
            "sourcetype": str(config.get("sourcetype") or DEFAULT_SOURCETYPE),
            "event": row,
        }
        if config.get("index"):
            envelope["index"] = str(config["index"])
        lines.append(json.dumps(envelope, separators=(",", ":"), ensure_ascii=False, sort_keys=True))
    return "\n".join(lines).encode("utf-8")


HttpFactory = Callable[[str, str, list[str]], Any]


def _http(kind: str, url: str, extra: list[str], factory: HttpFactory | None) -> Any:
    return (factory or (lambda k, u, e: outbound.http_client(k, u, extra_urls=e)))(kind, url, extra)


def _policy_refusal(error: BaseException, kind: str) -> StreamSendError:
    return StreamSendError(outbound.explain(error, kind=kind))


def send_hec(stream: SiemStream, rows: list[dict[str, Any]], *, http: HttpFactory | None = None) -> None:
    from app.services.outbound_destination_policy import OutboundDestinationPolicyError

    config = stream.config or {}
    sealed = outbound.unseal(stream.encrypted_secrets)
    url = hec_url(str(config.get("url") or ""))
    headers = {
        "Authorization": f"Splunk {sealed.get('token') or ''}",
        "Content-Type": "application/json",
        "X-Splunk-Request-Channel": stream.id,
        "User-Agent": "HawkAI-SIEM/1",
    }
    try:
        with _http("splunk_hec", url, [], http) as client:
            response = client.post(url, content=hec_body(stream, rows), headers=headers)
    except OutboundDestinationPolicyError as error:
        raise _policy_refusal(error, "splunk_hec") from None
    except Exception as error:  # noqa: BLE001
        raise StreamSendError(f"Could not reach Splunk ({type(error).__name__}).") from None
    status = int(getattr(response, "status_code", 0) or 0)
    try:
        answer = response.json()
    except Exception:  # noqa: BLE001
        answer = {}
    if status == 200 and int((answer or {}).get("code", 0) or 0) == 0:
        return
    text = events.safe_text((answer or {}).get("text") or "", 120)
    raise StreamSendError(f"Splunk answered {status}" + (f": {text}" if text else "") + ".")


# ---- Microsoft Sentinel (Logs Ingestion API) -------------------------------------------------------------------------

_TOKENS: dict[str, tuple[str, float]] = {}


def _login_host(dce_url: str) -> str:
    host = (urlsplit(dce_url).hostname or "").lower()
    if host.endswith(".azure.us"):
        return "https://login.microsoftonline.us"
    if host.endswith(".azure.cn"):
        return "https://login.chinacloudapi.cn"
    return "https://login.microsoftonline.com"


def sentinel_urls(config: Mapping[str, Any]) -> tuple[str, str]:
    dce = str(config.get("dce_url") or "").strip().rstrip("/")
    token_url = f"{_login_host(dce)}/{quote(str(config.get('directory_id') or ''), safe='')}/oauth2/v2.0/token"
    ingest = (
        f"{dce}/dataCollectionRules/{quote(str(config.get('dcr_id') or ''), safe='')}"
        f"/streams/{quote(str(config.get('stream_name') or DEFAULT_SENTINEL_STREAM), safe='')}?api-version={SENTINEL_API_VERSION}"
    )
    return token_url, ingest


def _sentinel_token(client: Any, config: Mapping[str, Any], sealed: Mapping[str, Any], token_url: str) -> str:
    cache_key = hashlib.sha256(f"{token_url}\x00{config.get('client_id')}\x00{sealed.get('client_secret')}".encode("utf-8")).hexdigest()
    cached = _TOKENS.get(cache_key)
    if cached and cached[1] > time.time() + 60:
        return cached[0]
    response = client.post(
        token_url,
        data={"grant_type": "client_credentials", "client_id": str(config.get("client_id") or ""), "client_secret": str(sealed.get("client_secret") or ""), "scope": SENTINEL_SCOPE},
    )
    status = int(getattr(response, "status_code", 0) or 0)
    try:
        answer = response.json()
    except Exception:  # noqa: BLE001
        answer = {}
    token = str((answer or {}).get("access_token") or "")
    if status != 200 or not token:
        code = events.safe_code(str((answer or {}).get("error") or "")) or str(status)
        raise StreamSendError(f"Entra ID refused the app's sign-in ({code}): check the directory (tenant) ID, client ID and secret.")
    _TOKENS[cache_key] = (token, time.time() + float(answer.get("expires_in") or 3600))
    return token


def send_sentinel(stream: SiemStream, rows: list[dict[str, Any]], *, http: HttpFactory | None = None) -> None:
    from app.services.outbound_destination_policy import OutboundDestinationPolicyError

    config = stream.config or {}
    sealed = outbound.unseal(stream.encrypted_secrets)
    token_url, ingest_url = sentinel_urls(config)
    try:
        with _http("sentinel", ingest_url, [token_url], http) as client:
            token = _sentinel_token(client, config, sealed, token_url)
            response = client.post(
                ingest_url,
                content=json.dumps(rows, separators=(",", ":"), ensure_ascii=False).encode("utf-8"),
                headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json", "User-Agent": "HawkAI-SIEM/1"},
            )
    except StreamSendError:
        raise
    except OutboundDestinationPolicyError as error:
        raise _policy_refusal(error, "sentinel") from None
    except Exception as error:  # noqa: BLE001
        raise StreamSendError(f"Could not reach Azure Monitor ({type(error).__name__}).") from None
    status = int(getattr(response, "status_code", 0) or 0)
    if status in (200, 204):
        return
    try:
        detail = events.safe_code(str(((response.json() or {}).get("error") or {}).get("code") or ""))
    except Exception:  # noqa: BLE001
        detail = ""
    raise StreamSendError(f"Azure Monitor answered {status}" + (f" ({detail})" if detail else "") + ": check the DCR immutable ID, the stream name and the app's Monitoring Metrics Publisher role.")


# ---- Configuration --------------------------------------------------------------------------------------------------


def _text(body: Mapping[str, Any], key: str, limit: int = 300) -> str:
    return str(body.get(key) or "").strip()[:limit]


def clean_config(kind: str, body: Mapping[str, Any], *, current: Mapping[str, Any] | None = None, current_secrets: Mapping[str, Any] | None = None) -> tuple[dict[str, Any], dict[str, Any]]:
    """The stream's settings and secrets from the form; a secret left empty keeps the one saved."""

    current = dict(current or {})
    secrets = dict(current_secrets or {})
    merged = {**current, **{k: v for k, v in body.items() if v is not None}}
    if kind == "syslog":
        host = _text(merged, "host", 253)
        try:
            port = int(merged.get("port") or 6514)
        except (TypeError, ValueError):
            raise StreamConfigError("The port must be a number.") from None
        fmt = str(merged.get("format") or "cef").lower()
        if fmt not in FORMATS:
            raise StreamConfigError("The format is CEF or JSON.")
        try:
            facility = int(merged.get("facility", DEFAULT_FACILITY))
        except (TypeError, ValueError):
            raise StreamConfigError("The facility is a number from 0 to 23.") from None
        if not 0 <= facility <= 23:
            raise StreamConfigError("The facility is a number from 0 to 23.")
        hostname = _text(merged, "hostname", 255)
        if hostname and not _HOST_NAME.match(hostname):
            raise StreamConfigError("The host name sent in each message has letters, digits, dots and dashes only.")
        fingerprint = _text(merged, "server_fingerprint", 120).replace(":", "").lower()
        if fingerprint and not re.fullmatch(r"[0-9a-f]{64}", fingerprint):
            raise StreamConfigError("The certificate fingerprint is the SHA-256 one: 64 hexadecimal characters.")
        try:
            outbound.check_socket_target("syslog", host, port)
        except outbound.DestinationError as error:
            raise StreamConfigError(str(error)) from None
        config = {
            "host": host,
            "port": port,
            "format": fmt,
            "facility": facility,
            "hostname": hostname,
            "ca_pem": str(merged.get("ca_pem") or "").strip()[:20000],
            "server_fingerprint": fingerprint,
            "client_cert_pem": str(merged.get("client_cert_pem") or "").strip()[:20000],
        }
        if str(body.get("client_key_pem") or "").strip():
            secrets["client_key_pem"] = str(body["client_key_pem"]).strip()[:20000]
        if body.get("client_cert_pem") == "":
            secrets.pop("client_key_pem", None)
        tls_context(config, secrets)  # a CA or client certificate that cannot be used is refused now
        return config, secrets
    if kind == "splunk_hec":
        url = _text(merged, "url", 2048)
        try:
            outbound.check_url("splunk_hec", hec_url(url))
        except outbound.DestinationError as error:
            raise StreamConfigError(str(error)) from None
        for key in ("index", "sourcetype"):
            value = _text(merged, key, 80)
            if value and not _SPLUNK_FIELD.match(value):
                raise StreamConfigError(f"The {key} has letters, digits and _ : . - only.")
        if str(body.get("token") or "").strip():
            secrets["token"] = str(body["token"]).strip()[:200]
        if not secrets.get("token"):
            raise StreamConfigError("Enter the HEC token.")
        return {"url": url, "index": _text(merged, "index", 80), "sourcetype": _text(merged, "sourcetype", 80) or DEFAULT_SOURCETYPE}, secrets
    if kind == "sentinel":
        config = {
            "directory_id": _text(merged, "directory_id", 36),
            "client_id": _text(merged, "client_id", 36),
            "dce_url": _text(merged, "dce_url", 300).rstrip("/"),
            "dcr_id": _text(merged, "dcr_id", 40),
            "stream_name": _text(merged, "stream_name", 70) or DEFAULT_SENTINEL_STREAM,
        }
        if not _GUID.match(config["directory_id"]):
            raise StreamConfigError("The directory (tenant) ID is a GUID.")
        if not _GUID.match(config["client_id"]):
            raise StreamConfigError("The application (client) ID is a GUID.")
        if not _DCR.match(config["dcr_id"]):
            raise StreamConfigError("The DCR immutable ID looks like dcr-0123456789abcdef0123456789abcdef.")
        if not _STREAM_NAME.match(config["stream_name"]):
            raise StreamConfigError("The stream name starts with Custom- (Custom-HawkAI_CL).")
        try:
            outbound.check_url("sentinel", config["dce_url"])
        except outbound.DestinationError as error:
            raise StreamConfigError(str(error)) from None
        if str(body.get("client_secret") or "").strip():
            secrets["client_secret"] = str(body["client_secret"]).strip()[:300]
        if not secrets.get("client_secret"):
            raise StreamConfigError("Enter the client secret.")
        return config, secrets
    raise StreamConfigError("Choose syslog over TLS, Splunk HEC or Microsoft Sentinel.")


def public_config(row: SiemStream) -> dict[str, Any]:
    config = dict(row.config or {})
    sealed_keys = set(outbound.unseal(row.encrypted_secrets).keys()) if row.encrypted_secrets else set()
    config["hasToken"] = "token" in sealed_keys
    config["hasClientSecret"] = "client_secret" in sealed_keys
    config["hasClientKey"] = "client_key_pem" in sealed_keys
    return config


def head_seq(db: Session, tenant_id: str) -> int:
    head = db.get(AuditChainHead, tenant_id)
    return int(head.seq) if head else 0


def stream_view(db: Session, row: SiemStream) -> dict[str, Any]:
    head = head_seq(db, row.tenant_id)
    return {
        "id": row.id,
        "kind": row.kind,
        "kindLabel": KINDS.get(row.kind, row.kind),
        "name": row.name,
        "enabled": bool(row.enabled),
        "config": public_config(row),
        "cursor": int(row.cursor_seq or 0),
        "head": head,
        "backlog": max(0, head - int(row.cursor_seq or 0)),
        "sent": int(row.sent_count or 0),
        "status": row.status,
        "consecutiveFailures": int(row.consecutive_failures or 0),
        "lastSentAt": events.iso(row.last_sent_at),
        "lastAttemptAt": events.iso(row.last_attempt_at),
        "nextAttemptAt": events.iso(row.next_attempt_at),
        "lastError": row.last_error or "",
        "createdAt": events.iso(row.created_at),
        "createdBy": row.created_by or "",
    }


def list_streams(db: Session, tenant_id: str) -> list[SiemStream]:
    return list(db.scalars(select(SiemStream).where(SiemStream.tenant_id == tenant_id).order_by(SiemStream.created_at, SiemStream.name)))


def get_stream(db: Session, tenant_id: str, stream_id: str) -> SiemStream | None:
    row = db.get(SiemStream, str(stream_id or ""))
    return row if row is not None and row.tenant_id == tenant_id else None


def create_stream(db: Session, *, tenant_id: str, body: Mapping[str, Any], by: str) -> SiemStream:
    from sqlalchemy import func

    kind = str(body.get("kind") or "").strip().lower()
    if kind not in KINDS:
        raise StreamConfigError("Choose syslog over TLS, Splunk HEC or Microsoft Sentinel.")
    count = db.scalar(select(func.count()).select_from(SiemStream).where(SiemStream.tenant_id == tenant_id)) or 0
    if count >= MAX_STREAMS_PER_TENANT:
        raise StreamConfigError(f"A workspace has at most {MAX_STREAMS_PER_TENANT} SIEM streams.")
    config, secrets = clean_config(kind, body.get("config") if isinstance(body.get("config"), dict) else {})
    name = " ".join(str(body.get("name") or KINDS[kind]).split())[:120]
    start = str(body.get("startFrom") or "now")
    at = events.now()
    row = SiemStream(
        id=str(uuid.uuid4()),
        tenant_id=tenant_id,
        kind=kind,
        name=name or KINDS[kind],
        enabled=body.get("enabled") is not False,
        config=config,
        encrypted_secrets=outbound.seal(secrets),
        cursor_seq=0 if start == "all" else head_seq(db, tenant_id),
        status="new",
        next_attempt_at=at,
        created_at=at,
        updated_at=at,
        created_by=str(by or "")[:320],
    )
    db.add(row)
    db.flush()
    return row


def update_stream(row: SiemStream, body: Mapping[str, Any]) -> list[str]:
    changed: list[str] = []
    if "name" in body:
        name = " ".join(str(body.get("name") or "").split())[:120]
        if not name:
            raise StreamConfigError("Give the stream a name.")
        row.name = name
        changed.append("name")
    if "enabled" in body:
        row.enabled = bool(body.get("enabled"))
        changed.append("enabled")
        if row.enabled:
            row.next_attempt_at = events.now()
    if isinstance(body.get("config"), dict):
        config, secrets = clean_config(row.kind, body["config"], current=row.config, current_secrets=outbound.unseal(row.encrypted_secrets))
        row.config = config
        row.encrypted_secrets = outbound.seal(secrets)
        row.consecutive_failures = 0
        row.next_attempt_at = events.now()
        changed.append("config")
    row.updated_at = events.now()
    return changed


# ---- Streaming ------------------------------------------------------------------------------------------------------


def send_batch(stream: SiemStream, rows: list[AuditLog] | list[dict[str, Any]], *, http: HttpFactory | None = None, connect: Connector | None = None) -> int:
    """Send one batch (audit entries, or rows already projected). Raises StreamSendError."""

    adapter = "sentinel" if stream.kind == "sentinel" else "generic"
    projected = rows if rows and isinstance(rows[0], dict) else project(stream.tenant_id, rows, adapter=adapter)  # type: ignore[arg-type]
    if stream.kind == "syslog":
        send_syslog(stream, projected, connect=connect)  # type: ignore[arg-type]
    elif stream.kind == "splunk_hec":
        send_hec(stream, projected, http=http)  # type: ignore[arg-type]
    else:
        send_sentinel(stream, projected, http=http)  # type: ignore[arg-type]
    return len(projected)


def _backoff(failures: int) -> int:
    return BACKOFF_SECONDS[min(max(failures - 1, 0), len(BACKOFF_SECONDS) - 1)]


def stream_once(db: Session, stream: SiemStream, *, at: datetime | None = None, http: HttpFactory | None = None, connect: Connector | None = None, force: bool = False) -> dict[str, Any]:
    """Send what follows the stream's cursor (up to MAX_BATCHES_PER_RUN batches); the cursor moves after each batch the
    SIEM accepted, and is committed by the caller."""

    moment = at or events.now()
    if not stream.enabled:
        return {"sent": 0, "skipped": "paused"}
    due = events.aware(stream.next_attempt_at)
    if not force and due is not None and due > moment:
        return {"sent": 0, "skipped": "waiting"}
    sent = 0
    for _ in range(MAX_BATCHES_PER_RUN):
        rows = list(
            db.scalars(
                select(AuditLog)
                .where(AuditLog.chain == stream.tenant_id, AuditLog.seq > int(stream.cursor_seq or 0))
                .order_by(AuditLog.seq)
                .limit(BATCH)
            )
        )
        if not rows:
            break
        stream.last_attempt_at = moment
        try:
            send_batch(stream, rows, http=http, connect=connect)
        except (StreamSendError, StreamConfigError, siem_export_service.SIEMExportError) as error:
            stream.consecutive_failures = int(stream.consecutive_failures or 0) + 1
            stream.status = "failing"
            stream.last_error = events.safe_text(str(error), 300)
            stream.next_attempt_at = moment + timedelta(seconds=_backoff(stream.consecutive_failures))
            return {"sent": sent, "error": stream.last_error}
        stream.cursor_seq = int(rows[-1].seq or stream.cursor_seq)
        stream.last_event_id = rows[-1].id
        stream.sent_count = int(stream.sent_count or 0) + len(rows)
        stream.last_sent_at = moment
        sent += len(rows)
        db.flush()
        if len(rows) < BATCH:
            break
    stream.status = "ok"
    stream.consecutive_failures = 0
    stream.last_error = ""
    stream.next_attempt_at = None
    return {"sent": sent}


def test_event(stream: SiemStream) -> dict[str, Any]:
    """A test event in the stream's own format; the cursor does not move."""

    at = events.now()
    event = {
        "tenant_id": stream.tenant_id,
        "event_id": str(uuid.uuid4()),
        "event_type": "hawk.siem.test",
        "severity": "low",
        "created_at": events.iso(at),
        "decision": "test",
        "status": "test",
        "source_surface": "console",
    }
    adapter = "sentinel" if stream.kind == "sentinel" else "generic"
    row = siem_export_service.project_events(tenant_id=stream.tenant_id, events=[event], adapter=adapter, pseudonymization_key=pseudonymization_key())[0]
    if adapter == "sentinel":
        row = {**row, "Sequence": 0, "AlertType": "test"}
    else:
        row = {**row, "sequence": 0, "alert_type": "test", "resource_type": "test"}
    return row


def send_test(stream: SiemStream, *, http: HttpFactory | None = None, connect: Connector | None = None) -> None:
    send_batch(stream, [test_event(stream)], http=http, connect=connect)


def run(db: Session, *, at: datetime | None = None, http: HttpFactory | None = None, connect: Connector | None = None) -> dict[str, int]:
    moment = at or events.now()
    sent = failing = 0
    for stream in list(db.scalars(select(SiemStream).where(SiemStream.enabled.is_(True)))):
        result = stream_once(db, stream, at=moment, http=http, connect=connect)
        sent += int(result.get("sent") or 0)
        failing += 1 if result.get("error") else 0
        db.commit()
    return {"sent": sent, "failing": failing}

