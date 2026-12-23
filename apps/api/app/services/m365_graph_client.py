"""A small Microsoft Graph client for agent access & permission controls (app/services/m365_agent_access_service.py).

- Signs in as the customer's own Entra app registration with the OAuth 2.0 client-credentials grant: a client secret,
  or a certificate (a signed client assertion, RFC 7523, as Microsoft identity platform documents it).
- Retries 429 and 503/504 answers, honouring ``Retry-After`` (seconds or an HTTP date; capped), with exponential
  backoff otherwise, and network errors; refreshes the token once on a 401.
- Follows ``@odata.nextLink`` for collections, only to the Graph host itself.
- Every call has a timeout. Nothing secret is ever put in an exception, a log line or a repr: the credential lives
  in :class:`GraphCredentials` fields excluded from ``repr``, and error messages carry Graph's error code and message
  only (AADSTS codes for sign-in), never request bodies.

httpx is already a dependency of the API; no Graph SDK is used.
"""

from __future__ import annotations

import base64
import email.utils
import hashlib
import json
import logging
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable
from urllib.parse import urlsplit

import httpx

from app.services import connector_activity


logger = logging.getLogger(__name__)

GRAPH_HOST = "graph.microsoft.com"
GRAPH_BASE = f"https://{GRAPH_HOST}"
LOGIN_BASE = "https://login.microsoftonline.com"
GRAPH_DEFAULT_SCOPE = "https://graph.microsoft.com/.default"
RETRY_STATUSES = frozenset({429, 503, 504})
MAX_RETRY_AFTER_SECONDS = 120.0


class GraphError(Exception):
    """A Graph or sign-in failure. ``str()`` is safe to show and to log: no secret, no token, no request body."""

    def __init__(self, message: str, *, status_code: int | None = None, code: str = "", body: dict | None = None):
        super().__init__(message)
        self.status_code = status_code
        self.code = code
        self.body = body or {}


@dataclass
class GraphCredentials:
    directory_tenant_id: str
    client_id: str
    client_secret: str | None = field(default=None, repr=False)
    certificate_pem: str | None = field(default=None, repr=False)
    private_key_pem: str | None = field(default=None, repr=False)

    @property
    def credential_type(self) -> str:
        return "certificate" if self.certificate_pem and self.private_key_pem else "client_secret"


@dataclass
class GraphResponse:
    status_code: int
    body: dict
    headers: dict


def certificate_thumbprint(certificate_pem: str, *, algorithm: str = "sha1") -> str:
    """The certificate's thumbprint (hex, upper case), as the Entra portal shows it under Certificates & secrets."""

    from cryptography import x509
    from cryptography.hazmat.primitives.serialization import Encoding

    cert = x509.load_pem_x509_certificate(certificate_pem.encode("utf-8"))
    der = cert.public_bytes(Encoding.DER)
    return hashlib.new(algorithm, der).hexdigest().upper()


def build_client_assertion(credentials: GraphCredentials, *, now: float | None = None, audience: str | None = None) -> str:
    """A signed JWT client assertion for the certificate credential (Microsoft identity platform: certificate
    credentials). Header carries ``x5t#S256`` and ``x5t`` (base64url thumbprints); signed RS256 with the private key.
    ``audience`` is the token endpoint the assertion is sent to (login.microsoftonline.us for US Government clouds);
    by default the commercial one."""

    import jwt  # PyJWT, already a dependency

    if not (credentials.certificate_pem and credentials.private_key_pem):
        raise GraphError("A certificate and its private key are both required for certificate sign-in.")
    from cryptography import x509
    from cryptography.hazmat.primitives.serialization import Encoding

    cert = x509.load_pem_x509_certificate(credentials.certificate_pem.encode("utf-8"))
    der = cert.public_bytes(Encoding.DER)
    x5t = base64.urlsafe_b64encode(hashlib.sha1(der, usedforsecurity=False).digest()).decode("ascii").rstrip("=")  # x5t is a certificate thumbprint defined as SHA-1 (RFC 7515), not a security hash
    x5t256 = base64.urlsafe_b64encode(hashlib.sha256(der).digest()).decode("ascii").rstrip("=")
    issued = int(now if now is not None else time.time())
    claims = {
        "aud": audience or f"{LOGIN_BASE}/{credentials.directory_tenant_id}/oauth2/v2.0/token",
        "iss": credentials.client_id,
        "sub": credentials.client_id,
        "jti": str(uuid.uuid4()),
        "nbf": issued,
        "iat": issued,
        "exp": issued + 600,
    }
    try:
        return jwt.encode(claims, credentials.private_key_pem, algorithm="RS256", headers={"x5t": x5t, "x5t#S256": x5t256})
    except Exception as exc:  # noqa: BLE001 - never echo the key
        raise GraphError(f"The private key could not sign the client assertion ({type(exc).__name__}).") from None


def token_roles(access_token: str) -> list[str]:
    """The application permissions (``roles`` claim) an app-only token carries. Read without verifying the
    signature: it only tells the console which permissions were consented, it never authorises anything in Hawk."""

    try:
        payload = access_token.split(".")[1]
        payload += "=" * (-len(payload) % 4)
        claims = json.loads(base64.urlsafe_b64decode(payload.encode("ascii")))
    except Exception:  # noqa: BLE001
        return []
    roles = claims.get("roles") if isinstance(claims, dict) else None
    return sorted(str(role) for role in roles) if isinstance(roles, list) else []


def _retry_after_seconds(value: str | None) -> float | None:
    if not value:
        return None
    text = value.strip()
    try:
        return max(0.0, float(text))
    except ValueError:
        pass
    try:
        when = email.utils.parsedate_to_datetime(text)
    except (TypeError, ValueError):
        return None
    if when.tzinfo is None:
        when = when.replace(tzinfo=timezone.utc)
    return max(0.0, (when - datetime.now(timezone.utc)).total_seconds())


def _error_from_body(body: Any, status_code: int) -> tuple[str, str]:
    if isinstance(body, dict):
        error = body.get("error")
        if isinstance(error, dict):
            return str(error.get("code") or ""), str(error.get("message") or "")[:500]
        if isinstance(error, str):
            # Sign-in errors: {"error": "invalid_client", "error_description": "AADSTS7000215: ...", "error_codes": [...]}
            description = str(body.get("error_description") or "").split("\r\n")[0].split("\n")[0]
            return error, description[:500]
    return "", f"HTTP {status_code}"


class GraphClient:
    def __init__(
        self,
        credentials: GraphCredentials,
        *,
        transport: httpx.BaseTransport | None = None,
        timeout: float = 20.0,
        max_retries: int = 4,
        backoff_base: float = 1.0,
        sleep: Callable[[float], None] = time.sleep,
        graph_base: str = GRAPH_BASE,
        login_base: str = LOGIN_BASE,
    ) -> None:
        self.credentials = credentials
        self.max_retries = max(0, int(max_retries))
        self.backoff_base = backoff_base
        self.sleep = sleep
        self.graph_base = graph_base.rstrip("/")
        self.login_base = login_base.rstrip("/")
        self._token: str | None = None
        self._token_expires_at = 0.0
        self.retries_done = 0
        kwargs: dict[str, Any] = {"timeout": httpx.Timeout(timeout, connect=min(10.0, timeout))}
        if transport is not None:
            kwargs["transport"] = transport
        else:
            kwargs["event_hooks"] = connector_activity.httpx_hooks("microsoft_graph")
        self._http = httpx.Client(**kwargs)

    def __repr__(self) -> str:  # never shows the credential
        return f"GraphClient(directory={self.credentials.directory_tenant_id!r}, client_id={self.credentials.client_id!r})"

    def close(self) -> None:
        self._http.close()

    def __enter__(self) -> "GraphClient":
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()

    # ---- sign-in ----------------------------------------------------------------------------------------------------

    def access_token(self, *, force: bool = False) -> str:
        if not force and self._token and time.time() < self._token_expires_at - 60:
            return self._token
        creds = self.credentials
        if not creds.directory_tenant_id or not creds.client_id:
            raise GraphError("The directory (tenant) id and the application (client) id are required.")
        form = {"grant_type": "client_credentials", "client_id": creds.client_id, "scope": GRAPH_DEFAULT_SCOPE}
        if creds.credential_type == "certificate":
            form["client_assertion_type"] = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
            form["client_assertion"] = build_client_assertion(creds)
        elif creds.client_secret:
            form["client_secret"] = creds.client_secret
        else:
            raise GraphError("No credential is stored for this connection: add a client secret or a certificate.")
        url = f"{self.login_base}/{creds.directory_tenant_id}/oauth2/v2.0/token"
        response = self._send("POST", url, data=form)
        body = self._json(response)
        if response.status_code != 200 or not isinstance(body, dict) or not body.get("access_token"):
            code, message = _error_from_body(body, response.status_code)
            raise GraphError(f"Microsoft sign-in failed: {code or response.status_code} {message}".strip(), status_code=response.status_code, code=code)
        self._token = str(body["access_token"])
        self._token_expires_at = time.time() + float(body.get("expires_in") or 3599)
        return self._token

    # ---- requests ---------------------------------------------------------------------------------------------------

    def _json(self, response: httpx.Response) -> Any:
        if not response.content:
            return {}
        try:
            return response.json()
        except ValueError:
            return {"text": response.text[:500]}

    def _send(self, method: str, url: str, **kwargs: Any) -> httpx.Response:
        """One request with retries on 429/503/504 and network errors."""

        attempt = 0
        while True:
            try:
                response = self._http.request(method, url, **kwargs)
            except httpx.TransportError as exc:
                if attempt >= self.max_retries:
                    raise GraphError(f"Could not reach Microsoft ({type(exc).__name__}).") from None
                delay = self.backoff_base * (2**attempt)
            else:
                if response.status_code not in RETRY_STATUSES or attempt >= self.max_retries:
                    return response
                delay = _retry_after_seconds(response.headers.get("Retry-After"))
                if delay is None:
                    delay = self.backoff_base * (2**attempt)
            attempt += 1
            self.retries_done += 1
            delay = min(float(delay), MAX_RETRY_AFTER_SECONDS)
            logger.info("Microsoft Graph throttled or unavailable; retrying", extra={"attempt": attempt, "delay_seconds": delay, "path": urlsplit(url).path})
            self.sleep(delay)

    def _url(self, path: str, version: str) -> str:
        if path.startswith("https://"):
            parts = urlsplit(path)
            if parts.hostname != urlsplit(self.graph_base).hostname:
                raise GraphError("Refused to follow a link outside Microsoft Graph.")
            return path
        return f"{self.graph_base}/{version}/{path.lstrip('/')}"

    def request(self, method: str, path: str, *, params: dict | None = None, json_body: Any = None, version: str = "v1.0", headers: dict | None = None) -> GraphResponse:
        url = self._url(path, version)
        refreshed = False
        while True:
            request_headers = {"Authorization": f"Bearer {self.access_token(force=refreshed)}", "Accept": "application/json"}
            if headers:
                request_headers.update(headers)
            kwargs: dict[str, Any] = {"headers": request_headers}
            if params:
                kwargs["params"] = params
            if json_body is not None:
                kwargs["json"] = json_body
            response = self._send(method, url, **kwargs)
            if response.status_code == 401 and not refreshed:
                refreshed = True
                continue
            body = self._json(response)
            if response.status_code >= 400:
                code, message = _error_from_body(body, response.status_code)
                raise GraphError(
                    f"Microsoft Graph answered {response.status_code}{' ' + code if code else ''}: {message}".strip(),
                    status_code=response.status_code,
                    code=code,
                    body=body if isinstance(body, dict) else {},
                )
            return GraphResponse(status_code=response.status_code, body=body if isinstance(body, dict) else {"value": body}, headers=dict(response.headers))

    def get(self, path: str, *, params: dict | None = None, version: str = "v1.0", headers: dict | None = None) -> dict:
        return self.request("GET", path, params=params, version=version, headers=headers).body

    def get_all(self, path: str, *, params: dict | None = None, version: str = "v1.0", max_pages: int = 500, headers: dict | None = None) -> list[dict]:
        """Every item of a collection, following ``@odata.nextLink`` (which already carries the query)."""

        items: list[dict] = []
        body = self.get(path, params=params, version=version, headers=headers)
        pages = 1
        while True:
            value = body.get("value")
            if isinstance(value, list):
                items.extend(item for item in value if isinstance(item, dict))
            next_link = body.get("@odata.nextLink")
            if not next_link or pages >= max_pages:
                break
            body = self.get(str(next_link), headers=headers)
            pages += 1
        return items
