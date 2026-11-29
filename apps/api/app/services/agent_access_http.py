"""A small HTTP client for the drive agent-access connectors (Google Workspace Admin SDK, Zoho WorkDrive).

- retries 429 and 5xx (500, 502, 503, 504) and transport errors (timeouts, resets) with exponential backoff and
  jitter, honouring ``Retry-After`` (capped);
- a timeout on every call;
- each call recorded in the connector API activity (app/services/connector_activity.py: host and path only, never the
  query, headers or body);
- errors carry the status and the provider's error code/message, never the request headers (tokens) or body.

httpx is already a dependency; no provider SDK is added.
"""

from __future__ import annotations

import random
import time
from dataclasses import dataclass
from typing import Any, Callable

import httpx

from app.services import connector_activity


RETRY_STATUSES = frozenset({429, 500, 502, 503, 504})


class ProviderHttpError(RuntimeError):
    """A provider call that failed for good (after retries, or a non-retryable status)."""

    def __init__(self, message: str, *, status: int | None = None, code: str = "") -> None:
        super().__init__(message)
        self.status = status
        self.code = code


def _error_summary(response: httpx.Response) -> tuple[str, str]:
    """(code, message) from a provider error body, short; never echoes request data."""

    try:
        body = response.json()
    except Exception:  # noqa: BLE001 - a non-JSON error page
        return "", ""
    code, message = "", ""
    if isinstance(body, dict):
        err = body.get("error")
        if isinstance(err, dict):  # Google: {"error": {"code": 403, "message": "...", "status": "PERMISSION_DENIED"}}
            code = str(err.get("status") or err.get("code") or "")
            message = str(err.get("message") or "")
        elif isinstance(err, str):  # OAuth token endpoints: {"error": "invalid_grant", "error_description": "..."}
            code = err
            message = str(body.get("error_description") or "")
        errors = body.get("errors")
        if not code and isinstance(errors, list) and errors and isinstance(errors[0], dict):  # Zoho WorkDrive
            code = str(errors[0].get("id") or "")
            message = str(errors[0].get("title") or "")
    return code[:80], message[:300]


@dataclass
class RetryPolicy:
    max_retries: int = 4
    backoff_base: float = 0.5
    max_backoff: float = 30.0


class RetryingHttpClient:
    def __init__(
        self,
        *,
        source: str,
        timeout: float = 20.0,
        retry: RetryPolicy | None = None,
        transport: httpx.BaseTransport | None = None,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self.source = source
        self.retry = retry or RetryPolicy()
        self._sleep = sleep
        self._client = httpx.Client(timeout=timeout, transport=transport, follow_redirects=False)

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> "RetryingHttpClient":
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()

    def _delay(self, attempt: int, response: httpx.Response | None) -> float:
        if response is not None:
            retry_after = str(response.headers.get("Retry-After") or "").strip()
            if retry_after.isdigit():
                return min(float(retry_after), self.retry.max_backoff)
        base = self.retry.backoff_base * (2**attempt)
        return min(base + random.uniform(0, self.retry.backoff_base), self.retry.max_backoff)

    def request(self, method: str, url: str, **kwargs: Any) -> httpx.Response:
        attempt = 0
        while True:
            response: httpx.Response | None = None
            try:
                with connector_activity.timed(method, url, source=self.source) as box:
                    response = self._client.request(method, url, **kwargs)
                    box["status"] = response.status_code
            except httpx.TransportError as exc:
                if attempt >= self.retry.max_retries:
                    raise ProviderHttpError(f"{self.source}: {type(exc).__name__} after {attempt + 1} attempts", code="transport_error") from None
                self._sleep(self._delay(attempt, None))
                attempt += 1
                continue
            if response.status_code in RETRY_STATUSES and attempt < self.retry.max_retries:
                self._sleep(self._delay(attempt, response))
                attempt += 1
                continue
            if response.status_code >= 400:
                code, message = _error_summary(response)
                detail = f": {message}" if message else ""
                raise ProviderHttpError(
                    f"{self.source} answered HTTP {response.status_code}{(' ' + code) if code else ''}{detail}",
                    status=response.status_code,
                    code=code,
                )
            return response

    def json(self, method: str, url: str, **kwargs: Any) -> dict[str, Any]:
        response = self.request(method, url, **kwargs)
        if response.status_code == 204 or not response.content:
            return {}
        try:
            body = response.json()
        except ValueError as exc:
            raise ProviderHttpError(f"{self.source} answered with a body that is not JSON", status=response.status_code) from exc
        return body if isinstance(body, dict) else {"data": body}
