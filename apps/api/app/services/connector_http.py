"""One HTTP layer for the connectors' reads (HK-00.03.36).

Every connector request goes through :class:`ConnectorHttp`, one per pull (or per Test connection, or per health
probe):

- The outbound destination policy is checked on every request and on every redirect, exactly as before: requests are
  made by ``request_with_redirect_validation`` (app/services/outbound_destination_policy.py), which validates the
  address, pins the approved IP and refuses a redirect to another origin. Only the HTTP client is reused: one per
  validated destination (origin and pinned address), kept for the pull instead of one per request.
- A request answered 429, 502, 503 or 504, or one that could not connect, is tried again (4 tries in all), after the
  wait the vendor asks for (Retry-After, RateLimit-Reset, X-RateLimit-Reset, Okta's X-Rate-Limit-Reset or
  X-RateLimit-RetryAfter) or, when it names none, an exponential backoff with jitter; no single wait is longer than 30
  seconds. A POST is retried only when it cannot have been acted on (429, 503 or no connection). A GET answered 403
  because of a rate limit (GitHub: X-RateLimit-Remaining 0, or a Retry-After on a secondary limit) is a 429 too.
- An answer that says the vendor's request budget is spent (X-RateLimit-Remaining or Okta's X-Rate-Limit-Remaining
  0) makes the next request wait until the budget resets (at most 30 seconds), instead of being refused.
- Every request has a timeout.

``_sleep`` (and ``sleep=`` on the client) is how tests skip the waits.
"""

from __future__ import annotations

import logging
import random
import time
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from typing import Any, Callable

import httpx

from app.services.outbound_destination_policy import (
    OutboundDestinationPolicy,
    PinnedHTTPTransport,
    ValidatedDestination,
    request_with_redirect_validation,
)

logger = logging.getLogger(__name__)

RETRY_STATUSES = frozenset({429, 502, 503, 504})
#: A POST answered 502 or 504 may have been acted on; only these are safe to send again.
POST_RETRY_STATUSES = frozenset({429, 503})
MAX_TRIES = 4
MAX_WAIT_SECONDS = 30.0
BASE_BACKOFF_SECONDS = 1.0
DEFAULT_TIMEOUT_SECONDS = 30.0
MAX_POOLED_CLIENTS = 16

#: Where vendors say when to try again (Retry-After first); Okta spells it X-Rate-Limit-Reset (an epoch time).
RESET_HEADERS = ("Retry-After", "RateLimit-Reset", "X-RateLimit-Reset", "X-Rate-Limit-Reset", "X-RateLimit-RetryAfter")
#: Where vendors say how many requests are left in the current window (GitHub, Okta, CrowdStrike…).
REMAINING_HEADERS = ("X-RateLimit-Remaining", "X-Rate-Limit-Remaining", "RateLimit-Remaining")

_sleep: Callable[[float], None] = time.sleep
_random: Callable[[], float] = random.random  # nosec B311 - jitter, not security


def _header(response: Any, name: str) -> str:
    headers = getattr(response, "headers", None) or {}
    try:
        return str(headers.get(name) or "").strip()
    except Exception:  # noqa: BLE001
        return ""


def _seconds(raw: str, *, now: float) -> float | None:
    """A wait the vendor named: seconds, an epoch time (CrowdStrike's X-RateLimit-RetryAfter) or an HTTP date."""

    if not raw:
        return None
    try:
        value = float(raw)
    except ValueError:
        try:
            return (parsedate_to_datetime(raw) - datetime.now(timezone.utc)).total_seconds()
        except Exception:  # noqa: BLE001
            return None
    if value > 1_000_000_000:  # an epoch time, not a number of seconds
        return value - now
    return value


def budget_spent(response: Any) -> bool:
    """The vendor said no request is left in this window (GitHub, Okta: the remaining header is 0)."""

    return any(_header(response, name) == "0" for name in REMAINING_HEADERS)


def rate_limited_403(response: Any) -> bool:
    """A 403 that is a rate limit, not a missing permission: GitHub answers its primary limit with 403 and
    X-RateLimit-Remaining 0, and its secondary limits with 403 and Retry-After."""

    if int(getattr(response, "status_code", 0) or 0) != 403:
        return False
    return budget_spent(response) or bool(_header(response, "Retry-After"))


def budget_wait(response: Any, *, now: float | None = None) -> float:
    """After an answer that spent the budget: how long until it resets (0 when the vendor did not say)."""

    if not budget_spent(response):
        return 0.0
    moment = time.time() if now is None else now
    for name in RESET_HEADERS[1:]:
        wait = _seconds(_header(response, name), now=moment)
        if wait is not None:
            return max(0.0, min(float(wait), MAX_WAIT_SECONDS))
    return 0.0


def retry_wait(response: Any, attempt: int, *, now: float | None = None) -> float:
    """How long to wait before try ``attempt + 2``: the vendor's word if it gave one, else backoff with jitter; at most
    MAX_WAIT_SECONDS."""

    moment = time.time() if now is None else now
    wait: float | None = None
    if response is not None:
        for name in RESET_HEADERS:
            wait = _seconds(_header(response, name), now=moment)
            if wait is not None:
                break
    if wait is None:
        ceiling = BASE_BACKOFF_SECONDS * (2**attempt)
        wait = ceiling / 2 + _random() * ceiling / 2
    return max(0.0, min(float(wait), MAX_WAIT_SECONDS))


class _Borrowed:
    """A pooled client lent to one request_with_redirect_validation call: not closed when the call ends."""

    def __init__(self, client: Any, timeout: Any) -> None:
        self._client = client
        self._timeout = timeout

    def __enter__(self) -> "_Borrowed":
        return self

    def __exit__(self, *exc: Any) -> bool:
        return False

    def request(self, method: str, url: str, **kwargs: Any) -> Any:
        if self._timeout is not None:
            kwargs.setdefault("timeout", self._timeout)
        return self._client.request(method, url, **kwargs)


class ConnectorHttp:
    """The HTTP client of one pull. Use as a context manager, or call close()."""

    def __init__(
        self,
        *,
        policy: OutboundDestinationPolicy,
        source: str,
        timeout: float = DEFAULT_TIMEOUT_SECONDS,
        verify: Any = True,
        sleep: Callable[[float], None] | None = None,
        max_tries: int = MAX_TRIES,
    ) -> None:
        self.policy = policy
        self.source = source
        self.timeout = float(timeout)
        self.verify = verify
        self._sleep = sleep
        self.max_tries = max(1, int(max_tries))
        self._clients: dict[tuple[Any, ...], Any] = {}
        #: Requests sent (tries included) and the waits made, for the tests and the logs.
        self.calls = 0
        self.waits: list[float] = []
        #: The vendor's budget was spent by the last answer: the next request first waits this long.
        self._pending_wait = 0.0

    # The pool --------------------------------------------------------------------------------------------------

    def _transport_factory(self, destination: ValidatedDestination, verify: Any = True) -> tuple[ValidatedDestination, Any]:
        # request_with_redirect_validation validated this destination; the client for it is made (or reused) below.
        return (destination, verify)

    def _client_factory(self, *, transport: tuple[ValidatedDestination, Any], timeout: Any = None, **_: Any) -> _Borrowed:
        destination, verify = transport
        key = (destination.origin, destination.addresses[0] if destination.addresses else "", destination.proxy, id(verify) if not isinstance(verify, bool) else verify)
        client = self._clients.get(key)
        if client is None:
            if len(self._clients) >= MAX_POOLED_CLIENTS:
                oldest = next(iter(self._clients))
                self._close_client(self._clients.pop(oldest))
            client = httpx.Client(transport=PinnedHTTPTransport(destination, verify=verify, keepalive=True), timeout=timeout)
            self._clients[key] = client
        return _Borrowed(client, timeout)

    @staticmethod
    def _close_client(client: Any) -> None:
        close = getattr(client, "close", None)
        if callable(close):
            try:
                close()
            except Exception:  # noqa: BLE001
                pass

    def close(self) -> None:
        for client in self._clients.values():
            self._close_client(client)
        self._clients.clear()

    def __enter__(self) -> "ConnectorHttp":
        return self

    def __exit__(self, *exc: Any) -> bool:
        self.close()
        return False

    # Requests --------------------------------------------------------------------------------------------------

    def sleep(self, seconds: float) -> None:
        self.waits.append(seconds)
        (self._sleep or _sleep)(seconds)

    def request(
        self,
        method: str,
        url: str,
        *,
        timeout: float | None = None,
        retry: bool = True,
        retry_if: Callable[[Any], bool] | None = None,
        **kwargs: Any,
    ) -> Any:
        """One request, tried again as the module says. ``retry_if`` names more answers worth another try (AWS's
        ThrottlingException comes as a 400). The last answer is returned as it is; the last connection error is
        raised."""

        upper = str(method or "GET").upper()
        statuses = RETRY_STATUSES if upper in {"GET", "HEAD"} else POST_RETRY_STATUSES
        tries = self.max_tries if retry else 1
        if self._pending_wait > 0:
            wait, self._pending_wait = self._pending_wait, 0.0
            logger.info("Connector request budget spent; waiting %.1fs before %s", wait, url.split("?")[0])
            self.sleep(wait)
        for attempt in range(tries):
            self.calls += 1
            try:
                response = request_with_redirect_validation(
                    upper,
                    url,
                    source=self.source,
                    policy=self.policy,
                    timeout=float(timeout or self.timeout),
                    verify=self.verify,
                    client_factory=self._client_factory,
                    transport_factory=self._transport_factory,
                    **kwargs,
                )
            except (httpx.ConnectError, httpx.ConnectTimeout) as exc:
                if attempt + 1 >= tries:
                    raise
                wait = retry_wait(None, attempt)
                logger.info("Connector request to %s could not connect (%s); trying again in %.1fs", url.split("?")[0], type(exc).__name__, wait)
                self.sleep(wait)
                continue
            status = int(getattr(response, "status_code", 0) or 0)
            again = status in statuses or bool(retry_if and retry_if(response)) or (upper in {"GET", "HEAD"} and rate_limited_403(response))
            if again and attempt + 1 < tries:
                wait = retry_wait(response, attempt)
                logger.info("Connector request to %s answered %s; trying again in %.1fs", url.split("?")[0], status, wait)
                self.sleep(wait)
                continue
            if status < 400:
                self._pending_wait = budget_wait(response)
            return response
        raise RuntimeError("unreachable")  # pragma: no cover

    def get(self, url: str, **kwargs: Any) -> Any:
        return self.request("GET", url, **kwargs)

    def post(self, url: str, **kwargs: Any) -> Any:
        return self.request("POST", url, **kwargs)
