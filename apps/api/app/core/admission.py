"""At most a fixed number of requests inside the application at once; the rest wait at the door, holding nothing.

A request takes a database connection early (signing in) and later waits for a request thread for its next step,
while every request thread may be waiting for a database connection. Past about 150 browser extensions both ran out
together and requests failed after the pool's timeout (load test, HK-00.03.66). With fewer requests inside than there
are threads and connections, a request inside always gets both; a request waiting outside holds neither.

A request that has given its connection back and is only waiting (browser telemetry queued for the writer) leaves
early with release_admission(request), so it does not keep a place."""

from __future__ import annotations

import asyncio
from typing import Any

from app.core.config import settings

# Answered without the database, and needed by the watchdog and the load balancer even when the server is busy.
_ALWAYS_ADMITTED = ("/health",)


class AdmissionLimitMiddleware:
    def __init__(self, app: Any, *, limit: int | None = None) -> None:
        self.app = app
        self.limit = max(1, int(limit if limit is not None else settings.max_concurrent_requests))
        self._slots: asyncio.Semaphore | None = None

    async def __call__(self, scope: dict, receive: Any, send: Any) -> None:
        if scope.get("type") != "http" or str(scope.get("path") or "").startswith(_ALWAYS_ADMITTED):
            await self.app(scope, receive, send)
            return
        if self._slots is None:
            self._slots = asyncio.Semaphore(self.limit)
        slots = self._slots
        await slots.acquire()
        released = False

        def release() -> None:
            nonlocal released
            if not released:
                released = True
                slots.release()

        async def send_and_release_streams(message: dict) -> None:
            # An event stream (the console's live views, a gateway's streamed reply) stays open for minutes: its place
            # is given back once its answer starts, or a few open consoles would keep every place.
            if message.get("type") == "http.response.start" and _is_event_stream(message.get("headers") or []):
                release()
            await send(message)

        scope.setdefault("state", {})["release_admission"] = release
        try:
            await self.app(scope, receive, send_and_release_streams)
        finally:
            release()


def _is_event_stream(headers: list) -> bool:
    for name, value in headers:
        if bytes(name).lower() == b"content-type":
            return bytes(value).lower().startswith(b"text/event-stream")
    return False


def release_admission(request: Any) -> None:
    release = getattr(getattr(request, "state", None), "release_admission", None)
    if callable(release):
        release()
