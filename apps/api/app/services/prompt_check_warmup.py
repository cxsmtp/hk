"""Warm-up at start for the browser extension's prompt check (/telemetry/browser/interaction-eval).

The extension holds a prompt until the server confirms it (a 1.5 s budget by default). Without this, the first check
after a start paid for:

- FastAPI building its routing tables: FastAPI 0.139 prepares each included router (its dependencies' signatures and
  pydantic adapters) the first time a request is routed through it, about 3 s for this API's ~500 routes, paid by
  whichever request comes first (warm_up_routes);
- loading the NER model (spaCy, and Presidio when installed), training the injection classifier from its corpus and
  importing the runtime-intelligence modules (warm_up_prompt_checks).

So the first prompts after every restart or deploy were held. app/main.py runs both once in the API's start-up, before
it accepts requests.
"""

from __future__ import annotations

import time
from typing import Any, Callable

WARM_UP_PATH = "/__hawk-warm-up__"


async def warm_up_routes(app: Any, log: Callable[[str], None] | None = None) -> float:
    """Route one request for a path no route serves through the application's router (no middleware, no handler runs:
    it ends in a 404), so FastAPI prepares every route now. Returns the seconds it took; never raises."""

    started = time.monotonic()
    scope = {
        "type": "http",
        "asgi": {"version": "3.0", "spec_version": "2.3"},
        "http_version": "1.1",
        "method": "GET",
        "scheme": "http",
        "path": WARM_UP_PATH,
        "raw_path": WARM_UP_PATH.encode(),
        "root_path": "",
        "query_string": b"",
        "headers": [(b"host", b"localhost")],
        "client": ("127.0.0.1", 0),
        "server": ("localhost", 80),
        "app": app,
    }

    async def receive() -> dict[str, Any]:
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(_message: dict[str, Any]) -> None:
        return None

    from starlette.exceptions import HTTPException

    try:
        await app.router(scope, receive, send)
    except HTTPException:
        pass  # the expected 404: every route was tried, so every route is ready
    except Exception as error:  # noqa: BLE001 - warm-up is an optimisation only
        if log:
            log(f"! [warm-up] routes: {error}")
    elapsed = time.monotonic() - started
    if log:
        log(f"[warm-up] Routes ready in {elapsed:.1f} s")
    return elapsed


def warm_up_prompt_checks(log: Callable[[str], None] | None = None) -> float:
    """Load and exercise everything the first prompt check would otherwise load. Returns the seconds it took.

    Never raises: a part that fails to warm up is loaded by the first request instead, as before."""

    started = time.monotonic()

    def _detectors() -> None:
        from app.services.sensitive_data_detection_service import warm_up_detectors

        warm_up_detectors()

    def _injection_classifier() -> None:
        from app.services.detection import injection_classifier

        injection_classifier.model()

    def _threat_detectors() -> None:
        from app.services.guardians.threat_detectors import evaluate_threat_detectors

        evaluate_threat_detectors(prompt="Warm-up: summarise this paragraph in two sentences.", surface="browser")

    def _enrichment_modules() -> None:
        # Imported lazily by the prompt check's recording path (after the response, but in the same process).
        import app.services.runtime_intelligence.behavior_graph_service  # noqa: F401
        import app.services.runtime_intelligence.runtime_event_normalizer  # noqa: F401
        import app.services.remediation  # noqa: F401
        import app.services.shadow_ai.discovery_engine  # noqa: F401

    steps = [
        ("detectors", _detectors),
        ("injection classifier", _injection_classifier),
        ("threat detectors", _threat_detectors),
        ("recording modules", _enrichment_modules),
    ]
    for name, step in steps:
        try:
            step()
        except Exception as error:  # noqa: BLE001 - warm-up is an optimisation only
            if log:
                log(f"! [warm-up] {name}: {error}")
    elapsed = time.monotonic() - started
    if log:
        log(f"[warm-up] Prompt checks ready in {elapsed:.1f} s")
    return elapsed
