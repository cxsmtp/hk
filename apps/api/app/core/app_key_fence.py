"""The fence around application keys (app/services/gateway_app_key_service.py).

A request that carries an application key (``Authorization: Bearer hk_app_...`` or ``X-Hawk-App-Key``) is refused
here, before any route or dependency runs, unless it is a POST to one of the gateway's call routes or to one of the
MCP proxy's three routes (APP_KEY_ROUTE_SCOPES). So a key can never reach another route, including routes that
authenticate in their own way or not at all. The key itself is checked later, in require_tenant (app/core/tenant.py),
against the database.
"""

from __future__ import annotations

from fastapi.responses import JSONResponse
from starlette.concurrency import run_in_threadpool

from app.services.gateway_app_key_service import ROUTE_NOT_ALLOWED_MESSAGE, credential_from_request, route_scope


#: The private access gate's check (app/api/routers/private_gate.py): the front proxy forwards the client's headers to
#: it, credentials included, so the check can tell whether a machine's credential is valid. It never acts on them.
GATE_CHECK_PATH = "/private-gate/check"


async def app_key_route_fence(request, call_next):
    raw = credential_from_request(request)
    if request.url.path != GATE_CHECK_PATH and raw and route_scope(request.method, request.url.path) is None:
        # A decoy application key tried on any other route (Hawk AI Deceive): recorded, then refused as before.
        await run_in_threadpool(_note_decoy, raw)
        return JSONResponse(
            status_code=403,
            content={
                "detail": {
                    "code": "app_key_route_not_allowed",
                    "message": ROUTE_NOT_ALLOWED_MESSAGE,
                }
            },
        )
    return await call_next(request)


def _note_decoy(raw: str) -> None:
    # A SHA-256 and a set lookup (deception_service._ActiveHashes): only a decoy key queues any work.
    from app.db.session import SessionLocal
    from app.services import deception_service

    db = SessionLocal()
    try:
        deception_service.note_credential_attempt(db, kind="gateway_app_key", raw_secret=raw, channel="gateway_app_key.fence")
    except Exception:  # noqa: BLE001 - never stands in the way of the refusal
        pass
    finally:
        db.close()
