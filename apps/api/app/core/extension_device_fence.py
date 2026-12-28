"""The fence around browser-extension device credentials (app/services/extension_device_service.py).

A request that carries a device credential (``Authorization: Bearer hkd_...`` or ``X-Hawk-Device-Token``) is refused
here, before any route or dependency runs, unless it calls one of the extension's own routes (DEVICE_ROUTES: policy
sync, telemetry, status, heartbeat, refresh). So a device credential never reaches an admin route, or a route that
authenticates in its own way. The credential itself is checked later, in require_tenant (app/core/tenant.py).
"""

from __future__ import annotations

from fastapi.responses import JSONResponse

from app.services.extension_device_service import DEVICE_ROUTE_REFUSED, credential_from_request, route_allowed


#: The private access gate's check (app/api/routers/private_gate.py): the front proxy forwards the client's headers to
#: it, credentials included, so the check can tell whether a device's credential is valid. It never acts on them.
GATE_CHECK_PATH = "/private-gate/check"


async def extension_device_route_fence(request, call_next):
    if request.url.path != GATE_CHECK_PATH and credential_from_request(request) and not route_allowed(request.method, request.url.path):
        return JSONResponse(
            status_code=403,
            content={"detail": {"code": "device_route_not_allowed", "message": DEVICE_ROUTE_REFUSED}},
        )
    return await call_next(request)
