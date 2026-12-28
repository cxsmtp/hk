"""The licence gate (app/services/activation_service.py, https://docs.cyquake.com/t/licence).

Until a ``.hawkai`` licence for this installation has been imported (there is no trial), and once it has expired,
Hawk AI does nothing: every request is refused (503, ``deactivated: true``, with ``reason`` "no_licence" or
"expired"), and the console shows the licence page instead of any feature, where an owner or admin of the
installation signs in and imports a ``.hawkai`` licence file. Only the health
checks, the licence routes, first-run setup, signing in and the signed-in session (who is signed in, their
workspaces), the public downloads, and the POV / value report (REPORT_OPEN_PREFIXES: a POV's report must stay
readable after the POV licence has ended, app/services/pov_report_service.py) stay open. Those routes still need
their own sign-in and permissions; a token got this way reaches nothing else. Nothing is deleted.
"""

from __future__ import annotations

from fastapi.responses import JSONResponse
from starlette.concurrency import run_in_threadpool

from app.services import activation_service


LICENCE_OPEN = frozenset(
    {
        "/health",
        "/health/live",
        "/health/ready",
        "/health/schema",
        "/licence",
        "/licence/status",
        "/licence/request",
        "/licence/import",
        # First-run setup (app/api/routers/access.py): an installation nobody has set up yet can still be.
        "/setup",
        # Signing in, so an owner or admin can import a licence on the deactivation page.
        "/auth/login",
        "/auth/two-step",
        "/auth/refresh",
        "/auth/refresh/sign-out",
        "/auth/sign-in-options",
        # The signed-in session: who is signed in, the licence for the admins' banner, and the workspaces to choose
        # from (read only; everything else a session can do stays closed).
        "/auth/me",
        "/auth/tenants",
        "/auth/select-tenant",
        # The sign-in page's Downloads and the browsers' extension updates (app/api/routers/downloads.py): public files
        # and this server's address only, so a managed extension keeps updating and can say it is deactivated.
        "/downloads",
        "/downloads/browser-extension.zip",
        "/downloads/browser-extension.crx",
        "/downloads/extension-updates.xml",
        "/downloads/chrome-policy",
        # The extension's AI site catalogue (data only), which the extension reads before anyone signs in.
        "/downloads/extension-catalogue",
        # The MCP proxy for Claude Desktop / Cursor and its configuration (no key in either).
        "/downloads/hawk-mcp-proxy.mjs",
        "/downloads/mcp-config",
        # The Windows endpoint agent MSI and its install commands (no token: an administrator makes one when signed in).
        "/downloads/windows-endpoint-agent",
        "/downloads/HawkAIEndpointAgent-x64.msi",
    }
)


#: The POV / value report (app/api/routers/value_reports.py): admin-only and tenant-scoped, and open after the licence
#: has ended so the POV's report, its snapshots and exports can still be read and handed over.
REPORT_OPEN_PREFIXES: tuple[str, ...] = ("/reports/value",)
#: The private access gate (app/services/private_gate.py): asked by the front proxy before every request, and the gate
#: page itself. It must answer whatever the licence says, or nobody could reach the deactivation page behind it.
GATE_OPEN_PREFIXES: tuple[str, ...] = ("/private-gate",)


def licence_open(path: str) -> bool:
    """Whether a path is answered while Hawk AI is deactivated."""
    if path in LICENCE_OPEN or path.startswith("/.well-known/acme-challenge/"):
        return True
    return any(path == prefix or path.startswith(prefix + "/") for prefix in REPORT_OPEN_PREFIXES + GATE_OPEN_PREFIXES)


def deactivated_response(product: dict | None = None) -> JSONResponse:
    reason = str((product or {}).get("reason") or "expired")
    message = str((product or {}).get("message") or activation_service.DEACTIVATED_MESSAGE)
    return JSONResponse(
        status_code=503,
        content={"error": message, "deactivated": True, "reason": reason},
        headers={"Cache-Control": "no-store"},
    )


async def licence_gate(request, call_next):
    # Let's Encrypt's check (app/api/routers/https.py) stays answered, so a renewal never fails on the licence.
    if licence_open(request.url.path):
        return await call_next(request)
    if await run_in_threadpool(activation_service.licence_active):
        return await call_next(request)
    # Refused: why (no licence yet, or ended) and what to do, from the same licence state.
    product = await run_in_threadpool(activation_service.read_product)
    return deactivated_response(product)
