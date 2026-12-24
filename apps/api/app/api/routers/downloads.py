"""Downloads, open to everyone (no sign-in; the licence gate lets them through too): the sign-in page's Downloads
(apps/web/src/app/downloads/page.tsx) and the browsers that install and update the extension by policy.

- GET /downloads: what can be downloaded (today the browser extension: version, ID when signed, files and sizes, links).
- GET /downloads/browser-extension.zip: the extension for "Load unpacked", set up for this server (hawk-server.json,
  host permissions for this address).
- GET /downloads/browser-extension.crx: the signed package (404 when the release was not signed).
- GET /downloads/extension-updates.xml: Chrome's update feed for it (gupdate), pointing at this server's .crx.
- GET /downloads/chrome-policy: the browser policy that installs it from this server and keeps it up to date, with
  ready-to-paste Windows registry, macOS profile and commands, Linux file and Google Admin console steps.
- GET /downloads/extension-catalogue: the extension's AI site profiles and detection patterns, as data
  (app/services/extension_catalogue.py), for a browser nobody has signed in to yet.
- GET /downloads/hawk-mcp-proxy.mjs: the MCP proxy as one file, for Claude Desktop and Cursor (404 when the image has
  none); GET /downloads/mcp-config: their configuration that runs an MCP server behind it, pointed at this server, with
  placeholders for the keys (app/services/mcp_proxy_downloads.py).
- GET /downloads/windows-endpoint-agent: the Windows endpoint agent (user mode): version, SHA-256, signed or not, and
  the silent install commands with a token placeholder; GET /downloads/HawkAIEndpointAgent-x64.msi: the MSI when this
  server holds it (app/services/endpoint_agent_downloads.py). The one-time enrolment token is made by an administrator
  (POST /endpoint-agent/msi-enrollment-tokens), never here.

Nothing secret is in any answer: the package, its public key and ID, and this server's own address
(app/services/extension_downloads.py). Each address may ask so many times a minute.
"""

from __future__ import annotations

import os

from fastapi import APIRouter, Depends, Request
from fastapi.responses import FileResponse, JSONResponse, Response, StreamingResponse

from sqlalchemy.orm import Session

from app.db.session import get_db
from app.services import extension_downloads as ext
from app.services import endpoint_agent_downloads as windows_agent
from app.services import mcp_proxy_downloads as mcp
from app.services.rate_limit_service import TenantRateLimiter

router = APIRouter(tags=["downloads"])

#: Per client address and minute. The update feed and the .crx are asked by every managed browser, often from behind one
#: company address, so they allow more.
LIMIT_PER_MINUTE = 120
FEED_LIMIT_PER_MINUTE = 1200
limiter = TenantRateLimiter()
NO_STORE = {"Cache-Control": "no-store"}


def _client(request: Request) -> str:
    return str(request.client.host) if request.client else "unknown"


def _refused(status: int, message: str) -> JSONResponse:
    return JSONResponse(status_code=status, content={"error": message, "detail": message}, headers=NO_STORE)


def _limited(request: Request, route: str, per_minute: int) -> JSONResponse | None:
    allowed, retry_after = limiter.check_and_consume(route_key=route, tenant_id=_client(request), qps_limit=per_minute, window_seconds=60.0)
    if allowed:
        return None
    response = _refused(429, "Too many downloads from this address. Wait a minute, then try again.")
    response.headers["Retry-After"] = str(max(1, int(retry_after + 0.999)))
    return response


def _origin_and_release(request: Request, *, need_release: bool = True, need_signed: bool = False):
    origin = ext.request_origin(request)
    release = ext.load_release()
    if release is None and (need_release or need_signed):
        raise ext.DownloadUnavailable(404, ext.MISSING_MESSAGE)
    if need_signed and not (release and release.signed):
        raise ext.DownloadUnavailable(404, ext.UNSIGNED_MESSAGE)
    return origin, release


@router.get(ext.DOWNLOADS_PATH)
def list_downloads(request: Request):
    if (refused := _limited(request, "downloads", LIMIT_PER_MINUTE)) is not None:
        return refused
    try:
        origin, release = _origin_and_release(request, need_release=False)
        listing = ext.downloads(release, origin)
        listing["downloads"].append(mcp.download_item(mcp.load_release(), origin))
        listing["downloads"].append(windows_agent.download_item(windows_agent.load_release(), origin))
        return JSONResponse(content=listing, headers=NO_STORE)
    except ext.DownloadUnavailable as error:
        return _refused(error.status, error.message)


@router.get(ext.ZIP_PATH)
def browser_extension_zip(request: Request):
    if (refused := _limited(request, "downloads.zip", LIMIT_PER_MINUTE)) is not None:
        return refused
    try:
        origin, release = _origin_and_release(request)
        body = ext.build_zip(release, origin)
    except ext.DownloadUnavailable as error:
        return _refused(error.status, error.message)
    return Response(
        content=body,
        media_type="application/zip",
        headers={**NO_STORE, "Content-Disposition": f'attachment; filename="{ext.zip_name(release)}"'},
    )


@router.get(ext.CRX_PATH)
def browser_extension_crx(request: Request):
    if (refused := _limited(request, "downloads.crx", FEED_LIMIT_PER_MINUTE)) is not None:
        return refused
    try:
        _, release = _origin_and_release(request, need_signed=True)
    except ext.DownloadUnavailable as error:
        return _refused(error.status, error.message)
    return FileResponse(
        release.crx_file,
        media_type="application/x-chrome-extension",
        filename=f"hawk-ai-extension-{release.version}.crx",
        headers={"Cache-Control": "no-cache"},
    )


@router.get(ext.UPDATES_PATH)
def extension_updates(request: Request):
    if (refused := _limited(request, "downloads.updates", FEED_LIMIT_PER_MINUTE)) is not None:
        return refused
    try:
        origin, release = _origin_and_release(request, need_signed=True)
    except ext.DownloadUnavailable as error:
        return _refused(error.status, error.message)
    return Response(content=ext.update_xml(release, origin), media_type="application/xml", headers={"Cache-Control": "no-cache"})


@router.get(ext.CATALOGUE_PATH)
def extension_catalogue(request: Request, db: Session = Depends(get_db)):
    if (refused := _limited(request, "downloads.catalogue", FEED_LIMIT_PER_MINUTE)) is not None:
        return refused
    # The built-in sites and the server-wide custom ones (never a workspace's own: nobody is signed in).
    return JSONResponse(content=ext.public_catalogue(db), headers={"Cache-Control": "no-cache"})


@router.get(ext.POLICY_PATH)
def chrome_policy(request: Request):
    if (refused := _limited(request, "downloads.policy", LIMIT_PER_MINUTE)) is not None:
        return refused
    try:
        origin, release = _origin_and_release(request, need_signed=True)
        return JSONResponse(content=ext.chrome_policy(release, origin), headers=NO_STORE)
    except ext.DownloadUnavailable as error:
        return _refused(error.status, error.message)


@router.get(mcp.BUNDLE_PATH)
def mcp_proxy_bundle(request: Request):
    if (refused := _limited(request, "downloads.mcp_proxy", LIMIT_PER_MINUTE)) is not None:
        return refused
    release = mcp.load_release()
    if release is None:
        return _refused(404, mcp.MISSING_MESSAGE)
    return FileResponse(
        release.file,
        media_type="text/javascript",
        filename=mcp.BUNDLE_NAME,
        headers={**NO_STORE, "X-Content-SHA256": release.sha256},
    )


@router.get(windows_agent.INFO_PATH)
def windows_endpoint_agent_info(request: Request):
    if (refused := _limited(request, "downloads.windows_agent", LIMIT_PER_MINUTE)) is not None:
        return refused
    try:
        origin = ext.request_origin(request)
    except ext.DownloadUnavailable as error:
        return _refused(error.status, error.message)
    return JSONResponse(content=windows_agent.download_item(windows_agent.load_release(), origin), headers=NO_STORE)


@router.get(windows_agent.MSI_PATH)
def windows_endpoint_agent_msi(request: Request):
    if (refused := _limited(request, "downloads.windows_msi", LIMIT_PER_MINUTE)) is not None:
        return refused
    release = windows_agent.load_release()
    if release is None or release.file is None:
        return _refused(404, windows_agent.MISSING_MESSAGE)
    handle = windows_agent.open_verified(release)
    if handle is None:
        return _refused(404, windows_agent.MISSING_MESSAGE)

    def chunks():
        try:
            for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                yield chunk
        finally:
            handle.close()

    size = os.fstat(handle.fileno()).st_size
    return StreamingResponse(
        chunks(),
        media_type="application/x-msi",
        headers={
            **NO_STORE,
            "X-Content-SHA256": release.sha256,
            "Content-Length": str(size),
            "Content-Disposition": f'attachment; filename="{windows_agent.MSI_NAME}"',
        },
    )


@router.get(mcp.CONFIG_PATH)
def mcp_client_config(
    request: Request,
    server: str = "filesystem",
    client: str | None = None,
    os: str | None = None,
    directory: str | None = None,
    proxy_path: str | None = None,
    node: str | None = None,
    npx: str | None = None,
    agent_id: str | None = None,
    credentials_file: str | None = None,
):
    if (refused := _limited(request, "downloads.mcp_config", LIMIT_PER_MINUTE)) is not None:
        return refused
    try:
        origin = ext.request_origin(request)
        params = {
            "server": server, "client": client, "os": os, "directory": directory, "proxy_path": proxy_path,
            "node": node, "npx": npx, "agent_id": agent_id, "credentials_file": credentials_file,
        }
        _mode, self_signed = ext.https_state()
        return JSONResponse(content=mcp.mcp_config(origin, params, self_signed=self_signed), headers=NO_STORE)
    except ext.DownloadUnavailable as error:
        return _refused(error.status, error.message)
    except mcp.ConfigRequestInvalid as error:
        return _refused(422, str(error))


# Silent rollout (app/services/extension_rollout_scripts.py): the per-OS scripts as templates, with no tenant and no
# enrolment token (placeholders). The console's Deployments → Silent rollout gives them filled in for the tenant, and
# with a fresh enrolment token when an administrator makes one.
_ROLLOUT_FILES = {
    "hawk-ai-extension-rollout.ps1": ("windows", "text/plain; charset=utf-8"),
    "hawk-ai-extension-rollout.sh": ("macos", "text/x-shellscript; charset=utf-8"),
    "hawk-ai-extension-rollout-linux.sh": ("linux", "text/x-shellscript; charset=utf-8"),
}


@router.get("/downloads/silent-rollout/{file_name}")
def silent_rollout_script(file_name: str, request: Request):
    from app.services import extension_rollout_scripts as rollout

    if (refused := _limited(request, "downloads.rollout", LIMIT_PER_MINUTE)) is not None:
        return refused
    if file_name not in _ROLLOUT_FILES:
        return _refused(404, "No such rollout script.")
    try:
        origin, release = _origin_and_release(request, need_release=False)
    except ext.DownloadUnavailable as error:
        return _refused(error.status, error.message)
    key, media_type = _ROLLOUT_FILES[file_name]
    scripts = rollout.scripts(
        extension_id=release.extension_id if release and release.signed else None,
        update_url=origin.url(ext.UPDATES_PATH),
        api_base_url=origin.api,
        tenant_id=None,
        token=None,
    )
    return Response(
        content=scripts[key]["text"],
        media_type=media_type,
        headers={**NO_STORE, "Content-Disposition": f'attachment; filename="{file_name}"'},
    )
