"""SCIM 2.0 (RFC 7644) at /scim/v2, for identity providers (app/services/scim_service.py).

Every request carries ``Authorization: Bearer hkscim_…``, a token made under Settings → Provisioning (SCIM); it picks
the tenant. Answers are ``application/scim+json``; errors have SCIM's error body.

- GET  /scim/v2/ServiceProviderConfig | /ResourceTypes[/{id}] | /Schemas[/{id}]
- GET  /scim/v2/Users (filter, startIndex, count), POST /scim/v2/Users
- GET | PUT | PATCH | DELETE /scim/v2/Users/{id}       (DELETE turns the person off; never deletes them)
- GET  /scim/v2/Groups, POST /scim/v2/Groups
- GET | PUT | PATCH | DELETE /scim/v2/Groups/{id}
"""

from __future__ import annotations

import json
from typing import Any, Callable

from fastapi import APIRouter, Depends, Query, Request
from fastapi.responses import JSONResponse, Response
from sqlalchemy.orm import Session

from app.db.session import get_db
from app.services import saml_service, scim_service
from app.services.scim_service import ScimError

router = APIRouter(prefix="/scim/v2", tags=["scim"])

MEDIA = "application/scim+json"


def _base() -> str:
    return f"{saml_service.api_base()}/scim/v2"


def _json(content: Any, status_code: int = 200, *, location: str | None = None) -> JSONResponse:
    headers = {"Cache-Control": "no-store"}
    if location:
        headers["Location"] = location
    return JSONResponse(content=content, status_code=status_code, media_type=MEDIA, headers=headers)


def _error(exc: ScimError) -> JSONResponse:
    return _json(exc.body(), exc.status)


async def _body(request: Request) -> Any:
    raw = await request.body()
    if not raw:
        return None
    try:
        return json.loads(raw)
    except (ValueError, UnicodeDecodeError):
        return ScimError(400, "The request body is not valid JSON.", "invalidSyntax")


def _run(db: Session, request: Request, action: Callable[[scim_service.ScimToken], Any]) -> Response:
    try:
        token, _tenant = scim_service.authenticate(db, request.headers.get("Authorization"))
        result = action(token)
        db.commit()
        return result
    except ScimError as exc:
        db.rollback()
        if exc.status == 401:
            answer = _error(exc)
            answer.headers["WWW-Authenticate"] = 'Bearer realm="scim"'
            return answer
        return _error(exc)


def _parsed(body: Any) -> Any:
    if isinstance(body, ScimError):
        raise body
    return body


# --- Discovery --------------------------------------------------------------------------------------------------------


@router.get("/ServiceProviderConfig")
def service_provider_config(request: Request, db: Session = Depends(get_db)):
    return _run(db, request, lambda _t: _json(scim_service.service_provider_config(_base())))


@router.get("/ResourceTypes")
def resource_types(request: Request, db: Session = Depends(get_db)):
    rows = scim_service.resource_types(_base())
    return _run(db, request, lambda _t: _json(scim_service.list_response(rows, total=len(rows), start=1)))


@router.get("/ResourceTypes/{type_id}")
def resource_type(type_id: str, request: Request, db: Session = Depends(get_db)):
    def action(_t):
        found = next((r for r in scim_service.resource_types(_base()) if r["id"] == type_id), None)
        if found is None:
            raise ScimError(404, "No such resource type.")
        return _json(found)

    return _run(db, request, action)


@router.get("/Schemas")
def schemas(request: Request, db: Session = Depends(get_db)):
    rows = scim_service.schemas(_base())
    return _run(db, request, lambda _t: _json(scim_service.list_response(rows, total=len(rows), start=1)))


@router.get("/Schemas/{schema_id}")
def schema(schema_id: str, request: Request, db: Session = Depends(get_db)):
    def action(_t):
        found = next((r for r in scim_service.schemas(_base()) if r["id"] == schema_id), None)
        if found is None:
            raise ScimError(404, "No such schema.")
        return _json(found)

    return _run(db, request, action)


# --- Users ------------------------------------------------------------------------------------------------------------


@router.get("/Users")
def list_users(
    request: Request,
    db: Session = Depends(get_db),
    filter: str | None = Query(default=None, max_length=1000),  # noqa: A002 - SCIM's parameter name
    startIndex: str | None = Query(default=None, max_length=12),  # noqa: N803
    count: str | None = Query(default=None, max_length=12),
):
    return _run(db, request, lambda t: _json(scim_service.list_users(db, t.tenant_id, filter_text=filter, start_index=startIndex, count=count, base=_base())))


@router.post("/Users")
def create_user(request: Request, db: Session = Depends(get_db), body: Any = Depends(_body)):
    def action(t):
        resource = scim_service.create_user(db, t, _parsed(body), _base())
        return _json(resource, 201, location=resource["meta"]["location"])

    return _run(db, request, action)


@router.get("/Users/{user_id}")
def get_user(user_id: str, request: Request, db: Session = Depends(get_db)):
    return _run(db, request, lambda t: _json(scim_service.user_resource(db, t.tenant_id, scim_service.get_user(db, t.tenant_id, user_id), _base())))


@router.put("/Users/{user_id}")
def replace_user(user_id: str, request: Request, db: Session = Depends(get_db), body: Any = Depends(_body)):
    return _run(db, request, lambda t: _json(scim_service.replace_user(db, t, user_id, _parsed(body), _base())))


@router.patch("/Users/{user_id}")
def patch_user(user_id: str, request: Request, db: Session = Depends(get_db), body: Any = Depends(_body)):
    return _run(db, request, lambda t: _json(scim_service.patch_user(db, t, user_id, _parsed(body), _base())))


@router.delete("/Users/{user_id}")
def delete_user(user_id: str, request: Request, db: Session = Depends(get_db)):
    def action(t):
        scim_service.delete_user(db, t, user_id)
        return Response(status_code=204)

    return _run(db, request, action)


# --- Groups -----------------------------------------------------------------------------------------------------------


@router.get("/Groups")
def list_groups(
    request: Request,
    db: Session = Depends(get_db),
    filter: str | None = Query(default=None, max_length=1000),  # noqa: A002
    startIndex: str | None = Query(default=None, max_length=12),  # noqa: N803
    count: str | None = Query(default=None, max_length=12),
    attributes: str | None = Query(default=None, max_length=500),
    excludedAttributes: str | None = Query(default=None, max_length=500),  # noqa: N803
):
    return _run(
        db,
        request,
        lambda t: _json(scim_service.list_groups(db, t.tenant_id, filter_text=filter, start_index=startIndex, count=count, base=_base(), attributes=attributes, excluded=excludedAttributes)),
    )


@router.post("/Groups")
def create_group(request: Request, db: Session = Depends(get_db), body: Any = Depends(_body)):
    def action(t):
        resource = scim_service.create_group(db, t, _parsed(body), _base())
        return _json(resource, 201, location=resource["meta"]["location"])

    return _run(db, request, action)


@router.get("/Groups/{group_id}")
def get_group(
    group_id: str,
    request: Request,
    db: Session = Depends(get_db),
    attributes: str | None = Query(default=None, max_length=500),
    excludedAttributes: str | None = Query(default=None, max_length=500),  # noqa: N803
):
    members = scim_service._wants_members(attributes, excludedAttributes)
    return _run(db, request, lambda t: _json(scim_service.group_resource(db, scim_service.get_group(db, t.tenant_id, group_id), _base(), members=members)))


@router.put("/Groups/{group_id}")
def replace_group(group_id: str, request: Request, db: Session = Depends(get_db), body: Any = Depends(_body)):
    return _run(db, request, lambda t: _json(scim_service.replace_group(db, t, group_id, _parsed(body), _base())))


@router.patch("/Groups/{group_id}")
def patch_group(group_id: str, request: Request, db: Session = Depends(get_db), body: Any = Depends(_body)):
    return _run(db, request, lambda t: _json(scim_service.patch_group(db, t, group_id, _parsed(body), _base())))


@router.delete("/Groups/{group_id}")
def delete_group(group_id: str, request: Request, db: Session = Depends(get_db)):
    def action(t):
        scim_service.delete_group(db, t, group_id)
        return Response(status_code=204)

    return _run(db, request, action)
