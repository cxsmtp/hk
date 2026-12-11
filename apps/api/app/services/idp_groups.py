"""Identity-provider groups → Hawk teams and roles (Settings → Single sign-on → Group mappings).

A person's identity-provider groups are the SCIM groups they are a member of in the tenant (app/services/scim_service.py)
and the groups their last SAML or OpenID Connect sign-in named (the groups attribute or claim). A mapping names one
group (its display name or its id, matched without regard to case) and gives a team, a role, or both:

- Role: the strongest role among the person's mapped groups (the one holding the most permissions). A mapping never
  gives or takes the Owner role, and an Owner's role is never changed by a group.
- Team: the team of the mapping with the lowest priority number among the person's mapped groups.
- Leaving every mapped group takes back what the groups gave (the role returns to the tenant's default role for
  people added by single sign-on; the team is cleared), but only when nobody changed it by hand since.

Policies follow: a person's team (and the teams above it) and their identity-provider groups are part of the groups a
policy rule is matched against (``team:<name>``, ``team:<id>`` and ``idp:<group>``; see
app/services/policy_pack_platform/service.py resolve_group_refs_for_user), so a policy scoped to a team applies to
everyone the identity provider puts in it.
"""

from __future__ import annotations

import weakref
from typing import Any, Iterable

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models.iam import IamTeam
from app.db.models.sso import IdpGroupMapping, ScimGroup, ScimGroupMember, ScimIdentity, TenantSso
from app.db.models.user import User, UserTenantRole
from app.services import iam_service
from app.services.audit_service import write_audit_log

#: Roles a mapping may not give.
NOT_MAPPABLE = frozenset({"owner"})
MAX_GROUPS = 500


def key_of(value: Any) -> str:
    return " ".join(str(value or "").split()).strip().lower()[:255]


def clean_groups(values: Any) -> list[str]:
    """Group names from an attribute or claim: strings only, trimmed, once each, at most 500."""

    items = values if isinstance(values, (list, tuple)) else ([values] if isinstance(values, str) else [])
    out: list[str] = []
    seen: set[str] = set()
    for item in items:
        if not isinstance(item, str):
            continue
        text = "".join(ch for ch in item if ch.isprintable()).strip()[:255]
        if text and key_of(text) not in seen:
            seen.add(key_of(text))
            out.append(text)
        if len(out) >= MAX_GROUPS:
            break
    return out


def identity_for(db: Session, tenant_id: str, user: User, *, source: str = "scim") -> ScimIdentity:
    row = db.scalar(select(ScimIdentity).where(ScimIdentity.tenant_id == tenant_id, ScimIdentity.user_id == user.id))
    if row is None:
        row = ScimIdentity(
            tenant_id=tenant_id,
            user_id=user.id,
            user_name=user.email,
            display_name=user.full_name or "",
            emails=[{"value": user.email, "type": "work", "primary": True}],
            attributes={},
            active=bool(user.is_active),
            source=source,
            sso_groups=[],
            version=1,
        )
        db.add(row)
        db.flush()
    return row


def scim_groups_of(db: Session, tenant_id: str, user_id: str) -> list[ScimGroup]:
    return list(
        db.scalars(
            select(ScimGroup)
            .join(ScimGroupMember, ScimGroupMember.group_id == ScimGroup.id)
            .where(ScimGroupMember.tenant_id == tenant_id, ScimGroupMember.user_id == user_id, ScimGroup.tenant_id == tenant_id)
        )
    )


def group_names(db: Session, tenant_id: str, user_id: str) -> list[str]:
    """The person's identity-provider groups in this tenant: their SCIM groups, then the groups of their last sign-in."""

    names: list[str] = []
    for group in scim_groups_of(db, tenant_id, user_id):
        names.append(group.display_name)
    identity = db.scalar(select(ScimIdentity).where(ScimIdentity.tenant_id == tenant_id, ScimIdentity.user_id == user_id))
    if identity is not None:
        names.extend(str(g) for g in (identity.sso_groups or []))
    return clean_groups(names)


def _keys(db: Session, tenant_id: str, user_id: str) -> set[str]:
    keys = {key_of(name) for name in group_names(db, tenant_id, user_id)}
    for group in scim_groups_of(db, tenant_id, user_id):
        keys.add(key_of(group.id))
        if group.external_id:
            keys.add(key_of(group.external_id))
    keys.discard("")
    return keys


def mappings(db: Session, tenant_id: str) -> list[IdpGroupMapping]:
    return list(db.scalars(select(IdpGroupMapping).where(IdpGroupMapping.tenant_id == tenant_id).order_by(IdpGroupMapping.priority, IdpGroupMapping.group_key)))


def default_role(db: Session, tenant_id: str) -> str:
    row = db.get(TenantSso, tenant_id)
    role = row.jit_role if row is not None and row.jit_role else "viewer"
    return role if role not in NOT_MAPPABLE and role != "admin" else "viewer"


def _strength(db: Session, tenant_id: str, role_key: str) -> int:
    permissions, _ = iam_service.resolve(db, tenant_id, role_key)
    return len(permissions)


def apply(db: Session, tenant_id: str, user: User, *, sso_groups: Iterable[str] | None = None, source: str = "scim", actor: str = "identity provider") -> dict[str, Any]:
    """Give the person the team and role their mapped groups say, in this tenant. ``sso_groups``: the groups a sign-in
    just named (kept for later). Returns what changed. The caller commits."""

    identity = identity_for(db, tenant_id, user, source=source)
    if sso_groups is not None:
        identity.sso_groups = clean_groups(list(sso_groups))
    membership = db.scalar(select(UserTenantRole).where(UserTenantRole.tenant_id == tenant_id, UserTenantRole.user_id == user.id))
    if membership is None:
        return {}
    keys = _keys(db, tenant_id, user.id)
    matched = [m for m in mappings(db, tenant_id) if m.group_key in keys]
    changed: dict[str, Any] = {}

    # The role: the strongest mapped one. Never the Owner's, never to Owner.
    roles = [m.role for m in matched if m.role and m.role not in NOT_MAPPABLE and iam_service.role(db, tenant_id, m.role) is not None]
    if membership.role != "owner":
        if roles:
            best = sorted(set(roles), key=lambda key: (-_strength(db, tenant_id, key), key))[0]
            if membership.role != best:
                changed["role"] = {"from": membership.role, "to": best}
                membership.role = best
            identity.mapped_role = best
        elif identity.mapped_role:
            if membership.role == identity.mapped_role:
                fallback = default_role(db, tenant_id)
                if fallback != membership.role:
                    changed["role"] = {"from": membership.role, "to": fallback}
                    membership.role = fallback
            identity.mapped_role = None

    # The team: the first mapped one by priority.
    team_ids = {t.id for t in db.scalars(select(IamTeam).where(IamTeam.tenant_id == tenant_id))}
    team = next((m.team_id for m in matched if m.team_id and m.team_id in team_ids), None)
    if team:
        if membership.team_id != team:
            changed["team"] = {"from": membership.team_id, "to": team}
            membership.team_id = team
        identity.mapped_team_id = team
    elif identity.mapped_team_id:
        if membership.team_id == identity.mapped_team_id:
            changed["team"] = {"from": membership.team_id, "to": None}
            membership.team_id = None
        identity.mapped_team_id = None
    db.flush()
    if changed:
        write_audit_log(
            db,
            tenant_id=tenant_id,
            actor_user_id=None,
            actor_type="system",
            action="sso.group_mapping.applied",
            resource_type="user",
            resource_id=user.id,
            payload={"reason": f"Group mappings changed {user.email}'s {' and '.join(sorted(changed))} ({actor}).", "changed": changed, "groups": sorted(keys)[:50]},
        )
    return changed


def reapply_tenant(db: Session, tenant_id: str, *, actor: str) -> int:
    """After the mappings change: apply them again to everyone the identity provider knows here. Returns how many
    people changed."""

    user_ids = set(db.scalars(select(ScimIdentity.user_id).where(ScimIdentity.tenant_id == tenant_id)))
    user_ids |= set(db.scalars(select(ScimGroupMember.user_id).where(ScimGroupMember.tenant_id == tenant_id)))
    count = 0
    for user in db.scalars(select(User).where(User.id.in_(sorted(user_ids)))) if user_ids else []:
        if apply(db, tenant_id, user, actor=actor):
            count += 1
    return count


def policy_refs(db: Session, tenant_id: str, user_id: str | None) -> list[str]:
    """What a policy rule's group scope may name for this person: their team and the teams above it (``team:<name>``
    and ``team:<id>``) and their identity-provider groups (``idp:<group>``)."""

    if not user_id:
        return []
    refs: list[str] = []
    membership = db.scalar(select(UserTenantRole).where(UserTenantRole.tenant_id == tenant_id, UserTenantRole.user_id == user_id))
    if membership is not None and membership.team_id:
        for team in iam_service.team_path(iam_service.teams(db, tenant_id), membership.team_id):
            refs.extend([f"team:{team.id}", f"team:{team.name}"])
    if tables_ready(db):
        refs.extend(f"idp:{name}" for name in group_names(db, tenant_id, user_id))
    return refs


_TABLES_SEEN: "weakref.WeakKeyDictionary[Any, bool]" = weakref.WeakKeyDictionary()


def tables_ready(db: Session) -> bool:
    """Whether migration 0133's tables are there (always, once it has run; a database made with only some tables, in
    tests of one feature, has none). Asked once per engine, never by a failing query, which would end the transaction."""

    try:
        bind = db.get_bind()
        engine = getattr(bind, "engine", bind)
        known = _TABLES_SEEN.get(engine)
        if known is None:
            from sqlalchemy import inspect as sa_inspect

            known = bool(sa_inspect(bind).has_table(ScimGroupMember.__tablename__))
            if known:
                _TABLES_SEEN[engine] = True
        return bool(known)
    except Exception:  # noqa: BLE001 - a session that cannot be inspected: assume the schema is current
        return True
