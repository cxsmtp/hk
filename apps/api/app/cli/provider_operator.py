"""Provider operators (HK-00.03.78, app/services/provider_service.py): who may open the provider console.

Granted and removed here only, on the server itself: no route of the API sets the flag, so no tenant admin, no
delegated session and no sign-in can give it. Recorded in the provider's audit log.

    python -m app.cli.provider_operator list
    python -m app.cli.provider_operator grant <email>
    python -m app.cli.provider_operator revoke <email>
    docker compose exec api python -m app.cli.provider_operator grant ops@provider.example

The person must already have an account (a member of the server's own tenant, as a rule). Revoking ends their
delegated sessions and requests at once.
"""

from __future__ import annotations

import sys
from collections.abc import Callable

from sqlalchemy import func, select
from sqlalchemy.orm import Session

USAGE = "Usage: python -m app.cli.provider_operator list | grant <email> | revoke <email>"


def main(argv: list[str] | None = None, *, session_factory: Callable[[], Session] | None = None) -> int:
    from app.db.models.provider import ProviderDelegation
    from app.db.models.user import User
    from app.services import provider_service

    args = sys.argv[1:] if argv is None else argv
    if not args or args[0] not in {"list", "grant", "revoke"} or (args[0] != "list" and len(args) != 2):
        print(USAGE, file=sys.stderr)
        return 2
    if session_factory is None:
        from app.db.session import SessionLocal

        session_factory = SessionLocal
    with session_factory() as db:
        if args[0] == "list":
            operators = list(db.scalars(select(User).where(User.is_provider_operator.is_(True)).order_by(User.email)))
            if not operators:
                print("No provider operators.")
            for user in operators:
                two_step = "two-step on" if user.mfa_enabled_at else "two-step OFF (needed before a delegated session)"
                print(f"  {user.email}  {'active' if user.is_active else 'inactive'}  {two_step}")
            return 0
        email = args[1].strip().lower()
        user = db.scalar(select(User).where(func.lower(User.email) == email))
        if user is None or user.is_service_account:
            print(f"! No account for {email}. Add the person to the server's own tenant first.", file=sys.stderr)
            return 1
        grant = args[0] == "grant"
        from app.db.models.user import UserTenantRole

        own = provider_service.installation_tenant_id(db)
        memberships = list(db.scalars(select(UserTenantRole.tenant_id).where(UserTenantRole.user_id == user.id)))
        if grant and (own not in memberships or any(t != own for t in memberships)):
            # A customer tenant's admins or identity provider could otherwise manage (rename, reset) the operator's
            # account: an operator is a member of the server's own tenant and nowhere else.
            print(
                f"! {email} must be a member of the server's own tenant and of no customer tenant. Remove them from"
                " customer tenants first; they work there only through delegated sessions.",
                file=sys.stderr,
            )
            return 1
        if bool(user.is_provider_operator) == grant:
            print(f"{email} is {'already' if grant else 'not'} a provider operator.")
            return 0
        user.is_provider_operator = grant
        if not grant:
            for row in db.scalars(
                select(ProviderDelegation).where(ProviderDelegation.operator_user_id == user.id, ProviderDelegation.status.in_(("active", "pending")))
            ):
                provider_service._end(row, reason="provider", by=None)
                provider_service.audit(db, tenant_id=row.tenant_id, operator_id=user.id, action="provider.session.ended", resource_type="provider_delegation", resource_id=row.id, payload={"outcome": "ended", "reason": "operator_revoked"}, actor_type="system")
        provider_service.audit(
            db,
            tenant_id=None,
            operator_id=None,
            action="provider.operator.granted" if grant else "provider.operator.revoked",
            resource_type="user",
            resource_id=user.id,
            payload={"email": user.email, "by": "command_line"},
            actor_type="system",
        )
        two_step_on = user.mfa_enabled_at is not None
        db.commit()
    print(f"{email} is {'now' if grant else 'no longer'} a provider operator.")
    if grant and not two_step_on:
        print("  They must turn on two-step sign-in before they can work in a customer tenant.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
