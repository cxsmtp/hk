from __future__ import annotations

import pytest

from app.core.test_settings import apply_test_settings


apply_test_settings()


@pytest.fixture(autouse=True)
def _licence_out_of_the_way(request, monkeypatch):
    """Keep the product licence and the tenant caps (/settings/guide/licence) out of tests about other things.

    Without this, tests that move the clock more than 3 days past a test database's first use would find the trial
    over, and tests that register several owners (each with a tenant of their own) would be refused for want of a
    licence for several tenants. Tests marked ``real_licence`` (tests/test_activation_licence.py) exercise the real
    trial, licences, caps and gate with an injected clock instead.
    """

    if request.node.get_closest_marker("real_licence"):
        return
    from app.services import activation_service

    monkeypatch.setattr(activation_service, "licence_active", lambda now=None: True)
    # Every module on and no cap on licensed users (as in the trial), unless a test says otherwise.
    monkeypatch.setattr(activation_service, "licensed_modules", lambda now=None: dict(activation_service.ALL_MODULES))
    monkeypatch.setattr(activation_service, "licensed_user_cap", lambda now=None: None)
    monkeypatch.setattr(activation_service, "assert_may_add_tenant", lambda db: None)
    monkeypatch.setattr(activation_service, "assert_may_add_member", lambda db, tenant_id: None)


@pytest.fixture(autouse=True)
def _terms_out_of_the_way(request, monkeypatch):
    """Keep the terms-of-use gate (TERMS.md, app/core/access_gate.py) out of tests about other things.

    Without this, every signed-in route would answer 403 terms_required until an owner accepted the terms. Tests marked
    ``terms_gate`` (tests/test_first_run_access.py) exercise the real gate.
    """

    if request.node.get_closest_marker("terms_gate"):
        return
    from app.services import terms_service

    monkeypatch.setattr(terms_service, "gate_open_for", lambda db, user: True)
    monkeypatch.setattr(terms_service, "organisation_accepted", lambda db=None: True)


@pytest.fixture(autouse=True)
def _sign_in_store_fresh():
    """Every test starts with no sign-in tickets, reset links or counted attempts (app/services/sign_in_store.py): the
    limit of 30 sign-ins per 10 minutes from one address would otherwise carry over from test to test."""

    from app.services import refusal_audit, sign_in_store

    sign_in_store.store().clear()
    refusal_audit.reset_all()
    yield
    sign_in_store.store().clear()
    refusal_audit.reset_all()


@pytest.fixture(autouse=True)
def _fresh_redis_dependent_checks():
    # The control plane's Redis checks are shared for a few seconds (control_plane_health_service): each test starts
    # with none kept, so a test that changes Redis or a heartbeat sees its own state.
    from app.services.control_plane_health_service import reset_redis_checks_cache

    reset_redis_checks_cache()
    yield
    reset_redis_checks_cache()
