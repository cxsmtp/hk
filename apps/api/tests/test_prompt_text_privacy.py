"""Prompt text (HK-00.03.73): by default no prompt text is kept (hash and length, or the redacted form when something
was found); keeping it is an Owner's or admin's choice, with a retention period, encrypted at rest; the text kept by
earlier versions is purged only when an administrator asks (app/services/prompt_text_service.py)."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.orm import sessionmaker

from app.db.models.activity_audit import AIAction, AISession, PromptPayload
from app.db.models.tenant import Tenant
from app.db.session import Base
from app.services import prompt_text_service
from app.services.activity_audit_service import _resolve_prompt_storage_mode, tenant_keeps_prompt_text
from app.services.enforcement_payload_crypto_service import PROMPT_ENCRYPTION_PREFIX


@pytest.fixture()
def db(tmp_path):
    engine = create_engine(f"sqlite+pysqlite:///{tmp_path / 'prompts.sqlite3'}")
    Base.metadata.create_all(bind=engine)
    session = sessionmaker(bind=engine)()
    try:
        yield session
    finally:
        session.close()
        engine.dispose()


def _tenant(db, slug="acme") -> Tenant:
    tenant = Tenant(name=slug.title(), slug=slug, is_active=True)
    db.add(tenant)
    db.flush()
    return tenant


def _prompt(db, tenant: Tenant, n: int, *, raw: str | None, mode: str, created: datetime | None = None) -> PromptPayload:
    session_id = f"{tenant.slug}-s"
    if db.get(AISession, session_id) is None:
        db.add(AISession(session_id=session_id, tenant_id=tenant.id))
        db.flush()
    action = AIAction(action_id=f"{tenant.slug}-{n}", tenant_id=tenant.id, session_id=session_id, action_type="prompt_submit")
    db.add(action)
    db.flush()
    payload = PromptPayload(action_id=action.action_id, raw_prompt=raw, redacted_prompt="[redacted]", storage_mode=mode, prompt_hash="0" * 64)
    if created is not None:
        payload.created_at = created
    db.add(payload)
    db.flush()
    return payload


# ---- What is kept ----------------------------------------------------------------------------------------------------


def test_by_default_a_prompt_keeps_its_redacted_form_only_and_full_is_never_chosen():
    assert _resolve_prompt_storage_mode(requested_mode=None, sensitivity_score=0.0, pii_detected=False) == "redacted"
    # A client asking for the full text does not get it; one asking for the hash only does.
    assert _resolve_prompt_storage_mode(requested_mode="full", sensitivity_score=0.0, pii_detected=False) == "redacted"
    assert _resolve_prompt_storage_mode(requested_mode="hashed_only", sensitivity_score=0.0, pii_detected=False) == "hashed_only"
    # Something found: the redacted form, as before.
    assert _resolve_prompt_storage_mode(requested_mode=None, sensitivity_score=0.1, pii_detected=True) == "redacted"
    assert _resolve_prompt_storage_mode(requested_mode="full", sensitivity_score=0.5, pii_detected=False) == "redacted"
    # Very sensitive: the hash only, always.
    assert _resolve_prompt_storage_mode(requested_mode="full", sensitivity_score=0.9, pii_detected=True, keep_prompt_text=True) == "hashed_only"


def test_when_the_organisation_keeps_prompt_text_a_prompt_with_no_finding_is_kept_in_full():
    assert _resolve_prompt_storage_mode(requested_mode=None, sensitivity_score=0.0, pii_detected=False, keep_prompt_text=True) == "full"
    assert _resolve_prompt_storage_mode(requested_mode=None, sensitivity_score=0.0, pii_detected=True, keep_prompt_text=True) == "redacted"
    assert _resolve_prompt_storage_mode(requested_mode="full", sensitivity_score=0.0, pii_detected=True, keep_prompt_text=True) == "redacted"


def test_the_setting_is_off_by_default_and_needs_a_retention_period(db):
    tenant = _tenant(db)
    assert tenant_keeps_prompt_text(db, tenant.id) is False
    view = prompt_text_service.view(db, tenant.id)
    assert view["keepPromptText"] is False and view["retentionDays"] == 0
    with pytest.raises(prompt_text_service.PromptTextError):
        prompt_text_service.update_setting(db, tenant.id, keep_prompt_text=True, retention_days=0)
    with pytest.raises(prompt_text_service.PromptTextError):
        prompt_text_service.update_setting(db, tenant.id, keep_prompt_text=True, retention_days=3651)
    view = prompt_text_service.update_setting(db, tenant.id, keep_prompt_text=True, retention_days=None)
    assert view["keepPromptText"] is True and view["retentionDays"] == prompt_text_service.DEFAULT_RETENTION_DAYS
    assert tenant_keeps_prompt_text(db, tenant.id) is True
    view = prompt_text_service.update_setting(db, tenant.id, keep_prompt_text=False, retention_days=90)
    assert view["keepPromptText"] is False and view["retentionDays"] == 0


# ---- Encrypted at rest -------------------------------------------------------------------------------------------------


def test_kept_prompt_text_is_encrypted_in_the_database_and_reads_back_in_the_clear(db):
    tenant = _tenant(db)
    _prompt(db, tenant, 1, raw="summarise the quarterly board pack", mode="full")
    db.commit()
    stored = db.execute(text("SELECT raw_prompt FROM prompt_payloads WHERE action_id = 'acme-1'")).scalar_one()
    assert stored.startswith(PROMPT_ENCRYPTION_PREFIX) and "board pack" not in stored
    db.expire_all()
    assert db.get(PromptPayload, "acme-1").raw_prompt == "summarise the quarterly board pack"


def test_text_kept_in_the_clear_by_an_earlier_version_still_reads(db):
    tenant = _tenant(db)
    _prompt(db, tenant, 1, raw=None, mode="full")
    db.commit()
    db.execute(text("UPDATE prompt_payloads SET raw_prompt = 'legacy plain text' WHERE action_id = 'acme-1'"))
    db.commit()
    db.expire_all()
    assert db.get(PromptPayload, "acme-1").raw_prompt == "legacy plain text"


# ---- Purge and retention -----------------------------------------------------------------------------------------------


def test_an_administrator_purges_only_their_organisations_text_and_the_hash_stays(db):
    acme, other = _tenant(db, "acme"), _tenant(db, "other")
    _prompt(db, acme, 1, raw="one", mode="full")
    _prompt(db, acme, 2, raw=None, mode="hashed_only")
    _prompt(db, other, 1, raw="theirs", mode="full")
    db.commit()
    view = prompt_text_service.view(db, acme.id)
    assert view["counts"] == {"total": 2, "withText": 1, "hashOnly": 1, "redacted": 0}
    assert prompt_text_service.purge_prompt_text(db, acme.id) == 1
    db.commit()
    db.expire_all()
    purged = db.get(PromptPayload, "acme-1")
    assert purged.raw_prompt is None and purged.storage_mode == "redacted" and purged.prompt_hash == "0" * 64
    assert db.get(PromptPayload, "other-1").raw_prompt == "theirs"


def test_text_past_the_retention_period_goes_and_earlier_text_of_an_organisation_keeping_none_stays(db):
    now = datetime.now(timezone.utc)
    keeps, keeps_none = _tenant(db, "keeps"), _tenant(db, "none")
    prompt_text_service.update_setting(db, keeps.id, keep_prompt_text=True, retention_days=7)
    _prompt(db, keeps, 1, raw="old", mode="full", created=now - timedelta(days=8))
    _prompt(db, keeps, 2, raw="new", mode="full", created=now - timedelta(days=1))
    _prompt(db, keeps_none, 1, raw="legacy", mode="full", created=now - timedelta(days=400))
    db.commit()
    assert prompt_text_service.purge_expired_prompt_text(db, now=now) == {keeps.id: 1}
    db.commit()
    db.expire_all()
    assert db.get(PromptPayload, "keeps-1").raw_prompt is None
    assert db.get(PromptPayload, "keeps-2").raw_prompt == "new"
    assert db.get(PromptPayload, "none-1").raw_prompt == "legacy"


def test_the_retention_job_is_on_the_beat_schedule():
    from app.jobs import prompt_text_jobs
    from app.jobs.celery_app import celery_app

    assert celery_app.conf.beat_schedule["prompt-text-retention"]["task"] == prompt_text_jobs.PURGE_TASK
