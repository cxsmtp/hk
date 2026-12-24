"""Connector-secret key rotation (app/services/connector_secret_service.py, app/services/connector_key_rotation.py):
several keys at once, newest first; re-wrapping every sealed value with the newest; the audit entry; the admin routes."""

from __future__ import annotations

import pytest
from cryptography.fernet import InvalidToken
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker

from app.core.config import settings
from app.db.models.audit import AuditLog
from app.db.models.monitoring import Connector
from app.db.models.tenant import Tenant
from app.db.models.user import User
from app.db.session import Base
from app.services import connector_key_rotation, connector_secret_service as css, mailer

OLD = "old-connector-passphrase-0123456789abcdef"
NEW = "new-connector-passphrase-fedcba9876543210"


@pytest.fixture()
def keys(monkeypatch):
    monkeypatch.setattr(settings, "connector_secrets_key", OLD)
    monkeypatch.setattr(settings, "hawk_connector_keys", "")
    monkeypatch.setattr(settings, "connector_secrets_kdf_iterations", 1000)

    def use(*listed: str) -> None:
        monkeypatch.setattr(settings, "hawk_connector_keys", ",".join(listed))

    return use


@pytest.fixture()
def db(tmp_path):
    engine = create_engine(f"sqlite+pysqlite:///{tmp_path / 'keys.sqlite3'}")
    Base.metadata.create_all(bind=engine)
    factory = sessionmaker(bind=engine, autoflush=False)
    with factory() as session:
        yield session
    engine.dispose()


def test_one_key_is_unchanged_and_the_newest_listed_key_encrypts(keys):
    sealed = css.encrypt_connector_secrets({"api_key": "k-1"})
    assert css.key_passphrases() == [OLD] and css.key_index(sealed) == 0
    keys(NEW, OLD)
    # The old token still opens (old key kept for decryption); new ones are sealed with the newest key.
    assert css.decrypt_connector_secrets(sealed) == {"api_key": "k-1"}
    assert css.key_index(sealed) == 1
    fresh = css.encrypt_connector_secrets({"api_key": "k-2"})
    assert css.key_index(fresh) == 0
    # CONNECTOR_SECRETS_KEY is always the last fallback, never listed twice.
    keys(NEW)
    assert css.key_passphrases() == [NEW, OLD]
    keys(" ", "")
    assert css.key_passphrases() == [OLD]


def test_rotate_token_rewraps_and_refuses_unknown_tokens(keys):
    sealed = css.encrypt_connector_secrets({"x": "y"})
    keys(NEW)
    rotated = css.rotate_token(sealed)
    assert css.key_index(rotated) == 0 and css.decrypt_connector_secrets(rotated) == {"x": "y"}
    with pytest.raises(InvalidToken):
        css.rotate_token("not-a-token")
    assert css.key_index("not-a-token") is None and css.key_index(None) is None


def _tenant(db) -> Tenant:
    tenant = Tenant(name="Acme", slug="acme", is_active=True)
    db.add(tenant)
    db.flush()
    return tenant


def test_rotation_rewraps_every_store_writes_one_audit_entry_and_leaves_unreadable_values(keys, db, tmp_path, monkeypatch):
    tenant = _tenant(db)
    for n in range(3):
        db.add(Connector(tenant_id=tenant.id, name=f"c{n}", connector_type="saas", provider_key="okta", encrypted_secrets=css.encrypt_connector_secrets({"token": f"t{n}"})))
    db.add(Connector(tenant_id=tenant.id, name="lost", connector_type="saas", provider_key="okta", encrypted_secrets="gAAAAA-not-openable"))
    user = User(email="a@acme.test", full_name="A", hashed_password="x", is_active=True, mfa_secret=css.encrypt_connector_secrets({"totp": "JBSWY3DP"}))
    db.add(user)
    db.commit()
    mail_dir = tmp_path / "data"
    mailer._write_saved({"smtp": {"host": "smtp.acme.test", "password": mailer._seal("mail-pass")}}, mail_dir)

    keys(NEW, OLD)
    before = connector_key_rotation.key_status(db)
    assert before == {"keys": 2, "by_key": [0, 4], "unreadable": 1, "needs_rotation": True}

    dry = connector_key_rotation.rotate_connector_keys(db, dry_run=True, data_dir=mail_dir)
    assert dry.rewrapped == 5 and dry.unreadable == 1 and dry.current == 0
    assert connector_key_rotation.key_status(db)["by_key"] == [0, 4]  # nothing written
    assert db.scalar(select(AuditLog).where(AuditLog.action == "connector_keys.rotated")) is None

    report = connector_key_rotation.rotate_connector_keys(db, actor_user_id=user.id, data_dir=mail_dir)
    assert report.rewrapped == 5 and report.unreadable == 1
    assert report.by_store["connectors"] == {"rewrapped": 3, "current": 0, "unreadable": 1}
    assert report.by_store["users"]["rewrapped"] == 1 and report.by_store["mail_settings"]["rewrapped"] == 1
    after = connector_key_rotation.key_status(db)
    assert after == {"keys": 2, "by_key": [4, 0], "unreadable": 1, "needs_rotation": False}

    # Every secret still opens with the newest key alone (the old passphrase taken off everywhere).
    monkeypatch.setattr(settings, "connector_secrets_key", NEW)
    keys()
    assert css.key_passphrases() == [NEW]
    tokens = [c.encrypted_secrets for c in db.scalars(select(Connector).where(Connector.name != "lost"))]
    assert sorted(css.decrypt_connector_secrets(t)["token"] for t in tokens) == ["t0", "t1", "t2"]
    assert mailer.saved_smtp(mail_dir).password == "mail-pass"
    keys(NEW, OLD)

    entry = db.scalar(select(AuditLog).where(AuditLog.action == "connector_keys.rotated"))
    assert entry is not None and entry.actor_user_id == user.id
    text = str(entry.payload)
    for secret in ("t0", "JBSWY3DP", "mail-pass", NEW, OLD):
        assert secret not in text

    # A second run has nothing left to do.
    monkeypatch.setattr(settings, "connector_secrets_key", OLD)
    again = connector_key_rotation.rotate_connector_keys(db, data_dir=mail_dir)
    assert again.rewrapped == 0 and again.current == 5
