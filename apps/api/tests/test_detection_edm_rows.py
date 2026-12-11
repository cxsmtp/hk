"""Exact data match by record (app/services/detection/edm_rows.py, /detection/edm/datasets): import a CSV of records,
keep keyed digests only, match a prompt or a file when enough fields of one record appear together, admins only, every
import and delete in the audit log. Synthetic records only."""

from __future__ import annotations

import json
from types import SimpleNamespace

from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session
from sqlalchemy.pool import StaticPool

from app.api.routers.detection import router
from app.core.tenant import require_tenant
from app.db.models import *  # noqa: F401,F403 - every table for create_all
from app.db.models.audit import AuditLog
from app.db.models.detection import EdmDataset, EdmFingerprint
from app.db.session import Base, get_db
from app.services import sensitive_data_detection_service as sdd
from app.services.detection import edm_rows
from app.services.detection import profile as profile_module
from app.services.detection.dlp_engine import scan
from app.services.detection.profile import load_profile

CSV = (
    "customer_id,full_name,email,phone,notes\n"
    "CUST-0001234,Layla Haddad,layla.haddad@example.test,+971 50 000 1234,vip\n"
    "CUST-0005678,Omar Rahman,omar.rahman@example.test,+971 50 000 5678,\n"
    "CUST-0009012,Priya Nair,priya.nair@example.test,+91 90000 09012,new\n"
)


def _env(role: str = "owner"):
    engine = create_engine("sqlite+pysqlite:///:memory:", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(engine)
    db = Session(engine, autoflush=False, expire_on_commit=False)
    app = FastAPI()
    app.include_router(router)
    ctx = {"value": SimpleNamespace(tenant=SimpleNamespace(id="tenant-a"), user=SimpleNamespace(id="u1", email="owner@example.test"), role=role)}
    app.dependency_overrides[get_db] = lambda: db
    app.dependency_overrides[require_tenant] = lambda: ctx["value"]
    profile_module.invalidate()
    edm_rows.drop_index()
    return TestClient(app), db, ctx


def _import(client, **overrides):
    body = {"name": "Customers", "csv": CSV, "columns": ["customer_id", "full_name", "email", "phone"], "min_fields": 2, **overrides}
    return client.post("/detection/edm/datasets", json=body)


def test_import_keeps_keyed_digests_only_and_lists_counts() -> None:
    client, db, _ = _env()
    created = _import(client)
    assert created.status_code == 201, created.text
    body = created.json()
    assert body["rows"] == 3 and body["cells"] == 12 and body["min_fields"] == 2
    assert body["columns"] == ["customer_id", "full_name", "email", "phone"]
    stored = db.scalars(select(EdmFingerprint)).all()
    assert len(stored) == 12 and all(len(row.digest) == 32 for row in stored)
    everything = json.dumps([[r.digest, r.row_index, r.column_index] for r in stored]) + json.dumps(body)
    everything += json.dumps([row.payload for row in db.scalars(select(AuditLog)).all()])
    for value in ("Layla", "layla", "CUST-0001234", "cust0001234", "layla.haddad", "000 1234"):
        assert value not in everything
    listed = client.get("/detection/edm/datasets").json()
    assert [d["name"] for d in listed["datasets"]] == ["Customers"] and listed["limits"]["columns"] == edm_rows.MAX_COLUMNS


def test_digests_need_the_server_secret_as_well_as_the_tenant_salt() -> None:
    assert edm_rows.tenant_key("ab" * 32, "secret-one") != edm_rows.tenant_key("ab" * 32, "secret-two")
    assert edm_rows.tenant_key("ab" * 32, "secret-one") != edm_rows.tenant_key("cd" * 32, "secret-one")


def test_a_record_matches_when_two_of_its_fields_appear_together() -> None:
    client, db, _ = _env()
    assert _import(client).status_code == 201
    profile = load_profile(db, "tenant-a")
    assert profile.edm_index is not None and profile.edm_index.size == 12

    two_fields = scan("Please update Layla Haddad, account CUST-0001234, before Friday.", profile=profile)
    hit = next(h for h in two_fields.edm_matches if h.get("kind") == "records")
    assert hit["matches"] == 1 and hit["fields"] == ["customer_id", "full_name"]
    assert f"edm:{hit['set_id']}" in two_fields.categories

    # One field alone is not a match under the 2-field rule; fields of two different records are not either.
    assert not scan("Layla Haddad joined the call.", profile=profile).edm_matches
    assert not scan("Layla Haddad and CUST-0005678 are unrelated.", profile=profile).edm_matches

    # Written differently: case, separators, a phone number without "+".
    loose = scan("omar.rahman@EXAMPLE.test / 971 50 000 5678", profile=profile)
    assert loose.edm_matches and loose.edm_matches[0]["fields"] == ["email", "phone"]


def test_min_fields_one_and_files_and_the_sensitive_data_check() -> None:
    client, db, _ = _env()
    assert _import(client, name="Customer IDs", columns=["customer_id"], min_fields=1).status_code == 201
    profile = load_profile(db, "tenant-a")
    result = sdd.detect_sensitive_data(
        text_inputs=["summarise this"],
        file_meta=[{"name": "export.csv", "mime_type": "text/csv", "bytes": "id\nCUST-0009012\n"}],
        profile=profile,
    )
    assert result["contains_sensitive"]
    assert any(row["entity_type"] == "exact_data_match" for row in result["entities"])
    assert any(name.startswith("edm:") for name in result["sensitive_categories"])


def test_validation_limits_and_delete() -> None:
    client, db, _ = _env()
    assert _import(client, columns=["nope"]).status_code == 400
    assert _import(client, columns=["email", "EMAIL"]).status_code == 400
    assert _import(client, min_fields=5).status_code == 400
    assert _import(client, min_fields=0).status_code == 400
    assert _import(client, csv="").status_code == 400
    assert _import(client, name=" ").status_code == 400
    assert _import(client, csv="customer_id,full_name\n").status_code == 400
    created = _import(client).json()
    profile = load_profile(db, "tenant-a")
    assert scan("Layla Haddad CUST-0001234", profile=profile).edm_matches

    deleted = client.delete(f"/detection/edm/datasets/{created['id']}")
    assert deleted.status_code == 200 and deleted.json() == {"deleted": created["id"]}
    assert client.delete(f"/detection/edm/datasets/{created['id']}").status_code == 404
    assert db.scalars(select(EdmFingerprint)).all() == [] and db.scalars(select(EdmDataset)).all() == []
    profile = load_profile(db, "tenant-a")
    assert profile.edm_index is None
    assert not scan("Layla Haddad CUST-0001234", profile=profile).edm_matches
    actions = [row.action for row in db.scalars(select(AuditLog).order_by(AuditLog.created_at)).all()]
    assert actions == ["settings.detection.edm_imported", "settings.detection.edm_deleted"]


def test_another_tenants_dataset_is_neither_listed_matched_nor_deleted() -> None:
    client, db, ctx = _env()
    created = _import(client).json()
    ctx["value"] = SimpleNamespace(tenant=SimpleNamespace(id="tenant-b"), user=SimpleNamespace(id="u2", email="b@example.test"), role="owner")
    assert client.get("/detection/edm/datasets").json()["datasets"] == []
    assert client.delete(f"/detection/edm/datasets/{created['id']}").status_code == 404
    assert not scan("Layla Haddad CUST-0001234", profile=load_profile(db, "tenant-b")).edm_matches


def test_only_admins_import_or_delete() -> None:
    client, _db, ctx = _env(role="operator")
    assert client.get("/detection/edm/datasets").status_code == 200
    assert _import(client).status_code == 403
    assert client.delete("/detection/edm/datasets/x").status_code == 403
    ctx["value"] = SimpleNamespace(tenant=SimpleNamespace(id="tenant-a"), user=SimpleNamespace(id="u3", email="v@example.test"), role="viewer")
    assert _import(client).status_code == 403


def test_exact_data_match_switched_off_skips_records() -> None:
    client, db, _ = _env()
    assert _import(client).status_code == 201
    client.put("/detection/settings", json={"dlp": {"categories": {"exact_data_match": False}}})
    profile = load_profile(db, "tenant-a")
    assert not scan("Layla Haddad CUST-0001234", profile=profile).edm_matches


def test_an_import_may_send_more_than_the_usual_request_limit(monkeypatch) -> None:
    from app import main

    monkeypatch.setattr(main.settings, "max_request_body_bytes", 8)
    client = TestClient(main.app)
    body = {"content": b"x" * 64, "headers": {"content-type": "application/json"}}
    assert client.post("/auth/login", **body).status_code == 413
    # Past the size check (then refused for want of a session, not for its size).
    assert client.post("/detection/edm/datasets", **body).status_code != 413
    assert edm_rows.MAX_UPLOAD_BYTES > edm_rows.MAX_CSV_CHARS
