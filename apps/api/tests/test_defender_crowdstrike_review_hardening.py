"""HK-00.03.76 security review: what a request, a race or a vendor's partial answer can no longer do.

- Defender response actions: who may approve is fixed when the action is asked for; the request's parameters are
  sealed then and checked at approval; one approval claims the request before Defender is called; one open request
  per connector, device and action (a partial unique index).
- The general connector create and update refuse the settings that have their own audited routes.
- CrowdStrike custom IOCs: changes and renewals are updated in place by id (nothing deleted first); a removal leaves
  the ledger only once Falcon confirms the id; an answer with "errors" is never read as a success.
- Indicators and IOCs: a wide domain is refused with every host below it, and an AI app found only by discovery is
  never pushed without an administrator's approval.
"""

from __future__ import annotations

from typing import Any

import pytest
from sqlalchemy import select, update
from sqlalchemy.exc import IntegrityError

from test_connector_vendor_e2e import env  # noqa: F401 - the fixture is used by name
from test_defender_response_cloud_apps_crowdstrike import MACHINE_A, NOW, FakeFalcon, FakeMDE, _connector, _defender, _request

from app.db.models.app_protection import TenantAppProtectionPolicy
from app.db.models.connector_push import ConnectorPushItem, DefenderResponseAction
from app.db.models.shadow_ai import ShadowAIEntity, ShadowAISignal
from app.services import crowdstrike_service as cs
from app.services import defender_indicator_service as dis
from app.services import defender_response_service as drs


@pytest.fixture
def mde(monkeypatch) -> FakeMDE:
    fake = FakeMDE()
    monkeypatch.setattr(drs, "_client", lambda connector, secrets, policy: fake)
    return fake


def _approve(env: dict, connector_id: str, action_id: str):
    return env["client"].post(f"/monitoring/connectors/{connector_id}/defender/response/actions/{action_id}/approve", headers=env["headers"])


# ── Defender response actions ────────────────────────────────────────────────────────────────────────────────────


def test_self_approval_is_fixed_when_the_action_is_asked_for(env, mde) -> None:
    connector_id = _defender(env, allow_self_approval=True)
    action = _request(env, connector_id, action="antivirus_scan", device_id=MACHINE_A).json()
    assert action["allow_self_approval"] is True
    # Turning it off afterwards applies to that request too? No: a request keeps the rule it was asked under, and a
    # new request made while it is off needs another administrator.
    env["client"].put(f"/monitoring/connectors/{connector_id}/defender/response/settings", headers=env["headers"], json={"allow_self_approval": False})
    other = _request(env, connector_id, action="isolate", device_id=MACHINE_A).json()
    assert other["allow_self_approval"] is False
    assert _approve(env, connector_id, other["id"]).status_code == 403
    assert _approve(env, connector_id, action["id"]).status_code == 200
    assert [path for path, _ in mde.posts] == [f"/api/machines/{MACHINE_A}/runAntiVirusScan"]


def test_a_request_changed_after_it_was_asked_for_is_not_run(env, mde) -> None:
    connector_id = _defender(env, allow_self_approval=True)
    action = _request(env, connector_id, action="isolate", device_id=MACHINE_A, isolation_type="Selective").json()
    with env["SessionLocal"]() as db:
        db.execute(update(DefenderResponseAction).where(DefenderResponseAction.id == action["id"]).values(params={"isolation_type": "Full"}))
        db.commit()
    refused = _approve(env, connector_id, action["id"])
    assert refused.status_code == 409 and "changed after it was asked for" in refused.json()["detail"]
    assert not mde.posts


def test_one_approval_claims_the_request_before_defender_is_called(env, mde, monkeypatch) -> None:
    connector_id = _defender(env, allow_self_approval=True)
    action = _request(env, connector_id, action="isolate", device_id=MACHINE_A).json()
    seen: list[str] = []

    def post(path: str, body: Any, *, part: str, allow_empty: bool = False) -> Any:
        # While Defender is being called, the request is already saved as taken: a second approval sends nothing.
        with env["SessionLocal"]() as db:
            seen.append(db.get(DefenderResponseAction, action["id"]).state)
        second = _approve(env, connector_id, action["id"])
        seen.append(str(second.status_code))
        mde.posts.append((path, body))
        return {"id": "11111111-2222-3333-4444-555555555555", "status": "Pending"}

    monkeypatch.setattr(mde, "post", post)
    first = _approve(env, connector_id, action["id"])
    assert first.status_code == 200, first.text
    assert seen == ["approving", "409"] and len(mde.posts) == 1


def test_an_approval_that_lost_the_race_sends_nothing(env, mde) -> None:
    connector_id = _defender(env, allow_self_approval=True)
    action = _request(env, connector_id, action="isolate", device_id=MACHINE_A).json()
    with env["SessionLocal"]() as db:
        row = db.get(DefenderResponseAction, action["id"])
        # The row as this approval read it (pending), then claimed by another approval before the update.
        connector = db.get(drs.Connector, connector_id)
        with env["SessionLocal"]() as other:
            other.execute(update(DefenderResponseAction).where(DefenderResponseAction.id == row.id).values(state="approving"))
            other.commit()
        with pytest.raises(drs.ResponseActionError) as refused:
            drs.approve_action(db, connector=connector, action_id=row.id, actor_user_id=row.requested_by, secrets={}, destination_policy=None, client=mde)
    assert refused.value.status == 409 and not mde.posts


def test_only_one_open_request_per_device_and_action(env) -> None:
    connector_id = _defender(env)

    def add(state: str) -> None:
        with env["SessionLocal"]() as db:
            db.add(
                DefenderResponseAction(
                    tenant_id=env["tenant_id"], connector_id=connector_id, machine_id=MACHINE_A, action="isolate", params={}, comment="x",
                    requested_at=NOW, state=state,
                )
            )
            db.commit()

    add("pending_approval")
    add("rejected")
    add("succeeded")
    with pytest.raises(IntegrityError):
        add("approving")


def test_a_failure_while_calling_defender_never_leaves_the_request_taken(env, monkeypatch) -> None:
    fake = FakeMDE(fail=RuntimeError("connection reset"))
    monkeypatch.setattr(drs, "_client", lambda connector, secrets, policy: fake)
    connector_id = _defender(env, allow_self_approval=True)
    action = _request(env, connector_id, action="isolate", device_id=MACHINE_A).json()
    body = _approve(env, connector_id, action["id"]).json()
    assert body["state"] == "failed" and "RuntimeError" in body["error"] and "connection reset" not in body["error"]


# ── Guarded settings ─────────────────────────────────────────────────────────────────────────────────────────────


@pytest.mark.parametrize("key", ["defender_response", "defender_indicators", "defender_cloud_apps", "crowdstrike_iocs"])
def test_the_general_connector_update_refuses_settings_with_their_own_route(env, key) -> None:
    connector_id = _connector(env, "microsoft_defender" if key != "crowdstrike_iocs" else "crowdstrike", {"cloud": "us-1"})
    patched = env["client"].patch(f"/monitoring/connectors/{connector_id}", headers=env["headers"], json={"config": {key: {"enabled": True, "allow_self_approval": True}}})
    assert patched.status_code == 400 and key in patched.json()["detail"] and "/settings" in patched.json()["detail"]
    created = env["client"].post(
        "/monitoring/connectors", headers=env["headers"],
        json={"name": "x", "provider_key": "microsoft_defender", "connector_type": "microsoft_defender", "config": {key: {"enabled": True}}, "secrets": {}},
    )
    assert created.status_code == 400
    with env["SessionLocal"]() as db:
        assert key not in (db.get(drs.Connector, connector_id).config or {})


# ── CrowdStrike ──────────────────────────────────────────────────────────────────────────────────────────────────


def _cs_connector(env: dict, monkeypatch, falcon: FakeFalcon) -> str:
    monkeypatch.setattr(cs, "client_from_connector", lambda connector, secrets, destination_policy: falcon)
    connector_id = _connector(env, "crowdstrike", {"cloud": "us-1", "crowdstrike_iocs": {"enabled": True}})
    with env["SessionLocal"]() as db:
        db.add(TenantAppProtectionPolicy(tenant_id=env["tenant_id"], app_key="chatgpt", access="blocked"))
        db.commit()
    return connector_id


def _cs_sync(env: dict, connector_id: str, approve: bool = True) -> dict:
    plan = None
    if approve:
        plan = env["client"].post(f"/monitoring/connectors/{connector_id}/crowdstrike/iocs/preview", headers=env["headers"]).json()["plan_hash"]
    response = env["client"].post(f"/monitoring/connectors/{connector_id}/crowdstrike/iocs/sync", headers=env["headers"], json={"approved_plan": plan} if plan else {})
    assert response.status_code == 200, response.text
    return response.json()


def _ledger(env: dict, connector_id: str) -> dict[str, ConnectorPushItem]:
    with env["SessionLocal"]() as db:
        return {r.item_value: r for r in db.scalars(select(ConnectorPushItem).where(ConnectorPushItem.connector_id == connector_id)).all()}


def test_a_changed_ioc_is_updated_in_place_and_a_failed_update_keeps_it(env, monkeypatch) -> None:
    falcon = FakeFalcon()
    connector_id = _cs_connector(env, monkeypatch, falcon)
    assert _cs_sync(env, connector_id)["status"] == "success"
    before = _ledger(env, connector_id)
    assert before and all(r.state == "active" and r.action == "detect" for r in before.values())

    # Block becomes "prevent": the same IOCs, updated by their ids, never deleted and created again.
    env["client"].put(f"/monitoring/connectors/{connector_id}/crowdstrike/iocs/settings", headers=env["headers"], json={"block_action": "prevent"})
    falcon.calls.clear()
    falcon.fail_patch = RuntimeError("reset by peer")
    failed = _cs_sync(env, connector_id)
    assert failed["status"] == "failed" and [c[0] for c in falcon.calls] == ["PATCH"]
    kept = _ledger(env, connector_id)
    assert {v: (r.external_id, r.action, r.state) for v, r in kept.items()} == {v: (r.external_id, "detect", "active") for v, r in before.items()}

    falcon.fail_patch = None
    falcon.calls.clear()
    done = _cs_sync(env, connector_id)
    assert done["status"] == "success" and done["counts"]["changed"] == len(before)
    assert [c[0] for c in falcon.calls] == ["PATCH"]
    assert {i["id"] for i in falcon.calls[0][2]["indicators"]} == {r.external_id for r in before.values()}
    after = _ledger(env, connector_id)
    assert {v: (r.external_id, r.action) for v, r in after.items()} == {v: (r.external_id, "prevent") for v, r in before.items()}


def test_a_removal_leaves_the_ledger_only_for_ids_falcon_confirms(env, monkeypatch) -> None:
    falcon = FakeFalcon()
    connector_id = _cs_connector(env, monkeypatch, falcon)
    _cs_sync(env, connector_id)
    ledger = _ledger(env, connector_id)
    assert len(ledger) >= 2
    kept_value, kept_row = sorted(ledger.items())[0]
    falcon.keep = {kept_row.external_id}
    with env["SessionLocal"]() as db:
        db.delete(db.get(TenantAppProtectionPolicy, (env["tenant_id"], "chatgpt")))
        db.commit()
    result = _cs_sync(env, connector_id, approve=False)
    assert result["status"] == "partial" and result["counts"]["removed"] == len(ledger) - 1 and result["counts"]["failed"] == 1
    left = _ledger(env, connector_id)
    assert set(left) == {kept_value} and left[kept_value].external_id == kept_row.external_id and left[kept_value].state == "failed"
    # The next sync asks Falcon again for the one it kept.
    falcon.keep = set()
    falcon.calls.clear()
    assert _cs_sync(env, connector_id, approve=False)["counts"]["removed"] == 1 and kept_row.external_id in falcon.calls[0][1]
    assert _ledger(env, connector_id) == {}


def test_falcon_errors_are_never_read_as_success() -> None:
    class Http:
        def __init__(self, answers: list[tuple[int, dict]]) -> None:
            self.answers = answers

        def request(self, method: str, url: str, **kwargs: Any) -> Any:
            status, body = self.answers.pop(0)

            class R:
                status_code = status

                @staticmethod
                def json() -> dict:
                    return body

            return R()

        def close(self) -> None:
            pass

    token = (200, {"access_token": "t"})
    # 200 with an error and no resources: every IOC of the batch is a failure, with Falcon's words.
    client = cs.FalconClient(base_url="https://api.crowdstrike.com", client_id="i", client_secret="s", destination_policy=None, http=Http([token, (200, {"resources": [], "errors": [{"code": 400, "message": "Duplicate type: 'domain' and value"}]})]))
    wanted = cs.Wanted("chatgpt.com", "Block", "detect", "chatgpt", "ChatGPT", "blocked_app")
    results = cs._create(client, [wanted], NOW)
    assert results["chatgpt.com"]["failed"] and "Duplicate" in results["chatgpt.com"]["reason"]
    # A partial DELETE (207/500 with some resources): only the listed ids are confirmed.
    client = cs.FalconClient(base_url="https://api.crowdstrike.com", client_id="i", client_secret="s", destination_policy=None, http=Http([token, (500, {"resources": ["a"], "errors": [{"code": 500, "message": "Failed to delete b"}]})]))
    confirmed, said = cs._delete_ids(client, ["a", "b"])
    assert confirmed == {"a"} and "Failed to delete b" in said


def test_concurrent_crowdstrike_syncs_of_one_connector_run_one_at_a_time(monkeypatch) -> None:
    import threading
    import time

    active: list[int] = []
    peak: list[int] = []

    def fake_sync(db: Any, *, connector: Any, **kwargs: Any) -> dict:
        active.append(1)
        peak.append(len(active))
        time.sleep(0.05)
        active.pop()
        return {"status": "success"}

    class Db:
        def execute(self, *args: Any, **kwargs: Any) -> None:
            return None

    class C:
        id = "conn-1"
        tenant_id = "t-1"

    monkeypatch.setattr(cs, "_sync", fake_sync)
    threads = [threading.Thread(target=cs.sync, args=(Db(),), kwargs={"connector": C()}) for _ in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert max(peak) == 1 and len(peak) == 4


# ── Wide domains and discovery ───────────────────────────────────────────────────────────────────────────────────


def test_a_wide_domain_is_refused_with_every_host_below_it() -> None:
    for host in ("login.microsoftonline.com", "mail.google.com", "x.y.office.com", "falcon.crowdstrike.com", "acme.okta.com", "foo.sharepoint.com"):
        assert dis._indicator_for(host) is None, host
        assert dis.too_broad(host), host
    # Exactly a site Hawk AI knows as an AI app on a wide domain is still sent.
    assert dis._indicator_for("gemini.google.com") == ("DomainName", "gemini.google.com")
    assert dis._indicator_for("copilot.microsoft.com") == ("DomainName", "copilot.microsoft.com")
    assert dis._indicator_for("evil.gemini.google.com") is None
    # The tenant's own domains.
    assert dis._indicator_for("ai.contoso.com", frozenset({"contoso.com"})) is None
    assert dis._indicator_for("app.jasper.ai", frozenset({"contoso.com"})) == ("DomainName", "app.jasper.ai")


def test_an_ai_app_found_only_by_discovery_always_waits_for_approval(env, monkeypatch) -> None:
    falcon = FakeFalcon()
    connector_id = _cs_connector(env, monkeypatch, falcon)
    assert _cs_sync(env, connector_id)["status"] == "success"  # the first sync, approved
    with env["SessionLocal"]() as db:
        entity = ShadowAIEntity(tenant_id=env["tenant_id"], canonical_name="Jasper", approved_status="unapproved")
        db.add(entity)
        db.flush()
        db.add(ShadowAISignal(tenant_id=env["tenant_id"], shadow_ai_entity_id=entity.id, source_surface="browser", source_event_id="e-jasper", domain="app.jasper.ai"))
        db.commit()
    falcon.calls.clear()
    waiting = _cs_sync(env, connector_id, approve=False)  # 1 change, far under the threshold of 25
    assert waiting["status"] == "needs_preview" and not falcon.calls
    preview = env["client"].post(f"/monitoring/connectors/{connector_id}/crowdstrike/iocs/preview", headers=env["headers"]).json()
    assert preview["needs_approval"] is True and [r["value"] for r in preview["add"]] == ["app.jasper.ai"]
    assert _cs_sync(env, connector_id)["counts"]["added"] == 1
