"""HK-00.03.76: Defender response actions, Defender for Cloud Apps discovery and tag decisions, CrowdStrike parity.

Vendor calls are answered by small fakes that keep what Hawk AI asked for, shaped as the vendors document: Defender
for Endpoint machine actions (POST /api/machines/{id}/isolate ... answer a machineAction {id, status}; GET
/api/machineactions/{id}), Microsoft Graph cloudAppDiscovery (uploadedStreams, aggregatedAppsDetails), CrowdStrike
custom IOCs (POST/DELETE /iocs/entities/indicators/v1, resources with id and value).
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any

import pytest
from sqlalchemy import select

from test_connector_vendor_e2e import env  # noqa: F401 - the fixture is used by name

from app.db.models.activity_audit import DeploymentEndpoint
from app.db.models.app_protection import TenantAppProtectionPolicy
from app.db.models.audit import AuditLog
from app.db.models.connector_push import ConnectorPushItem, DefenderResponseAction
from app.db.models.evidence import EvidenceNode
from app.db.models.finding import Finding
from app.db.models.monitoring import Connector, ConnectorItem
from app.services import crowdstrike_service as cs
from app.services import defender_cloud_apps_service as mdca
from app.services import defender_response_service as drs

MACHINE_A = "a" * 39 + "1"
MACHINE_B = "b" * 39 + "2"
ACTION_ID = "11111111-2222-3333-4444-555555555555"
NOW = datetime(2026, 12, 20, 12, 0, tzinfo=timezone.utc)


def _connector(env: dict, provider: str, config: dict | None = None, tenant_id: str | None = None) -> str:
    with env["SessionLocal"]() as db:
        row = Connector(tenant_id=tenant_id or env["tenant_id"], name=provider, connector_type=provider, provider_key=provider, config=config or {}, metadata_json={})
        db.add(row)
        db.commit()
        return row.id


def _item(env: dict, connector_id: str, item_type: str, external_id: str, title: str, details: dict, tenant_id: str | None = None) -> None:
    now = datetime.now(timezone.utc)
    with env["SessionLocal"]() as db:
        db.add(
            ConnectorItem(
                tenant_id=tenant_id or env["tenant_id"], connector_id=connector_id, provider_key="", item_type=item_type, external_id=external_id,
                title=title, details=details, first_seen_at=now, last_seen_at=now,
            )
        )
        db.commit()


def _device(env: dict, connector_id: str, machine_id: str, name: str) -> None:
    _item(env, connector_id, "device", machine_id, name, {"id": machine_id, "computerDnsName": name, "osPlatform": "Windows11", "lastSeen": "2026-12-19T10:00:00Z"})


class FakeMDE:
    def __init__(self, status: str = "Pending", fail: Exception | None = None) -> None:
        self.posts: list[tuple[str, Any]] = []
        self.gets: list[str] = []
        self.status = status
        self.fail = fail

    def post(self, path: str, body: Any, *, part: str, allow_empty: bool = False) -> Any:
        if self.fail:
            raise self.fail
        self.posts.append((path, body))
        return {"id": ACTION_ID, "status": self.status, "type": "Isolate"}

    def get(self, path: str, *, part: str) -> Any:
        self.gets.append(path)
        return {"id": ACTION_ID, "status": self.status}

    def close(self) -> None:
        pass


@pytest.fixture
def mde(monkeypatch) -> FakeMDE:
    fake = FakeMDE()
    monkeypatch.setattr(drs, "_client", lambda connector, secrets, policy: fake)
    return fake


def _defender(env: dict, **response: Any) -> str:
    config = {"defender_response": {"enabled": True, **response}} if response is not None else {}
    connector_id = _connector(env, "microsoft_defender", config)
    _device(env, connector_id, MACHINE_A, "LAPTOP-7.contoso.com")
    _device(env, connector_id, MACHINE_B, "desk-2.contoso.com")
    return connector_id


def _request(env: dict, connector_id: str, **body: Any):
    return env["client"].post(f"/monitoring/connectors/{connector_id}/defender/response/actions", headers=env["headers"], json={"comment": "Unapproved AI agent", **body})


# ── Response actions ─────────────────────────────────────────────────────────────────────────────────────────────


def test_response_actions_are_off_by_default_and_list_their_permissions(env) -> None:
    connector_id = _connector(env, "microsoft_defender")
    view = env["client"].get(f"/monitoring/connectors/{connector_id}/defender/response", headers=env["headers"]).json()
    assert view["settings"] == {"enabled": False, "allow_self_approval": False, "allowed_actions": list(drs.ACTIONS)}
    assert view["permissions"] == ["Machine.CollectForensics", "Machine.Isolate", "Machine.RestrictExecution", "Machine.Scan"]
    refused = _request(env, connector_id, action="isolate", device_id=MACHINE_A)
    assert refused.status_code == 409 and "off" in refused.json()["detail"]


def test_an_action_waits_for_a_second_administrator_then_runs_through_the_seam(env, mde, monkeypatch) -> None:
    seams: list[str] = []
    from app.services.action_integrity import execution_authority

    real = execution_authority.invoke_final_seam
    monkeypatch.setattr(execution_authority, "invoke_final_seam", lambda db, *, seam_ref, executor: seams.append(seam_ref) or real(db, seam_ref=seam_ref, executor=executor))
    connector_id = _defender(env)
    created = _request(env, connector_id, action="isolate", device_id=MACHINE_A.upper(), isolation_type="Selective")
    assert created.status_code == 201, created.text
    action = created.json()
    assert action["state"] == "pending_approval" and action["machine_id"] == MACHINE_A and action["device_name"] == "LAPTOP-7.contoso.com"
    assert not mde.posts  # nothing is sent before the approval

    # The requester cannot approve it alone.
    same = env["client"].post(f"/monitoring/connectors/{connector_id}/defender/response/actions/{action['id']}/approve", headers=env["headers"])
    assert same.status_code == 403 and "Another administrator" in same.json()["detail"]
    assert not mde.posts

    # Turning self-approval on afterwards does not open the request made while it was off (fixed at request time).
    env["client"].put(f"/monitoring/connectors/{connector_id}/defender/response/settings", headers=env["headers"], json={"allow_self_approval": True})
    still = env["client"].post(f"/monitoring/connectors/{connector_id}/defender/response/actions/{action['id']}/approve", headers=env["headers"])
    assert still.status_code == 403 and "was off when it was asked for" in still.json()["detail"]
    assert not mde.posts
    rejected = env["client"].post(f"/monitoring/connectors/{connector_id}/defender/response/actions/{action['id']}/reject", headers=env["headers"], json={"reason": "ask again"})
    assert rejected.status_code == 200 and rejected.json()["state"] == "rejected"

    # A request made with self-approval allowed (one-person tenants): the requester's approval runs it.
    created = _request(env, connector_id, action="isolate", device_id=MACHINE_A, isolation_type="Selective")
    assert created.status_code == 201, created.text
    action = created.json()
    assert action["allow_self_approval"] is True
    approved = env["client"].post(f"/monitoring/connectors/{connector_id}/defender/response/actions/{action['id']}/approve", headers=env["headers"])
    assert approved.status_code == 200, approved.text
    body = approved.json()
    assert body["state"] == "submitted" and body["mde_action_id"] == ACTION_ID and body["reverse"] == "release_isolation"
    assert mde.posts == [(f"/api/machines/{MACHINE_A}/isolate", {"Comment": "Hawk AI: Unapproved AI agent", "IsolationType": "Selective"})]
    assert seams == ["defender.machine_action"]

    # Status polling, by Hawk AI's own stored id.
    mde.status = "Succeeded"
    polled = env["client"].post(f"/monitoring/connectors/{connector_id}/defender/response/actions/{action['id']}/refresh", headers=env["headers"]).json()
    assert polled["state"] == "succeeded" and mde.gets == [f"/api/machineactions/{ACTION_ID}"]

    with env["SessionLocal"]() as db:
        audits = [a.action for a in db.scalars(select(AuditLog).where(AuditLog.resource_id == action["id"])).all()]
        assert audits == ["defender.response.requested", "defender.response.approved", "defender.response.succeeded"]
        nodes = [n.signal_type for n in db.scalars(select(EvidenceNode).where(EvidenceNode.node_type == "defender_response_action")).all() if n.payload.get("action_id") == action["id"]]
        assert sorted(nodes) == sorted(["connector.microsoft_defender.response.requested", "connector.microsoft_defender.response.approved", "connector.microsoft_defender.response.succeeded"])


def test_a_second_administrator_can_approve(env, mde) -> None:
    connector_id = _defender(env)
    with env["SessionLocal"]() as db:
        row = DefenderResponseAction(
            tenant_id=env["tenant_id"], connector_id=connector_id, machine_id=MACHINE_B, device_name="desk-2", action="antivirus_scan",
            params={"scan_type": "Full"}, comment="Scan it", requested_by="someone-else", requested_at=NOW, state="pending_approval",
        )
        row.parameter_hash = drs.parameter_hash(row)
        db.add(row)
        db.commit()
        action_id = row.id
    approved = env["client"].post(f"/monitoring/connectors/{connector_id}/defender/response/actions/{action_id}/approve", headers=env["headers"])
    assert approved.status_code == 200, approved.text
    assert mde.posts == [(f"/api/machines/{MACHINE_B}/runAntiVirusScan", {"Comment": "Hawk AI: Scan it", "ScanType": "Full"})]


def test_the_device_comes_only_from_hawk_ais_own_records(env, mde) -> None:
    connector_id = _defender(env, allow_self_approval=True)
    # Not a device of this connector, or not an id at all: refused before anything is stored.
    assert _request(env, connector_id, action="antivirus_scan", device_id="c" * 40).status_code == 404
    assert _request(env, connector_id, action="antivirus_scan", device_id="../../api/indicators").status_code == 422
    assert _request(env, connector_id, action="antivirus_scan", device_id=MACHINE_A, scan_type="Deep").status_code == 422
    assert _request(env, connector_id, action="wipe", device_id=MACHINE_A).status_code == 400
    # Another tenant's device with the same id is not found.
    other_connector = _connector(env, "microsoft_defender", {"defender_response": {"enabled": True}})
    other = env["client"].post(f"/monitoring/connectors/{other_connector}/defender/response/actions", headers=env["headers"], json={"action": "isolate", "device_id": MACHINE_A, "comment": "x" * 5})
    assert other.status_code == 404
    with env["SessionLocal"]() as db:
        assert db.scalars(select(DefenderResponseAction)).all() == []


ENTRA_A = "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0"


def _finding(env: dict, machine_id: str, key: str = "f1") -> str:
    with env["SessionLocal"]() as db:
        finding = Finding(tenant_id=env["tenant_id"], source_surface="endpoint", ai_tool="ollama", severity="high", finding_type="local_llm", risk_category="shadow_ai", dedupe_key=key, machine_id=machine_id)
        db.add(finding)
        db.commit()
        return finding.finding_id


def test_a_finding_never_picks_a_device_by_the_host_name_it_reports(env, mde) -> None:
    connector_id = _defender(env, allow_self_approval=True)
    # A device can call itself anything: "laptop-7" (or the CEO's laptop's name) does not choose the Defender device.
    for reported in ("laptop-7", "LAPTOP-7.contoso.com"):
        refused = _request(env, connector_id, action="isolate", finding_id=_finding(env, reported, key=reported))
        assert refused.status_code == 409, refused.text
        assert "name the Defender device" in refused.json()["detail"]
    # The full DNS name is offered as a hint only, never chosen.
    assert "LAPTOP-7.contoso.com" in refused.json()["detail"]
    with env["SessionLocal"]() as db:
        assert db.scalars(select(DefenderResponseAction)).all() == []


def test_a_finding_names_its_device_by_the_enrolled_entra_device_id(env, mde) -> None:
    connector_id = _connector(env, "microsoft_defender", {"defender_response": {"enabled": True, "allow_self_approval": True}})
    _item(env, connector_id, "device", MACHINE_A, "laptop-7.contoso.com", {"id": MACHINE_A, "computerDnsName": "laptop-7.contoso.com", "aadDeviceId": ENTRA_A})
    # Another Defender device that claims the same host name does not matter: the Entra device id decides.
    _item(env, connector_id, "device", MACHINE_B, "laptop-7", {"id": MACHINE_B, "computerDnsName": "laptop-7", "aadDeviceId": "9" * 8 + "-1111-2222-3333-" + "4" * 12})
    with env["SessionLocal"]() as db:
        db.add(DeploymentEndpoint(endpoint_id="ep-agent-1", tenant_id=env["tenant_id"], hostname="laptop-7", metadata_json={"entra_device_id": "{" + ENTRA_A.upper() + "}"}))
        db.add(DeploymentEndpoint(endpoint_id="ep-revoked", tenant_id=env["tenant_id"], hostname="laptop-7", status="revoked", metadata_json={"entra_device_id": ENTRA_A}))
        db.commit()
    finding_id = _finding(env, "ep-agent-1")
    created = _request(env, connector_id, action="restrict_app_execution", finding_id=finding_id)
    assert created.status_code == 201, created.text
    assert created.json()["machine_id"] == MACHINE_A and created.json()["finding_id"] == finding_id
    # The same action on the same device while one waits is refused.
    assert _request(env, connector_id, action="restrict_app_execution", finding_id=finding_id).status_code == 409
    # Naming both, or neither, is refused.
    assert _request(env, connector_id, action="antivirus_scan", finding_id=finding_id, device_id=MACHINE_B).status_code == 400
    # A revoked enrolment is not a binding.
    assert _request(env, connector_id, action="antivirus_scan", finding_id=_finding(env, "ep-revoked", key="f2")).status_code == 409


def test_a_missing_permission_is_named_and_the_action_fails(env, monkeypatch) -> None:
    from app.services.defender_endpoint_service import DefenderEndpointError

    fake = FakeMDE(fail=DefenderEndpointError("machineactions: Missing Machine.Isolate", status=403, permission_missing=True))
    monkeypatch.setattr(drs, "_client", lambda connector, secrets, policy: fake)
    connector_id = _defender(env, allow_self_approval=True)
    action = _request(env, connector_id, action="collect_investigation_package", device_id=MACHINE_A).json()
    approved = env["client"].post(f"/monitoring/connectors/{connector_id}/defender/response/actions/{action['id']}/approve", headers=env["headers"]).json()
    assert approved["state"] == "failed" and "Missing Machine.CollectForensics" in approved["error"]


def test_rejecting_and_settings_checks(env, mde) -> None:
    connector_id = _defender(env, allowed_actions=["antivirus_scan"])
    assert _request(env, connector_id, action="isolate", device_id=MACHINE_A).status_code == 403
    action = _request(env, connector_id, action="antivirus_scan", device_id=MACHINE_A).json()
    rejected = env["client"].post(f"/monitoring/connectors/{connector_id}/defender/response/actions/{action['id']}/reject", headers=env["headers"], json={"reason": "not needed"})
    assert rejected.status_code == 200 and rejected.json()["state"] == "rejected"
    bad = env["client"].put(f"/monitoring/connectors/{connector_id}/defender/response/settings", headers=env["headers"], json={"allowed_actions": ["wipe"]})
    assert bad.status_code == 400
    assert not mde.posts


def test_the_seam_is_a_closed_production_seam() -> None:
    from app.services.action_integrity.execution_authority import _PRE_SEAM_FALLBACKS

    assert drs.SEAM_REF in _PRE_SEAM_FALLBACKS


# ── Defender for Cloud Apps ──────────────────────────────────────────────────────────────────────────────────────


class FakeGraph:
    def __init__(self, streams: list[dict], apps: dict[str, list[dict]]) -> None:
        self.streams = streams
        self.apps = apps
        self.paths: list[str] = []
        self.last_truncated = False
        self.last_note = ""

    def paged(self, path: str, *, part: str, max_records: int, max_pages: int = 50) -> list[dict]:
        self.paths.append(path)
        if path == mdca.STREAMS_PATH:
            return self.streams
        stream = path.split("/uploadedStreams/", 1)[1].split("/", 1)[0]
        return self.apps.get(stream, [])

    def close(self) -> None:
        pass


def _app(app_id: str, name: str, category: str, domains: list[str], users: int, tags: list[str] | None = None) -> dict:
    return {"id": app_id, "displayName": name, "category": category, "riskScore": 6, "userCount": users, "transactionCount": 10, "uploadNetworkTrafficInBytes": 100, "firstSeenDateTime": "2026-12-01T00:00:00Z", "lastSeenDateTime": "2026-12-19T00:00:00Z", "domains": domains, **({"tags": tags} if tags is not None else {})}


def test_cloud_discovery_ai_apps_become_items_and_tag_decisions(env, monkeypatch) -> None:
    connector_id = _connector(env, "microsoft_defender", {"defender_cloud_apps": {"enabled": True}})
    graph = FakeGraph(
        [{"id": "stream-1", "displayName": "MDE continuous"}, {"id": "stream-2", "displayName": "Firewall"}],
        {
            "stream-1": [_app("11161", "ChatGPT", "Generative AI", ["chat.openai.com", "chatgpt.com"], 40), _app("100", "Dropbox", "Cloud storage", ["dropbox.com"], 90)],
            "stream-2": [_app("11161", "ChatGPT", "Generative AI", ["chatgpt.com"], 5), _app("2002", "Some Writer", "generativeAi", ["writer.example"], 3)],
        },
    )
    monkeypatch.setattr(mdca, "graph_client", lambda config, secrets, destination_policy: graph)
    with env["SessionLocal"]() as db:
        db.add(TenantAppProtectionPolicy(tenant_id=env["tenant_id"], app_key="chatgpt", access="blocked"))
        db.commit()
    refreshed = env["client"].post(f"/monitoring/connectors/{connector_id}/defender/cloud-apps/refresh", headers=env["headers"]).json()
    assert refreshed["status"] == "success" and refreshed["apps"] == 2
    assert graph.paths[1] == f"{mdca.STREAMS_PATH}/stream-1/aggregatedAppsDetails(period=duration'P30D')"

    view = env["client"].get(f"/monitoring/connectors/{connector_id}/defender/cloud-apps", headers=env["headers"]).json()
    by_name = {a["name"]: a for a in view["apps"]}
    assert set(by_name) == {"ChatGPT", "Some Writer"}  # Dropbox is not an AI app
    assert by_name["ChatGPT"]["users"] == 45 and by_name["ChatGPT"]["decision"] == "blocked" and by_name["ChatGPT"]["tag"] == "Unsanctioned"
    assert by_name["Some Writer"]["tag"] == "" and view["counts"]["unsanctioned"] == 1
    assert "no API" in view["tagging"]
    csv_text = env["client"].get(f"/monitoring/connectors/{connector_id}/defender/cloud-apps?format=csv", headers=env["headers"]).text
    assert "Unsanctioned" in csv_text.splitlines()[1]

    # Preview, then approve the exact plan: the ledger says "to apply" until Cloud Discovery reports the tag.
    preview = env["client"].post(f"/monitoring/connectors/{connector_id}/defender/cloud-apps/tags/preview", headers=env["headers"]).json()
    assert preview["counts"]["add"] == 1
    stale = env["client"].post(f"/monitoring/connectors/{connector_id}/defender/cloud-apps/tags/approve", headers=env["headers"], json={"plan_hash": "0" * 32})
    assert stale.status_code == 409
    approved = env["client"].post(f"/monitoring/connectors/{connector_id}/defender/cloud-apps/tags/approve", headers=env["headers"], json={"plan_hash": preview["plan_hash"]})
    assert approved.status_code == 200, approved.text
    ledger = env["client"].get(f"/monitoring/connectors/{connector_id}/defender/cloud-apps", headers=env["headers"]).json()["ledger"]
    assert ledger == [{**ledger[0], "app_id": "11161", "tag": "Unsanctioned", "state": "to_apply"}]

    graph.apps["stream-1"][0]["tags"] = ["Unsanctioned"]
    env["client"].post(f"/monitoring/connectors/{connector_id}/defender/cloud-apps/refresh", headers=env["headers"])
    ledger = env["client"].get(f"/monitoring/connectors/{connector_id}/defender/cloud-apps", headers=env["headers"]).json()["ledger"]
    assert ledger[0]["state"] == "applied"

    # The decision lifted: the tag shows as one to remove; approving removes the ledger row.
    with env["SessionLocal"]() as db:
        db.delete(db.get(TenantAppProtectionPolicy, (env["tenant_id"], "chatgpt")))
        db.commit()
    preview = env["client"].post(f"/monitoring/connectors/{connector_id}/defender/cloud-apps/tags/preview", headers=env["headers"]).json()
    assert preview["counts"]["remove"] == 1
    env["client"].post(f"/monitoring/connectors/{connector_id}/defender/cloud-apps/tags/approve", headers=env["headers"], json={"plan_hash": preview["plan_hash"]})
    with env["SessionLocal"]() as db:
        assert db.scalars(select(ConnectorPushItem).where(ConnectorPushItem.kind == "mdca_tag")).all() == []


def test_cloud_apps_refresh_is_off_by_default_and_ids_are_safe_path_segments(env) -> None:
    connector_id = _connector(env, "microsoft_defender")
    assert env["client"].post(f"/monitoring/connectors/{connector_id}/defender/cloud-apps/refresh", headers=env["headers"]).status_code == 409
    assert mdca.path_segment("a1b2-c3") == "a1b2-c3"
    for bad in (".", "..", "a/b", "a\\b", "", "x?y=1", "x#y"):
        with pytest.raises(mdca.CloudAppsError):
            mdca.path_segment(bad)


def test_a_graph_refusal_is_kept_in_words(env, monkeypatch) -> None:
    from app.services.defender_endpoint_service import DefenderEndpointError

    class Refusing(FakeGraph):
        def paged(self, path: str, **_: Any) -> list[dict]:
            raise DefenderEndpointError("cloud_apps: Missing", status=403)

    connector_id = _connector(env, "microsoft_defender", {"defender_cloud_apps": {"enabled": True}})
    monkeypatch.setattr(mdca, "graph_client", lambda config, secrets, destination_policy: Refusing([], {}))
    result = env["client"].post(f"/monitoring/connectors/{connector_id}/defender/cloud-apps/refresh", headers=env["headers"]).json()
    assert result["status"] == "failed" and "CloudApp-Discovery.Read.All" in result["message"]


# ── CrowdStrike ──────────────────────────────────────────────────────────────────────────────────────────────────


class FakeFalcon:
    """POST answers the created indicators; PATCH the updated ones (by id); DELETE the ids it deleted. ``keep`` ids are
    not deleted (answered as an error, as Falcon does for a partial batch); ``fail_patch`` raises on the update."""

    def __init__(self, refuse: set[str] | None = None, keep: set[str] | None = None, fail_patch: Exception | None = None) -> None:
        self.calls: list[tuple[str, str, Any]] = []
        self.refuse = refuse or set()
        self.keep = keep or set()
        self.fail_patch = fail_patch
        self.n = 0

    def request(self, method: str, path: str, *, json_body: Any = None, what: str) -> dict:
        self.calls.append((method, path, json_body))
        if method == "POST":
            out = []
            for ioc in json_body["indicators"]:
                self.n += 1
                out.append({"value": ioc["value"], "message": "refused"} if ioc["value"] in self.refuse else {"id": f"ioc-{self.n}", "value": ioc["value"], "action": ioc["action"]})
            return {"resources": out, "errors": []}
        if method == "PATCH":
            if self.fail_patch:
                raise self.fail_patch
            return {"resources": [{"id": i["id"], "action": i["action"]} for i in json_body["indicators"]], "errors": []}
        if method == "DELETE":
            ids = [part.split("=", 1)[1] for part in path.split("?", 1)[1].split("&")]
            return {
                "resources": [i for i in ids if i not in self.keep],
                "errors": [{"code": 500, "message": f"Failed to delete indicator {i}"} for i in ids if i in self.keep],
            }
        return {"resources": [], "errors": []}

    def close(self) -> None:
        pass


def test_crowdstrike_iocs_preview_approve_and_reverse(env, monkeypatch) -> None:
    falcon = FakeFalcon()
    monkeypatch.setattr(cs, "client_from_connector", lambda connector, secrets, destination_policy: falcon)
    connector_id = _connector(env, "crowdstrike", {"cloud": "eu-1"})
    view = env["client"].get(f"/monitoring/connectors/{connector_id}/crowdstrike/iocs", headers=env["headers"]).json()
    assert view["settings"]["enabled"] is False and view["cloud"] == "eu-1"
    with env["SessionLocal"]() as db:
        db.add(TenantAppProtectionPolicy(tenant_id=env["tenant_id"], app_key="chatgpt", access="blocked"))
        db.commit()
    env["client"].put(f"/monitoring/connectors/{connector_id}/crowdstrike/iocs/settings", headers=env["headers"], json={"enabled": True})

    first = env["client"].post(f"/monitoring/connectors/{connector_id}/crowdstrike/iocs/sync", headers=env["headers"], json={}).json()
    assert first["status"] == "needs_preview" and not falcon.calls
    preview = env["client"].post(f"/monitoring/connectors/{connector_id}/crowdstrike/iocs/preview", headers=env["headers"]).json()
    assert preview["counts"]["add"] >= 1 and all(row["action"] == "detect" for row in preview["add"])
    synced = env["client"].post(f"/monitoring/connectors/{connector_id}/crowdstrike/iocs/sync", headers=env["headers"], json={"approved_plan": preview["plan_hash"]}).json()
    assert synced["status"] == "success", synced
    sent = falcon.calls[0][2]["indicators"]
    assert falcon.calls[0][1] == "/iocs/entities/indicators/v1" and {i["type"] for i in sent} == {"domain"}
    assert {i["source"] for i in sent} == {"Hawk AI"} and "chatgpt.com" in {i["value"] for i in sent}

    # The decision lifted: only Hawk AI's own IOCs are deleted, by their ids.
    with env["SessionLocal"]() as db:
        db.delete(db.get(TenantAppProtectionPolicy, (env["tenant_id"], "chatgpt")))
        db.commit()
    falcon.calls.clear()
    removed = env["client"].post(f"/monitoring/connectors/{connector_id}/crowdstrike/iocs/sync", headers=env["headers"], json={}).json()
    assert removed["status"] == "success" and removed["counts"]["removed"] == len(sent)
    assert falcon.calls[0][0] == "DELETE" and falcon.calls[0][1].startswith("/iocs/entities/indicators/v1?ids=ioc-")
    with env["SessionLocal"]() as db:
        assert db.scalars(select(ConnectorPushItem).where(ConnectorPushItem.kind == "crowdstrike_ioc")).all() == []
        assert db.scalars(select(AuditLog).where(AuditLog.action == "crowdstrike.iocs.synced")).all()


def test_crowdstrike_refused_iocs_are_failures_and_settings_are_checked(env, monkeypatch) -> None:
    falcon = FakeFalcon(refuse={"chatgpt.com"})
    monkeypatch.setattr(cs, "client_from_connector", lambda connector, secrets, destination_policy: falcon)
    connector_id = _connector(env, "crowdstrike", {"cloud": "us-2", "crowdstrike_iocs": {"enabled": True, "block_action": "prevent"}})
    with env["SessionLocal"]() as db:
        db.add(TenantAppProtectionPolicy(tenant_id=env["tenant_id"], app_key="chatgpt", access="blocked"))
        db.commit()
    preview = env["client"].post(f"/monitoring/connectors/{connector_id}/crowdstrike/iocs/preview", headers=env["headers"]).json()
    assert {row["action"] for row in preview["add"]} == {"prevent"}
    result = env["client"].post(f"/monitoring/connectors/{connector_id}/crowdstrike/iocs/sync", headers=env["headers"], json={"approved_plan": preview["plan_hash"]}).json()
    assert result["status"] == "partial" and any(f["value"] == "chatgpt.com" for f in result["failures"])
    bad = env["client"].put(f"/monitoring/connectors/{connector_id}/crowdstrike/iocs/settings", headers=env["headers"], json={"block_action": "kill"})
    assert bad.status_code == 422
    assert env["client"].get(f"/monitoring/connectors/{_connector(env, 'microsoft_defender')}/crowdstrike/iocs", headers=env["headers"]).status_code == 400


def test_crowdstrike_clouds_are_fixed_hosts() -> None:
    assert cs.base_url_for({"cloud": "us-1"}) == "https://api.crowdstrike.com"
    assert cs.base_url_for({"cloud": "US-2"}) == "https://api.us-2.crowdstrike.com"
    assert cs.base_url_for({"cloud": "eu-1"}) == "https://api.eu-1.crowdstrike.com"
    assert cs.base_url_for({"cloud": "us-gov-1"}) == "https://api.laggar.gcw.crowdstrike.com"
    # A base_url on the connector is not used for pushes; an unknown cloud is refused.
    assert cs.base_url_for({"base_url": "https://evil.example", "cloud": "eu-1"}) == "https://api.eu-1.crowdstrike.com"
    with pytest.raises(cs.CrowdStrikeError):
        cs.base_url_for({"cloud": "evil.example"})


def test_falcon_sign_in_refusal_never_echoes_the_secret() -> None:
    class Http:
        def request(self, method: str, url: str, **kwargs: Any) -> Any:
            class R:
                status_code = 401

                def json(self) -> dict:
                    return {}

            return R()

        def close(self) -> None:
            pass

    client = cs.FalconClient(base_url="https://api.crowdstrike.com", client_id="id", client_secret="SECRET-VALUE-123", destination_policy=None, http=Http())
    with pytest.raises(cs.CrowdStrikeError) as caught:
        client.token()
    assert "SECRET-VALUE-123" not in caught.value.message


def test_crowdstrike_coverage_matches_hawk_devices_by_host_name(env) -> None:
    connector_id = _connector(env, "crowdstrike", {"cloud": "us-1"})
    recent = (datetime.now(timezone.utc) - timedelta(days=1)).isoformat()
    old = (datetime.now(timezone.utc) - timedelta(days=60)).isoformat()
    _item(env, connector_id, "hosts", "h1", "LAPTOP-7", {"device_id": "h1", "hostname": "LAPTOP-7", "platform_name": "Windows", "last_seen": recent, "product_type_desc": "Workstation"})
    _item(env, connector_id, "hosts", "h2", "mac-9", {"device_id": "h2", "hostname": "mac-9", "platform_name": "Mac", "last_seen": recent, "product_type_desc": "Workstation"})
    _item(env, connector_id, "hosts", "h3", "srv-1", {"device_id": "h3", "hostname": "srv-1", "platform_name": "Windows", "last_seen": recent, "product_type_desc": "Server"})
    _item(env, connector_id, "hosts", "h4", "stale", {"device_id": "h4", "hostname": "stale", "platform_name": "Windows", "last_seen": old, "product_type_desc": "Workstation"})
    with env["SessionLocal"]() as db:
        db.add(DeploymentEndpoint(endpoint_id="ep-1", tenant_id=env["tenant_id"], hostname="laptop-7.corp.example", status="active", last_seen_at=datetime.now(timezone.utc)))
        db.commit()
    result = env["client"].get(f"/monitoring/connectors/{connector_id}/crowdstrike/coverage", headers=env["headers"]).json()
    assert (result["active"], result["covered"], result["missing"]) == (2, 1, 1)
    assert [h["name"] for h in result["hosts"]] == ["mac-9"]
    assert env["client"].get(f"/monitoring/connectors/{connector_id}/crowdstrike/coverage?include_servers=true", headers=env["headers"]).json()["active"] == 3


def test_crowdstrike_ai_alerts_share_the_alerts_read() -> None:
    from app.services.integration_connector_service import PROVIDERS

    mappings = {m.signal_key: m for m in PROVIDERS["crowdstrike"].signal_mappings}
    assert mappings["ai_risk_signal"].endpoint == mappings["detects"].endpoint
    assert mappings["ai_risk_signal"].match_any and mappings["ai_risk_signal"].match_whole_words
