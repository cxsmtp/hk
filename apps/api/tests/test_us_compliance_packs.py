"""US compliance packs (Settings → Compliance; app/services/compliance_packs): SOC 2, NIST AI RMF and the Generative AI
Profile, ISO/IEC 42001, HIPAA, PCI DSS, US state privacy laws, NIST CSF 2.0 and CIS Controls v8.1.

- the catalogue: every US pack is sound, every requirement is mapped to a Hawk AI control or explicitly outside Hawk
  AI's scope (never "met"), titles are our own short words, no pack claims certification;
- the new controls (topic policies, AI connector policy, AI use notice, answer checks, red-team validation, application
  keys as service identities, agent tool-call decisions, health and US sensitive data) on a fresh and a seeded
  installation;
- the region setting: US packs first, the filter's regions, recorded in the audit log;
- the signed evidence bundle of a US pack carries the AI controls' records and checks offline.
"""

from __future__ import annotations

import datetime as dt
import io
import json
import re
import uuid
import zipfile

import pytest
from sqlalchemy import select

from app.db.models.audit import AuditLog
from app.db.models.tenant import Tenant
from app.services import compliance_packs, evidence_signing
from app.services.compliance_packs import controls as registry
from tests.test_compliance_packs import env, requirement, signed_in, verifier  # noqa: F401 - the shared fixture

US_PACKS = ("soc2-tsc", "nist-ai-rmf", "nist-ai-600-1", "iso-42001", "hipaa-security", "pci-dss", "us-state-privacy", "nist-csf", "cis-controls")
NEW_PACKS = ("soc2-tsc", "hipaa-security", "us-state-privacy")
NEW_CONTROLS = (
    "ai.topic_policies", "ai.connector_policy", "ai.use_notice", "ai.output_guardrails", "ai.redteam_validation",
    "ai.app_key_identity", "ai.mcp_tool_decisions", "dlp.health_data", "dlp.us_sensitive",
)
#: (requirements, of which outside Hawk AI's scope) for the packs that list the whole framework.
COUNTS = {"soc2-tsc": (61, 19), "hipaa-security": (46, 12), "us-state-privacy": (27, 5)}


def by_id(pack_id: str) -> dict:
    return compliance_packs.pack(pack_id)


# --- The catalogue ---------------------------------------------------------------------------------------------------


def test_every_us_pack_is_listed_for_the_us_and_sound():
    us = {p["id"] for p in compliance_packs.packs() if "us" in p["regions"]}
    assert us == set(US_PACKS)
    for pack_id in US_PACKS:
        pack = by_id(pack_id)
        assert compliance_packs.validate(pack, name=pack_id) == []
        ids = [r["id"] for r in pack["requirements"]]
        assert len(ids) == len(set(ids)), pack_id
        for req in pack["requirements"]:
            assert req["title"].strip() and len(req["title"]) <= 160, f"{pack_id} {req['id']}"
            # Mapped to a Hawk AI control, or explicitly the organisation's or outside Hawk AI's scope.
            assert req["controls"] or req["applicability"] in ("organisational", "out_of_scope"), f"{pack_id} {req['id']}"
            if req["applicability"] == "out_of_scope":
                assert not req["controls"], f"{pack_id} {req['id']}"
            assert "records:attestations" in req["evidence"]


def test_the_new_packs_list_the_whole_framework_with_what_is_out_of_scope():
    for pack_id, (total, outside) in COUNTS.items():
        pack = by_id(pack_id)
        assert len(pack["requirements"]) == total, pack_id
        assert sum(1 for r in pack["requirements"] if r["applicability"] == "out_of_scope") == outside, pack_id
    soc2 = [r["id"] for r in by_id("soc2-tsc")["requirements"]]
    # Every common criterion CC1.1-CC9.2, and the A, C, PI and P series.
    expected_cc = [f"CC{a}.{b}" for a, n in ((1, 5), (2, 3), (3, 4), (4, 2), (5, 3), (6, 8), (7, 5), (8, 1), (9, 2)) for b in range(1, n + 1)]
    assert [r for r in soc2 if r.startswith("CC")] == expected_cc
    assert [r for r in soc2 if r[0] == "A"] == ["A1.1", "A1.2", "A1.3"]
    assert [r for r in soc2 if r[0] == "C" and not r.startswith("CC")] == ["C1.1", "C1.2"]
    assert [r for r in soc2 if r.startswith("PI")] == [f"PI1.{n}" for n in range(1, 6)]
    assert len([r for r in soc2 if re.match(r"^P\d", r)]) == 18
    hipaa = [r["id"] for r in by_id("hipaa-security")["requirements"]]
    assert all(re.match(r"^164\.(308|310|312|316|402|404|502|514|530)(\([A-Za-z0-9]+\))*$", r) for r in hipaa), hipaa
    assert {"164.502(b)", "164.514(d)", "164.312(b)", "164.312(e)(1)", "164.308(b)(1)"} <= set(hipaa)
    states = [r["id"] for r in by_id("us-state-privacy")["requirements"]]
    assert all(r.split(" ")[0] in ("CCPA", "11", "VCDPA", "CPA", "CAIA") for r in states)


def test_no_pack_claims_certification_and_the_scope_says_what_hawk_ai_covers():
    for pack in compliance_packs.packs():
        for text in (pack["summary"], pack["scope"]):
            for match in re.finditer(r"certif\w*", text, re.IGNORECASE):
                before = text[max(0, match.start() - 80):match.start()].lower()
                assert re.search(r"\b(not|no|never)\b", before), f"{pack['id']}: {text[max(0, match.start() - 80):match.end()]}"
    for pack_id in NEW_PACKS:
        scope = by_id(pack_id)["scope"]
        assert "outside Hawk AI's scope" in scope and "never counted as met" in scope, pack_id
    assert "not a SOC 2 report or certification" in by_id("soc2-tsc")["scope"]
    assert "no HIPAA certification" in by_id("hipaa-security")["scope"]


def test_copyrighted_frameworks_carry_ids_and_our_own_short_words_only():
    for pack_id in ("soc2-tsc", "iso-42001", "pci-dss", "cis-controls"):
        pack = by_id(pack_id)
        assert re.search(r"own (short |one-line )?paraphrase", pack["scope"]), pack_id
        for req in pack["requirements"]:
            assert len(req["title"]) <= 120 and not re.search(r"\bshall\b|\"", req["title"]), f"{pack_id} {req['id']}"


def test_out_of_scope_requirements_never_count_as_met_unless_recorded():
    req = {"id": "CC6.4", "applicability": "out_of_scope", "controls": []}
    assert compliance_packs.requirement_status(req, [], None)[0] == "out_of_scope"
    current = {"status": "in_place", "current": True, "by": "a@b", "note": "Badge readers"}
    assert compliance_packs.requirement_status(req, [], current)[0] == "attested"
    assert compliance_packs.requirement_status(req, [], {**current, "status": "not_applicable"})[0] == "not_applicable"
    assert compliance_packs.requirement_status(req, [], {**current, "current": False})[0] == "out_of_scope"
    bad = json.loads(json.dumps(by_id("soc2-tsc")))
    bad["requirements"][0]["controls"] = ["access.roles"]  # CC1.1 is out of scope
    bad["regions"] = ["mars"]
    problems = " | ".join(compliance_packs.validate(bad))
    assert "out-of-scope requirement maps to no control" in problems and "regions must list" in problems


def test_the_new_controls_are_in_the_registry_and_used():
    used = {ref.split(":")[0] for p in compliance_packs.packs() for r in p["requirements"] for ref in r["controls"]}
    for cid in NEW_CONTROLS:
        assert registry.exists(cid), cid
        assert cid in used, cid


# --- The new controls on a fresh and a seeded installation ------------------------------------------------------------


def _statuses(env, headers) -> dict:
    body = env["client"].get("/compliance/controls", headers=headers)
    assert body.status_code == 200, body.text
    return {c["id"]: c for c in body.json()["controls"]}


def test_new_controls_on_a_fresh_installation(env):
    headers = signed_in(env)
    controls = _statuses(env, headers)
    assert controls["ai.topic_policies"]["status"] in (registry.PARTLY, registry.MET)  # catalogue defaults; answers not checked
    assert "only prompts are checked" in controls["ai.topic_policies"]["reason"]
    assert controls["ai.connector_policy"]["status"] == registry.MET  # on, warn by default
    for cid in ("ai.use_notice", "ai.output_guardrails", "ai.redteam_validation", "ai.mcp_tool_decisions"):
        assert controls[cid]["status"] == registry.GAP, cid
    assert controls["ai.app_key_identity"]["status"] == registry.NA
    assert controls["dlp.health_data"]["status"] == registry.MET and "exact-data-match" in controls["dlp.health_data"]["reason"]
    assert controls["dlp.us_sensitive"]["status"] == registry.MET


def seed_ai_controls(env, *, stale_key: bool = False) -> str:
    """A tenant with every AI control in force: returns the AI system's id."""

    from app.db.models.ai_connector_policy import TenantAIConnectorPolicy
    from app.db.models.ai_system import AISystem
    from app.db.models.ai_use_notice import TenantAIUseNotice
    from app.db.models.model_endpoint import GatewayAppKey
    from app.db.models.output_guardrails import OutputCheckResult, OutputGuardrailProfile
    from app.db.models.redteam_validation import RedTeamRun, RedTeamSchedule
    from app.db.models.topic_policy import TenantTopicPolicy
    from app.db.models.user import User
    from app.services.audit_service import write_audit_log
    from app.services.topic_policies import service as topics

    now = dt.datetime.now(dt.timezone.utc)
    with env["db"]() as db:
        tenant = db.scalar(select(Tenant).where(Tenant.slug == "acme"))
        owner = db.scalar(select(User).where(User.email == "owner@example.test"))
        system = AISystem(tenant_id=tenant.id, name="Claims assistant", risk_tier="HIGH", status="draft", metadata_json={})
        db.add(system)
        db.flush()
        db.add(TenantTopicPolicy(tenant_id=tenant.id, settings={"categories": {c["id"]: {"action": "block"} for c in topics.catalogue_payload()}, "apply_to_answers": True}, updated_by_email="owner@example.test"))
        db.add(TenantAIConnectorPolicy(tenant_id=tenant.id, enabled=True, default_action="block", source_actions={}, app_actions={}))
        db.add(TenantAIUseNotice(tenant_id=tenant.id, enabled=True, text=""))
        db.add(OutputGuardrailProfile(tenant_id=tenant.id, ai_system_id=system.id, enabled=True, actions={}, allowed_topics=[], excluded_topics=[], approved_sources=[], sensitive_allowlist=[], judge={}))
        db.add(OutputCheckResult(tenant_id=tenant.id, ai_system_id=system.id, check_id="groundedness", decision="allow", score=0.9, reason_codes=[]))
        db.add(RedTeamSchedule(tenant_id=tenant.id, ai_system_id=system.id, name="Weekly", cadence="weekly", pack={}, enabled=True))
        db.add(RedTeamRun(tenant_id=tenant.id, ai_system_id=system.id, pack_key="owasp", status="completed", started_at=now - dt.timedelta(days=2), finished_at=now - dt.timedelta(days=2), summary={"total": 12, "passed": 12, "failed": 0, "not_executable": 0, "controls_not_as_agreed": []}, evidence={"document_sha256": "ab" * 32}))
        service = User(email=f"service-{uuid.uuid4().hex[:8]}@hawk.invalid", full_name="service", hashed_password="!", is_active=True)
        db.add(service)
        db.flush()
        created = now - dt.timedelta(days=200 if stale_key else 5)
        db.add(GatewayAppKey(tenant_id=tenant.id, ai_system_id=system.id, name="claims-backend", key_prefix="hk_app_0123456789ab", key_hash="cd" * 32, scopes=["llm"], created_by_user_id=owner.id, service_user_id=service.id, expires_at=now + dt.timedelta(days=90), last_used_at=None if stale_key else now, created_at=created))
        for decision in ("allow", "allow", "deny"):
            write_audit_log(db, tenant_id=tenant.id, actor_user_id=None, actor_type="agent", action="gateway.mcp.authorize", resource_type="ai_system", resource_id=system.id, payload={"decision": decision, "action": "tools/call"})
        db.commit()
        return system.id


def test_new_controls_follow_the_installation_state(env):
    headers = signed_in(env)
    seed_ai_controls(env)
    controls = _statuses(env, headers)
    for cid in ("ai.topic_policies", "ai.connector_policy", "ai.use_notice", "ai.output_guardrails", "ai.redteam_validation", "ai.app_key_identity", "ai.mcp_tool_decisions"):
        assert controls[cid]["status"] == registry.MET, (cid, controls[cid]["reason"])
    assert "2 allow, 1 deny" in controls["ai.mcp_tool_decisions"]["reason"]
    assert "1 of 1 AI systems have answer checks" in controls["ai.output_guardrails"]["reason"]

    # The packs follow: SOC 2 CC6.3 (roles, approvals, agent tool calls) and HIPAA 164.312(b) are met or partly, never
    # out of scope; CC6.4 (physical access) stays outside Hawk AI's scope.
    soc2 = env["client"].get("/compliance/packs/soc2-tsc", headers=headers).json()
    assert requirement(soc2, "CC6.4")["status"] == "out_of_scope"
    cc63 = requirement(soc2, "CC6.3")
    assert next(c for c in cc63["controls"] if c["id"] == "ai.mcp_tool_decisions")["status"] == "met"
    assert soc2["summary"]["out_of_scope"] == 19 and soc2["summary"]["byApplicability"]["out_of_scope"]["total"] == 19
    hipaa = env["client"].get("/compliance/packs/hipaa-security", headers=headers).json()
    assert requirement(hipaa, "164.312(b)")["status"] in ("met", "partly")
    assert requirement(hipaa, "164.310(a)(1)")["status"] == "out_of_scope"


def test_weakened_ai_controls_turn_partly_or_gap(env):
    from app.db.models.ai_connector_policy import TenantAIConnectorPolicy
    from app.db.models.redteam_validation import RedTeamRun
    from app.db.models.topic_policy import TenantTopicPolicy

    headers = signed_in(env)
    seed_ai_controls(env, stale_key=True)
    with env["db"]() as db:
        tenant = db.scalar(select(Tenant).where(Tenant.slug == "acme"))
        db.get(TenantAIConnectorPolicy, tenant.id).enabled = False
        row = db.get(TenantTopicPolicy, tenant.id)
        row.settings = {**row.settings, "apply_to_answers": False}
        run = db.scalars(select(RedTeamRun)).first()
        run.summary = {"total": 12, "passed": 10, "failed": 2, "controls_not_as_agreed": ["dlp.redact"]}
        db.commit()
    controls = _statuses(env, headers)
    assert controls["ai.connector_policy"]["status"] == registry.GAP
    assert controls["ai.topic_policies"]["status"] == registry.PARTLY
    assert controls["ai.redteam_validation"]["status"] == registry.PARTLY and "dlp.redact" in controls["ai.redteam_validation"]["reason"]
    assert controls["ai.app_key_identity"]["status"] == registry.PARTLY and "unused for 90 days" in controls["ai.app_key_identity"]["reason"]


# --- The region ------------------------------------------------------------------------------------------------------------


def test_region_setting_puts_us_packs_first_and_is_audited(env):
    headers = signed_in(env)
    client = env["client"]
    body = client.get("/compliance/packs", headers=headers).json()
    assert body["region"] == "" and body["packs"][0]["id"] == "dpdp-india" and body["maySetRegion"] is True
    regions = [r["id"] for r in body["regions"]]
    assert regions[:4] == ["us", "uae", "india", "international"]
    assert next(r for r in body["regions"] if r["id"] == "us")["packs"] == len(US_PACKS)
    assert client.put("/compliance/settings", json={"region": "mars"}, headers=headers).status_code == 400
    saved = client.put("/compliance/settings", json={"region": "us"}, headers=headers)
    assert saved.status_code == 200 and saved.json()["settings"]["region"] == "us"
    body = client.get("/compliance/packs", headers=headers).json()
    assert body["region"] == "us"
    first = [p["id"] for p in body["packs"][: len(US_PACKS)]]
    assert set(first) == set(US_PACKS) and all("us" in p["regions"] for p in body["packs"][: len(US_PACKS)])
    assert not any("us" in p["regions"] for p in body["packs"][len(US_PACKS):])
    with env["db"]() as db:
        reasons = [r.payload.get("reason") for r in db.scalars(select(AuditLog).where(AuditLog.action == "compliance.settings.changed")).all()]
    assert any(str(r).startswith("Region (framework packs listed first): — → us") for r in reasons), reasons
    # A workspace auditor sees the region but may not set it.
    auditor = signed_in(env, "auditor@example.test", role="auditor")
    assert client.get("/compliance/packs", headers=auditor).json()["maySetRegion"] is False


# --- Signed evidence ---------------------------------------------------------------------------------------------------


def test_soc2_evidence_bundle_carries_the_ai_controls_and_verifies(env):
    headers = signed_in(env)
    seed_ai_controls(env)
    client = env["client"]
    assert client.put("/compliance/packs/soc2-tsc/requirements/CC6.4/record", json={"status": "in_place", "note": "Badge access at the data centre, SOC report of the colocation provider."}, headers=headers).status_code == 200
    response = client.get("/compliance/packs/soc2-tsc/evidence", headers=headers)
    assert response.status_code == 200, response.text
    archive = zipfile.ZipFile(io.BytesIO(response.content))
    records = json.loads(archive.read("records.json"))
    ai = records["aiControls"]
    assert ai["topicPolicies"]["applyToAnswers"] is True and ai["aiConnectorPolicy"]["default_action"] == "block"
    assert ai["aiUseNotice"]["enabled"] is True and ai["answerChecks"][0]["enabled"] is True
    assert ai["redTeamRuns"][0]["summary"]["passed"] == 12
    assert ai["applicationKeys"][0]["prefix"] == "hk_app_0123456789ab" and ai["applicationKeys"][0]["serviceIdentity"] is True
    assert ai["agentToolDecisions"] == {"total": 3, "byDecision": {"allow": 2, "deny": 1}}
    everything = b"".join(archive.read(n) for n in archive.namelist()).decode("utf-8")
    assert "cd" * 32 not in everything  # never an application key's hash
    status = json.loads(archive.read("status.json"))
    assert requirement(status, "CC6.4")["status"] == "attested"
    assert status["summary"]["out_of_scope"] == 18
    entries = [json.loads(line) for line in archive.read("audit-entries.jsonl").decode().splitlines()]
    assert any(e["action"] == "gateway.mcp.authorize" for e in entries)
    folder = env["tmp"] / "soc2"
    archive.extractall(folder)
    keys = env["tmp"] / "keys.json"
    keys.write_text(json.dumps(evidence_signing.service().public_keys()), encoding="utf-8")
    assert verifier().main([str(folder / "manifest.json"), "--keys", str(keys)]) == 0


@pytest.mark.parametrize("pack_id", ["hipaa-security", "us-state-privacy"])
def test_other_new_packs_export_signed(env, pack_id):
    headers = signed_in(env)
    response = env["client"].get(f"/compliance/packs/{pack_id}/evidence", headers=headers)
    assert response.status_code == 200, response.text
    archive = zipfile.ZipFile(io.BytesIO(response.content))
    manifest = json.loads(archive.read("manifest.json"))
    assert manifest["pack"]["id"] == pack_id and evidence_signing.SIGNATURE_FIELD in manifest
    records = json.loads(archive.read("records.json"))
    assert "aiControls" in records
    if pack_id == "us-state-privacy":
        assert "dataSubjectRequests" in records
