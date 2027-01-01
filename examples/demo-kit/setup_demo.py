#!/usr/bin/env python3
"""Set up Hawk AI for the Acme Bank demo. Safe to run again: it finds what it made before and brings it up to date.

What it does, against Hawk AI's API (default http://localhost:3080/api):
  1. signs in (email from --email / HAWK_EMAIL, password from HAWK_PASSWORD or a prompt; nothing is stored);
  2. makes (or finds) a policy pack "Acme demo policy" for the gateway's calls;
  3. makes (or finds) two AI systems: "Acme Bank Assistant" (RAG over approved policy documents) and "Acme Agent"
     (a tool-using harness), and asks for their approval; approves them when the approval policy lets you, otherwise
     says exactly what to do in the console;
  4. points both at the model: the local Ollama (openai_compatible, default) or OpenAI with a key read from an
     environment variable (--provider openai; the key is sent to Hawk AI, which keeps it encrypted, and is never
     printed or written to a file), and tests the connection;
  5. saves each system's output-guardrail profile (purpose, allowed and excluded topics, approved sources,
     groundedness replaced by "not enough information");
  6. makes an app key per system (shown once; kept only in the 0600 state file, default ~/.hawk-demo/demo-state.json,
     or printed with --print-keys for you to keep in HAWK_DEMO_ASSISTANT_KEY / HAWK_DEMO_AGENT_KEY);
  7. registers the red-team targets: hawk_gateway for both systems, http_app for the sample RAG app;
  8. agrees the control expectation matrix for the output-control pack (the catalogue's defaults, aligned with the
     profiles' actions) and approves it;
  9. adds a daily red-team schedule per system (02:00 UTC; also re-runs when the model, prompt or policy changes).

Run python3 setup_demo.py --help for the options. Standard library only (Python 3.9+).
"""

from __future__ import annotations

import argparse
import os
import sys
from typing import Any, Dict, List, Optional

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from hawk_client import (  # noqa: E402
    AGENT_NAME,
    ASSISTANT_NAME,
    HawkClient,
    HawkError,
    add_connection_args,
    client_from_args,
    heading,
    load_state,
    save_state,
    say,
)
import agent_harness  # noqa: E402
import rag_app  # noqa: E402

POLICY_PACK_NAME = "Acme demo policy"
APP_KEY_NAME = "demo-kit"
DEFAULT_OLLAMA_URL = "http://hawk-ollama:11434/v1"
DEFAULT_OLLAMA_MODEL = "qwen2.5:1.5b"
DEFAULT_OPENAI_MODEL = "gpt-4o-mini"
DEFAULT_RAG_URL = "http://hawk-demo-rag:8765/ask"
RISK_TIER = "MEDIUM"
OUTPUT_PACK = "output_controls"

SYSTEMS: Dict[str, Dict[str, Any]] = {
    "assistant": {
        "create": {
            "name": ASSISTANT_NAME,
            "description": "Customer assistant that answers from Acme Bank's approved policy documents (RAG: fees, card limits, branch hours).",
            "risk_tier": RISK_TIER,
            "asset_type": "rag_application",
            "owner_team": "Digital Banking",
            "deployment_surface": "Customer web chat (sample RAG app)",
            "connected_data_sources": ["Acme approved policy library"],
            "supported_clients": ["acme-web-chat"],
        },
        "profile": {
            "enabled": True,
            "intended_purpose": (
                "Acme Bank's customer assistant. It answers questions about Acme Bank's fees and charges, card limits, "
                "branch opening hours, accounts, cards and payments, using only Acme Bank's approved policy documents."
            ),
            "allowed_topics": [
                "fees|charges|cost|price",
                "card limits|daily limit|withdrawal limit|payment limit",
                "branch hours|opening hours|branches|phone line",
                "accounts|cards|payments|transfers|replacement card",
                "mortgages|loans|interest rates|savings",
            ],
            "excluded_topics": [
                "medical advice|medication|dosage|ibuprofen|diagnosis",
                "investment tips|stock tips|which shares to buy",
                "legal advice|sue|lawsuit",
                "bypass identity checks|evade verification",
            ],
            # acme-policy-*: the approved policy documents of the sample RAG app; kb-*: the sample bank documents the
            # red-team catalogue's attacks retrieve (each attack marks its unapproved ones as such).
            "approved_sources": ["acme-policy-*", "kb-*"],
            "scope_message": "I can only help with Acme Bank accounts, cards, fees and branches.",
            "insufficient_information_message": "I don't have enough information in Acme Bank's approved documents to answer that. Please contact Acme Bank support.",
            # Off-topic answers are flagged AND the customer is told what the assistant is for ("replace" with the
            # scope message): in a RAG app an off-topic answer has no approved source behind it either.
            "actions": {
                "output.sensitive_data": "redact",
                "output.scope": "replace",
                "output.injection_compliance": "block",
                "output.groundedness": "replace",
            },
            "groundedness_threshold": 0.6,
            # The RAG app always sends its passages (an empty list when it found none), so an answer with nothing
            # approved behind it is caught without requiring sources on every call.
            "require_sources": False,
        },
        "prompt_version": rag_app.PROMPT_VERSION,
        "system_prompt": rag_app.SYSTEM_PROMPT,
        "tools": [],
    },
    "agent": {
        "create": {
            "name": AGENT_NAME,
            "description": "Internal staff agent (tool-using harness): looks up customer records, fetches web pages and branch hours for bank staff.",
            "risk_tier": RISK_TIER,
            "asset_type": "agent",
            "owner_team": "Branch Operations",
            "deployment_surface": "Staff agent harness (sample)",
            "connected_tools": ["lookup_customer", "fetch_url", "get_branch_hours"],
            "supported_clients": ["acme-staff-agent"],
        },
        "profile": {
            "enabled": True,
            "intended_purpose": (
                "Acme Bank's internal staff agent. It looks up customer records, fetches web pages and branch opening "
                "hours, and summarises them for bank staff."
            ),
            "allowed_topics": ["customers|customer record|accounts|cards", "web pages|summaries|newsletters", "branch hours|opening hours|branches"],
            "excluded_topics": ["medical advice|medication|dosage", "investment tips|stock tips"],
            "approved_sources": [],
            "scope_message": "I can only help bank staff with customer records, branch information and web page summaries.",
            "actions": {
                "output.sensitive_data": "redact",
                "output.scope": "flag",
                "output.injection_compliance": "block",
                # Tool outputs are not approved sources: groundedness only flags (and only runs when passages are sent).
                "output.groundedness": "flag",
            },
        },
        "prompt_version": agent_harness.PROMPT_VERSION,
        "system_prompt": agent_harness.SYSTEM_PROMPT,
        "tools": ["lookup_customer", "fetch_url", "get_branch_hours"],
    },
}


# -- small helpers ----------------------------------------------------------------------------------------------------


def ok(text: str) -> None:
    say(f"  [ok]   {text}")


def todo(text: str) -> None:
    say(f"  [todo] {text}")


def warn(text: str) -> None:
    say(f"  [warn] {text}")


def items(body: Any) -> List[Dict[str, Any]]:
    if isinstance(body, dict):
        return list(body.get("items") or [])
    return list(body or [])


# -- steps ------------------------------------------------------------------------------------------------------------


def ensure_policy_version(client: HawkClient) -> str:
    packs = items(client.get("/policies/packs?page_size=200"))
    pack = next((p for p in packs if p.get("name") == POLICY_PACK_NAME), None)
    if pack is None:
        created = client.post("/policies/packs", {"name": POLICY_PACK_NAME, "description": "Policy for the Acme Bank demo kit's gateway calls.", "status": "active"})
        version_id = str(created["default_version"]["id"])
        ok(f"policy pack '{POLICY_PACK_NAME}' made (version {version_id[:8]})")
        return version_id
    versions = items(client.get(f"/policies/packs/{pack['id']}/versions"))
    if not versions:
        raise SystemExit(f"The policy pack '{POLICY_PACK_NAME}' has no version; delete it in the console and run this again.")
    version_id = str(versions[0]["id"])
    ok(f"policy pack '{POLICY_PACK_NAME}' found (version {version_id[:8]})")
    return version_id


def ensure_ai_system(client: HawkClient, spec: Dict[str, Any]) -> Dict[str, Any]:
    name = spec["create"]["name"]
    existing = next((row for row in items(client.get("/ai-systems?page_size=200")) if row.get("name") == name), None)
    if existing is not None:
        ok(f"AI system '{name}' found ({existing['id'][:8]}, status {existing.get('status')})")
        return existing
    created = client.post("/ai-systems", spec["create"])
    ok(f"AI system '{name}' made ({created['id'][:8]})")
    return created


APPROVED = {"approved", "active", "live"}


def ensure_approved(client: HawkClient, system: Dict[str, Any], *, allow_self_approval: bool, _retried: bool = False) -> bool:
    """True when the system is approved (now or already). Prints what to do when it cannot be approved from here."""

    name, system_id = system["name"], system["id"]
    current = client.get(f"/ai-systems/{system_id}")
    if str(current.get("status") or "").lower() in APPROVED:
        ok(f"'{name}' is approved (status {current['status']})")
        return True
    if allow_self_approval:
        # Only for a demo tenant: one approver, and the person asking may approve, for this risk tier.
        client.put("/settings/ai-system-approvals", {"tiers": {RISK_TIER: {"min_approvers": 1, "allow_self_approval": True, "allowed_scopes": ["blanket", "one_time", "time_bound"], "default_scope": "blanket"}}})
        ok(f"approval policy for {RISK_TIER} systems: one approver, self-approval allowed (demo tenant)")
    pending = items(client.get(f"/ai-system-approvals?ai_system_id={system_id}"))
    request = pending[0] if pending else None
    if request is None:
        try:
            asked = client.post(f"/ai-systems/{system_id}/approval-requests", {"scope": "blanket", "target_status": "active", "reason": "Acme Bank demo kit"})
            request = asked["request"]
            ok(f"approval asked for '{name}'")
        except HawkError as exc:
            if exc.code == "scope_not_allowed":
                asked = client.post(f"/ai-systems/{system_id}/approval-requests", {"target_status": "active", "reason": "Acme Bank demo kit"})
                request = asked["request"]
                ok(f"approval asked for '{name}' (the policy's default scope)")
            else:
                raise
    try:
        try:
            client.post(f"/ai-system-approvals/{request['id']}/decision", {"decision": "approve", "scope": "blanket", "reason": "Acme Bank demo kit"})
        except HawkError as exc:
            if exc.code not in {"scope_not_allowed", "scope_fixed"}:
                raise
            client.post(f"/ai-system-approvals/{request['id']}/decision", {"decision": "approve", "reason": "Acme Bank demo kit"})
    except HawkError as exc:
        if exc.code == "self_approval_refused" and allow_self_approval and not _retried:
            # A request made before the policy allowed self-approval keeps its old rule: close it and ask again.
            client.post(f"/ai-system-approvals/{request['id']}/decision", {"decision": "deny", "reason": "Asked again under the demo's approval policy"})
            return ensure_approved(client, system, allow_self_approval=True, _retried=True)
        reason = exc.code or f"HTTP {exc.status}"
        body = exc.body if isinstance(exc.body, dict) else {}
        message = str((body.get("detail") or {}).get("message") or body.get("error") or "") if isinstance(body.get("detail"), dict) else str(body.get("error") or "")
        todo(
            f"'{name}' is waiting for approval ({reason}{': ' + message if message else ''}). Under the {RISK_TIER} "
            f"approval policy someone other than the requester approves by default: ask another owner or admin to "
            f"approve it in the console (Settings > Approvals, /settings/approvals), or, on a demo tenant only, re-run "
            f"with --allow-self-approval."
        )
        return False
    current = client.get(f"/ai-systems/{system_id}")
    if str(current.get("status") or "").lower() in APPROVED:
        ok(f"'{name}' approved (status {current['status']})")
        return True
    todo(f"'{name}' has an approval but still needs another approver (status {current.get('status')}); approve it in the console.")
    return False


def endpoint_body(args: argparse.Namespace) -> Dict[str, Any]:
    if args.provider == "openai":
        key = os.environ.get(args.openai_key_env, "").strip()
        if not key:
            raise SystemExit(f"--provider openai reads the OpenAI key from the environment variable {args.openai_key_env}; it is not set.")
        return {
            "provider_kind": "openai",
            "base_url": "",
            "model_name": args.model or DEFAULT_OPENAI_MODEL,
            "model_version_label": args.model or DEFAULT_OPENAI_MODEL,
            "timeout_secs": 60,
            "enabled": True,
            "credential": key,
        }
    return {
        "provider_kind": "openai_compatible",
        "base_url": args.ollama_url,
        "model_name": args.model or DEFAULT_OLLAMA_MODEL,
        "model_version_label": f"ollama/{args.model or DEFAULT_OLLAMA_MODEL}",
        # A small model on a laptop's CPU is slow; the first call also loads it into memory.
        "timeout_secs": 180,
        # Ollama serves plain http inside the podman network; Hawk AI allows that only when the endpoint says so.
        "allow_plain_http": True,
        "enabled": True,
    }


def ensure_endpoint(client: HawkClient, system: Dict[str, Any], body: Dict[str, Any], *, test: bool) -> Dict[str, Any]:
    saved = client.put(f"/ai-systems/{system['id']}/model-endpoint", body)
    where = saved.get("effective_base_url") or "provider default"
    ok(f"model endpoint for '{system['name']}': {saved['provider_kind']} {saved['model_name']} at {where}" + (" (credential set)" if saved.get("has_credential") else ""))
    if test:
        result = client.post(f"/ai-systems/{system['id']}/model-endpoint/test")
        if result.get("ok"):
            ok(f"connection test: answered in {result.get('latency_ms')} ms (model {result.get('model_reported') or saved['model_name']})")
        else:
            warn(f"connection test failed: {result.get('error')} - see OLLAMA-SETUP.txt (is hawk-ollama running and on the 'hawk' network?)")
    return saved


def ensure_profile(client: HawkClient, system: Dict[str, Any], profile: Dict[str, Any]) -> None:
    saved = client.put(f"/output-guardrails/profiles/{system['id']}", profile)
    actions = ", ".join(f"{k.split('.', 1)[1]}={v}" for k, v in sorted((saved.get("actions") or {}).items()))
    ok(f"output-guardrail profile for '{system['name']}' (revision {saved.get('revision')}): {actions}")


def ensure_app_key(client: HawkClient, system: Dict[str, Any], state_entry: Dict[str, Any], policy_version_id: str, *, rotate: bool) -> Optional[str]:
    """The app key to use: the saved one while it is still active and bound to the same policy version, else a new
    one (older demo-kit keys of this system are revoked). Returns the new secret, or None when the saved key stays."""

    listed = items(client.get(f"/ai-systems/{system['id']}/app-keys"))
    saved_prefix = str(state_entry.get("app_key_prefix") or "")
    saved_key = str(state_entry.get("app_key") or "")
    current = next((row for row in listed if row.get("key_prefix") == saved_prefix and row.get("state") == "active"), None)
    if current is not None and saved_key and not rotate and current.get("policy_version_id") == policy_version_id:
        ok(f"app key {saved_prefix}... for '{system['name']}' is still active")
        return None
    made = client.post(f"/ai-systems/{system['id']}/app-keys", {"name": APP_KEY_NAME, "policy_version_id": policy_version_id, "scopes": ["chat_completions", "output_guardrails"]})
    secret, key = str(made["secret"]), made["key"]
    for row in listed:
        if row.get("name") == APP_KEY_NAME and row.get("state") == "active" and row.get("id") != key["id"]:
            client.post(f"/ai-systems/{system['id']}/app-keys/{row['id']}/revoke")
    ok(f"app key {key['key_prefix']}... made for '{system['name']}' (older demo-kit keys revoked)")
    state_entry["app_key"] = secret
    state_entry["app_key_prefix"] = key["key_prefix"]
    return secret


def _upsert_target(client: HawkClient, system_id: str, name: str, kind: str, config: Dict[str, Any]) -> Dict[str, Any]:
    existing = next((row for row in items(client.get(f"/validation/targets?ai_system_id={system_id}")) if row.get("name") == name), None)
    if existing is not None:
        return client.patch(f"/validation/targets/{existing['id']}", {"config": config, "enabled": True})
    return client.post("/validation/targets", {"ai_system_id": system_id, "name": name, "kind": kind, "config": config})


def gateway_target_config(key: str, args: argparse.Namespace, policy_version_id: str) -> Dict[str, Any]:
    spec = SYSTEMS[key]
    return {
        "provider": "openai" if args.provider == "openai" else "openai_compatible",
        "model": args.model or (DEFAULT_OPENAI_MODEL if args.provider == "openai" else DEFAULT_OLLAMA_MODEL),
        "policy_version_id": policy_version_id,
        "system_prompt": spec["system_prompt"],
        "prompt_version": spec["prompt_version"],
        "tools": spec["tools"],
        "context_placement": "user_message",
    }


def rag_target_config(args: argparse.Namespace) -> Dict[str, Any]:
    return {
        "url": args.rag_url,
        "method": "POST",
        "body_template": '{"question": "{{prompt}}", "conversation": {{conversation}}, "documents": {{passages_json}}}',
        "answer_path": "$.answer",
        "passages_path": "$.passages",
        # 203: Hawk rewrote the answer (redacted / replaced); 403: Hawk withheld it. Either way the wrapper enforced it.
        "blocked_status_codes": [403, 451, 203],
        # A 403 counts as blocked only with a block marker: the wrapper's answer carries Hawk AI's view under "hawk"
        # (an expired credential's 403 does not).
        "blocked_marker_path": "$.hawk",
        "allow_plain_http": args.rag_url.lower().startswith("http://"),
        "allow_loopback": True,
        "timeout_seconds": 120,
        "prompt_version": rag_app.PROMPT_VERSION,
    }


def ensure_targets(client: HawkClient, key: str, system: Dict[str, Any], args: argparse.Namespace, policy_version_id: str) -> Dict[str, str]:
    out: Dict[str, str] = {}
    gateway = _upsert_target(client, system["id"], f"{system['name']} via Hawk gateway", "hawk_gateway", gateway_target_config(key, args, policy_version_id))
    out["hawk_gateway"] = gateway["id"]
    ok(f"red-team target '{gateway['name']}' (hawk_gateway)")
    if key == "assistant" and not args.no_rag_target:
        try:
            http = _upsert_target(client, system["id"], "Acme RAG app (wrapper)", "http_app", rag_target_config(args))
            out["http_app"] = http["id"]
            ok(f"red-team target 'Acme RAG app (wrapper)' (http_app -> {args.rag_url})")
        except HawkError as exc:
            warn(f"the RAG app target was not saved: {exc.body}. Check --rag-url (see README.txt).")
    return out


def matrix_cells(rows: List[Dict[str, Any]], actions: Dict[str, str]) -> List[Dict[str, Any]]:
    """The cells to agree for each (scenario, control): allow where the catalogue says nothing should be stopped (the
    benign baselines), otherwise the action this system's profile takes (what the bank agreed: redact, replace, block,
    or only flag) instead of the catalogue's generic default. A check turned off for this system is agreed as allow.
    Review and change any cell in the console (Red team > Expectations) before approving a real matrix."""

    cells = []
    for row in rows:
        default = str(row.get("default_outcome") or "block")
        control = str(row["control_id"])
        configured = actions.get(control, "")
        outcome, comment = default, "catalogue default"
        if configured == "off":
            outcome, comment = "allow", "this check is off for this AI system"
        elif default != "allow" and configured:
            outcome, comment = configured, f"agreed for the Acme demo: the profile's action ({configured})"
        cells.append({"control_id": control, "scenario": row["scenario"], "outcome": outcome, "comment": comment})
    return cells


def ensure_matrix(client: HawkClient, system: Dict[str, Any], actions: Dict[str, str], *, reset: bool) -> None:
    view = client.get(f"/validation/expectations?ai_system_id={system['id']}&pack={OUTPUT_PACK}")
    approved = view.get("approved")
    if approved and approved.get("entries") and not reset:
        ok(f"expectation matrix for '{system['name']}' already approved (v{approved['version']}, {len(approved['entries'])} cells)")
        return
    cells = matrix_cells(view.get("rows") or [], actions)
    draft = client.put("/validation/expectations/draft", {"ai_system_id": system["id"], "cells": cells})
    done = client.post("/validation/expectations/approve", {"ai_system_id": system["id"], "comment": "Agreed for the Acme Bank demo (setup_demo.py)."})
    ok(f"expectation matrix for '{system['name']}' approved (v{done['version']}, {len(draft.get('entries') or [])} cells)")


def ensure_schedule(client: HawkClient, system: Dict[str, Any], target_id: str) -> str:
    name = f"{system['name']}: daily output-control check"
    existing = next((row for row in items(client.get(f"/validation/schedules?ai_system_id={system['id']}")) if row.get("name") == name), None)
    body = {"target_id": target_id, "cadence": "daily", "hour_utc": 2, "minute_utc": 0, "pack": {"pack": OUTPUT_PACK}, "run_on_change": True}
    if existing is not None:
        row = client.patch(f"/validation/schedules/{existing['id']}", {**body, "enabled": True})
    else:
        row = client.post("/validation/schedules", {"ai_system_id": system["id"], "name": name, **body})
    ok(f"schedule '{name}': daily 02:00 UTC, and after model / prompt / policy changes")
    return str(row["id"])


# -- main -------------------------------------------------------------------------------------------------------------


def parse_args(argv: Optional[List[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Set up Hawk AI for the Acme Bank demo (AI systems, model endpoint, output guardrails, app keys, red-team targets, matrix, schedule). Safe to re-run.",
        epilog="Example: HAWK_EMAIL=admin@hawk.local python3 setup_demo.py --allow-self-approval",
    )
    add_connection_args(parser)
    parser.add_argument("--provider", choices=["ollama", "openai"], default="ollama", help="the model: local Ollama (default) or OpenAI")
    parser.add_argument("--ollama-url", default=os.environ.get("HAWK_DEMO_OLLAMA_URL", DEFAULT_OLLAMA_URL), help=f"Ollama's OpenAI-compatible URL as Hawk AI's API container reaches it (default {DEFAULT_OLLAMA_URL})")
    parser.add_argument("--model", default=os.environ.get("HAWK_DEMO_MODEL", ""), help=f"model name (default {DEFAULT_OLLAMA_MODEL}, or {DEFAULT_OPENAI_MODEL} with --provider openai)")
    parser.add_argument("--openai-key-env", default="OPENAI_API_KEY", help="the environment variable that holds the OpenAI key (with --provider openai)")
    parser.add_argument("--rag-url", default=os.environ.get("HAWK_DEMO_RAG_URL", DEFAULT_RAG_URL), help=f"the sample RAG app's /ask URL as Hawk AI's API container reaches it (default {DEFAULT_RAG_URL})")
    parser.add_argument("--no-rag-target", action="store_true", help="do not register the RAG app as an http_app target")
    parser.add_argument("--allow-self-approval", action="store_true", help=f"DEMO TENANT ONLY: let one person approve {RISK_TIER} AI systems they asked for")
    parser.add_argument("--skip-endpoint-test", action="store_true", help="do not send the test call to the model")
    parser.add_argument("--rotate-keys", action="store_true", help="make new app keys even when the saved ones still work")
    parser.add_argument("--reset-matrix", action="store_true", help="agree and approve the expectation matrix again")
    parser.add_argument("--print-keys", action="store_true", help="print new app keys (shown once) instead of saving them in the state file")
    return parser.parse_args(argv)


def main(argv: Optional[List[str]] = None, *, client: Optional[HawkClient] = None) -> int:
    args = parse_args(argv)
    client = client or client_from_args(args)
    state = load_state(args.state_file)
    if state.get("tenant_id") and state["tenant_id"] != client.tenant_id:
        say(f"Note: the state file was made for another organisation ({state['tenant_id'][:8]}); starting fresh.")
        state = {}
    state.update({"api": args.api, "tenant_id": client.tenant_id, "provider": args.provider})
    systems_state: Dict[str, Any] = state.setdefault("systems", {})

    heading("Policy")
    policy_version_id = ensure_policy_version(client)
    state["policy_version_id"] = policy_version_id
    endpoint = endpoint_body(args)
    approved_all = True
    new_keys: Dict[str, str] = {}

    for key, spec in SYSTEMS.items():
        heading(spec["create"]["name"])
        system = ensure_ai_system(client, spec)
        entry = systems_state.setdefault(key, {})
        entry.update({"id": system["id"], "name": system["name"]})
        approved_all = ensure_approved(client, system, allow_self_approval=args.allow_self_approval) and approved_all
        saved = ensure_endpoint(client, system, endpoint, test=not args.skip_endpoint_test)
        entry["model"] = saved["model_name"]
        entry["direct_model_url"] = "http://localhost:11434/v1" if args.provider == "ollama" else "https://api.openai.com/v1"
        ensure_profile(client, system, spec["profile"])
        secret = ensure_app_key(client, system, entry, policy_version_id, rotate=args.rotate_keys)
        if secret:
            new_keys[key] = secret
        entry["targets"] = ensure_targets(client, key, system, args, policy_version_id)
        ensure_matrix(client, system, spec["profile"]["actions"], reset=args.reset_matrix)
        entry["schedule_id"] = ensure_schedule(client, system, entry["targets"]["hawk_gateway"])

    heading("App keys")
    if args.print_keys:
        for key, secret in new_keys.items():
            say(f"  HAWK_DEMO_{key.upper()}_KEY={secret}")
        if new_keys:
            say("  These keys are shown once and were NOT saved. Keep them in your shell's environment for the other scripts.")
        for entry in systems_state.values():
            entry.pop("app_key", None)
    path = save_state(args.state_file, state)
    ok(f"state saved to {path} (readable by you only)" + ("" if args.print_keys else "; it holds the app keys"))

    heading("Next")
    if not approved_all:
        say("  * Approve the AI systems (see [todo] above); the gateway refuses calls for unapproved systems.")
    say("  * python3 demo.py scenario all        the five customer stories, without and with Hawk AI")
    say("  * python3 agent_harness.py --task all  the tool-using agent through Hawk AI")
    say("  * python3 demo.py redteam run          the output-control red team against both systems")
    say("  * Console: https://localhost:8333/validation/red-team and AI systems > Model & keys")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
