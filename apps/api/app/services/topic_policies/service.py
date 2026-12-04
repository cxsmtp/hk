"""Topic policies: per tenant (optionally per AI system), each harmful-topic catalogue category is off, warn or block.

Where it is enforced (each records reason code ``topic:<category id>``):

- Browser extension: the server confirmation path (/telemetry/browser/interaction-eval) checks every prompt the
  extension confirms in enforce mode; the policy itself is synced with the rest of the extension policy
  (build_extension_policy_sync's ``topic_policies``) so the extension knows the categories and messages. In discovery
  mode a block is shown as a warning, as for every other browser block.
- /gateway/llm/intercept and /llm-gateway: checked before the model call (the ``topic_policy`` guardian).
- Output guardrails: with ``apply_to_answers`` on, the scope check also scores answers ("answer" mode).

A tenant without settings uses the catalogue defaults (every category block, self-harm warn). Every change is
audit-logged (``policy.topic_policies_updated``).
"""

from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any

from sqlalchemy.orm import Session

from app.db.models.topic_policy import TenantTopicPolicy
from app.services.audit_service import write_audit_log
from app.services.topic_policies.catalogue import (
    ACTIONS,
    CATEGORIES,
    CATEGORY_BY_ID,
    CATEGORY_IDS,
    PRETEXT_CATEGORY_ID,
    SELF_HARM_CATEGORY_ID,
    SELF_HARM_RESOURCES,
    TOPIC_CATALOGUE_VERSION,
    default_message,
    severity_rank,
)
from app.services.topic_policies.detector import TopicDetection, detect_topics

MAX_MESSAGE_CHARS = 1000
MAX_AI_SYSTEM_OVERRIDES = 200
REASON_PREFIX = "topic:"
AUDIT_ACTION = "policy.topic_policies_updated"
_ACTION_RANK = {"off": 0, "warn": 1, "block": 2}


class TopicPolicyError(ValueError):
    pass


def _now() -> datetime:
    return datetime.now(timezone.utc)


def reason_code(category_id: str) -> str:
    return f"{REASON_PREFIX}{category_id}"


def _row(db: Session, tenant_id: str) -> TenantTopicPolicy | None:
    try:
        return db.get(TenantTopicPolicy, tenant_id)
    except Exception:  # noqa: BLE001 - a missing table (an old database) means the defaults
        return None


def _stored(db: Session, tenant_id: str) -> tuple[dict[str, Any], TenantTopicPolicy | None]:
    row = _row(db, tenant_id)
    settings = dict(row.settings or {}) if row is not None and isinstance(row.settings, dict) else {}
    return settings, row


def catalogue_payload() -> list[dict[str, Any]]:
    """The catalogue as the console shows it (no patterns: names, descriptions, defaults and examples)."""

    return [
        {
            "id": category["id"],
            "name": category["name"],
            "description": category["description"],
            "default_action": category["default_action"],
            "severity": category["severity"],
            "special": category.get("special"),
            "examples": dict(category.get("examples") or {}),
        }
        for category in CATEGORIES
    ]


def _category_settings(stored: dict[str, Any]) -> dict[str, dict[str, Any]]:
    saved = stored.get("categories") if isinstance(stored.get("categories"), dict) else {}
    out: dict[str, dict[str, Any]] = {}
    for category in CATEGORIES:
        entry = saved.get(category["id"]) if isinstance(saved.get(category["id"]), dict) else {}
        action = str(entry.get("action") or category["default_action"])
        if action not in ACTIONS:
            action = category["default_action"]
        out[category["id"]] = {"action": action, "message": str(entry.get("message") or "")}
    return out


def get_topic_policy_settings(db: Session, *, tenant_id: str) -> dict[str, Any]:
    stored, row = _stored(db, tenant_id)
    categories = _category_settings(stored)
    ai_systems = stored.get("ai_systems") if isinstance(stored.get("ai_systems"), dict) else {}
    return {
        "tenant_id": tenant_id,
        "version": TOPIC_CATALOGUE_VERSION,
        "uses_defaults": row is None,
        "apply_to_answers": bool(stored.get("apply_to_answers", False)),
        "categories": [
            {
                **entry,
                "action": categories[entry["id"]]["action"],
                "message": categories[entry["id"]]["message"],
                "effective_message": message_for(entry["id"], categories[entry["id"]]["action"], categories[entry["id"]]["message"]),
            }
            for entry in catalogue_payload()
        ],
        "ai_systems": {str(key): dict(value) for key, value in ai_systems.items() if isinstance(value, dict)},
        "updated_by_email": (row.updated_by_email or "") if row is not None else "",
        "updated_at": row.updated_at.isoformat() if row is not None and row.updated_at else None,
    }


def message_for(category_id: str, action: str, custom: str = "") -> str:
    """The message a person sees. Self-harm always carries the support resources, whatever the administrator wrote."""

    text = (custom or "").strip() or default_message(category_id, action)
    if category_id == SELF_HARM_CATEGORY_ID and SELF_HARM_RESOURCES not in text:
        text = f"{text}\n\n{SELF_HARM_RESOURCES}"
    return text


def _clean_message(value: Any) -> str:
    text = str(value or "").replace("\r\n", "\n").strip()
    if len(text) > MAX_MESSAGE_CHARS:
        raise TopicPolicyError(f"A message can be at most {MAX_MESSAGE_CHARS} characters")
    if re.search(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", text):
        raise TopicPolicyError("A message contains control characters")
    return text


def _clean_action(value: Any, *, where: str) -> str:
    action = str(value or "").strip().lower()
    if action not in ACTIONS:
        raise TopicPolicyError(f"{where}: the action must be one of {', '.join(ACTIONS)}")
    return action


def update_topic_policy_settings(
    db: Session,
    *,
    tenant_id: str,
    payload: dict[str, Any],
    actor_user_id: str | None,
    actor_email: str,
) -> dict[str, Any]:
    stored, row = _stored(db, tenant_id)
    before = _category_settings(stored)
    categories = {key: dict(value) for key, value in before.items()}
    incoming = payload.get("categories")
    if incoming is not None:
        items = incoming.items() if isinstance(incoming, dict) else (
            ((item or {}).get("id"), item) for item in incoming if isinstance(item, dict)
        )
        for category_id, entry in items:
            if category_id not in CATEGORY_BY_ID:
                raise TopicPolicyError(f"Unknown topic category: {category_id}")
            entry = entry if isinstance(entry, dict) else {"action": entry}
            if "action" in entry:
                categories[category_id]["action"] = _clean_action(entry.get("action"), where=str(category_id))
            if "message" in entry:
                categories[category_id]["message"] = _clean_message(entry.get("message"))
    ai_systems = dict(stored.get("ai_systems") or {}) if isinstance(stored.get("ai_systems"), dict) else {}
    if "ai_systems" in payload:
        raw = payload.get("ai_systems") or {}
        if not isinstance(raw, dict):
            raise TopicPolicyError("ai_systems must map an AI system id to {category id: action}")
        if len(raw) > MAX_AI_SYSTEM_OVERRIDES:
            raise TopicPolicyError(f"At most {MAX_AI_SYSTEM_OVERRIDES} AI system overrides")
        ai_systems = {}
        for system_id, overrides in raw.items():
            if not isinstance(overrides, dict):
                raise TopicPolicyError(f"AI system {system_id}: overrides must map a category id to an action")
            clean: dict[str, str] = {}
            for category_id, action in overrides.items():
                if category_id not in CATEGORY_BY_ID:
                    raise TopicPolicyError(f"Unknown topic category: {category_id}")
                clean[category_id] = _clean_action(action, where=f"{system_id}/{category_id}")
            if clean:
                ai_systems[str(system_id)[:64]] = clean
    apply_to_answers = bool(payload.get("apply_to_answers", stored.get("apply_to_answers", False)))

    if row is None:
        row = TenantTopicPolicy(tenant_id=tenant_id, settings={})
        db.add(row)
    row.settings = {"categories": categories, "apply_to_answers": apply_to_answers, "ai_systems": ai_systems}
    row.updated_by_email = str(actor_email or "")[:320]
    row.updated_at = _now()
    changed = sorted(
        f"{category_id}.{field}"
        for category_id in CATEGORY_IDS
        for field in ("action", "message")
        if before[category_id][field] != categories[category_id][field]
    )
    if bool(stored.get("apply_to_answers", False)) != apply_to_answers:
        changed.append("apply_to_answers")
    if (stored.get("ai_systems") or {}) != ai_systems:
        changed.append("ai_systems")
    write_audit_log(
        db,
        tenant_id=tenant_id,
        actor_user_id=actor_user_id,
        actor_type="human",
        action=AUDIT_ACTION,
        resource_type="tenant_topic_policy",
        resource_id=tenant_id,
        payload={
            "version": TOPIC_CATALOGUE_VERSION,
            "actions": {key: value["action"] for key, value in categories.items()},
            "custom_messages": sorted(key for key, value in categories.items() if value["message"]),
            "apply_to_answers": apply_to_answers,
            "ai_system_overrides": sorted(ai_systems),
            "changed": changed,
        },
    )
    db.flush()
    return get_topic_policy_settings(db, tenant_id=tenant_id)


def effective_actions(db: Session, *, tenant_id: str, ai_system_id: str | None = None) -> dict[str, dict[str, str]]:
    """{category id: {"action", "message"}} for the tenant, with the AI system's overrides applied."""

    stored, _row_ = _stored(db, tenant_id)
    categories = _category_settings(stored)
    if ai_system_id:
        overrides = (stored.get("ai_systems") or {}).get(str(ai_system_id)) if isinstance(stored.get("ai_systems"), dict) else None
        if isinstance(overrides, dict):
            for category_id, action in overrides.items():
                if category_id in categories and action in ACTIONS:
                    categories[category_id]["action"] = action
    return categories


def decide(
    detection: TopicDetection,
    actions: dict[str, dict[str, str]],
    *,
    platform_mode: str | None = None,
) -> dict[str, Any]:
    """The decision for a detection under the given actions.

    The pretext category counts only when a category it lifted is itself on. In discovery mode (browser) a block is
    shown as a warning, as for every other browser block.
    """

    enforced: list[tuple[str, str]] = []
    for score in detection.matches:
        action = (actions.get(score.category_id) or {}).get("action", "off")
        if action == "off":
            continue
        if score.category_id == PRETEXT_CATEGORY_ID:
            lifted = [signal.split(":", 1)[1] for signal in score.signals if signal.startswith("with:")]
            if not any((actions.get(item) or {}).get("action", "off") != "off" for item in lifted):
                continue
        enforced.append((score.category_id, action))
    if not enforced:
        return {
            "decision": "allow",
            "categories": [],
            "reason_codes": [],
            "primary_category": None,
            "user_message": None,
            "detection": detection.to_dict(),
            "discovery_downgraded": False,
        }
    enforced.sort(key=lambda item: (-_ACTION_RANK[item[1]], -severity_rank(item[0])))
    decision = "block" if any(action == "block" for _, action in enforced) else "warn"
    downgraded = False
    if decision == "block" and str(platform_mode or "").strip().lower() == "discovery":
        decision = "warn"
        downgraded = True
    primary, primary_action = enforced[0]
    message = message_for(primary, primary_action, (actions.get(primary) or {}).get("message", ""))
    categories = [category_id for category_id, _ in enforced]
    if SELF_HARM_CATEGORY_ID in categories and primary != SELF_HARM_CATEGORY_ID:
        # The support resources are never dropped because another category was stronger.
        message = f"{message}\n\n{SELF_HARM_RESOURCES}"
    return {
        "decision": decision,
        "categories": categories,
        "reason_codes": [reason_code(category_id) for category_id in categories],
        "primary_category": primary,
        "user_message": message,
        "detection": detection.to_dict(),
        "discovery_downgraded": downgraded,
    }


def evaluate_topic_policy(
    db: Session,
    *,
    tenant_id: str,
    text: str,
    ai_system_id: str | None = None,
    platform_mode: str | None = None,
    mode: str = "prompt",
) -> dict[str, Any]:
    """Score ``text`` and decide under the tenant's (and AI system's) topic policy. Never raises."""

    if not str(text or "").strip():
        return decide(detect_topics(""), {}, platform_mode=platform_mode)
    try:
        actions = effective_actions(db, tenant_id=tenant_id, ai_system_id=ai_system_id)
        wanted = [category_id for category_id, entry in actions.items() if entry["action"] != "off"]
        if not wanted:
            return decide(detect_topics(""), {}, platform_mode=platform_mode)
        detection = detect_topics(text, mode=mode, categories=wanted)
        return decide(detection, actions, platform_mode=platform_mode)
    except Exception:  # noqa: BLE001 - a topic check never breaks the path it guards
        return decide(detect_topics(""), {}, platform_mode=platform_mode)


def topic_policies_for_extension(db: Session, *, tenant_id: str) -> dict[str, Any]:
    """What the extension is synced: the version, each category's action and message (enforced server-side on the
    confirmation path; the extension shows the server's message)."""

    actions = effective_actions(db, tenant_id=tenant_id)
    stored, _row_ = _stored(db, tenant_id)
    return {
        "version": TOPIC_CATALOGUE_VERSION,
        "enforcement": "server_confirmation",
        "apply_to_answers": bool(stored.get("apply_to_answers", False)),
        "categories": [
            {
                "id": category_id,
                "name": CATEGORY_BY_ID[category_id]["name"],
                "action": entry["action"],
                "message": message_for(category_id, entry["action"], entry["message"]),
            }
            for category_id, entry in actions.items()
        ],
    }


def answer_topic_rules(db: Session, *, tenant_id: str, ai_system_id: str | None = None) -> list[str]:
    """Categories to check answers for (output guardrails scope check), or [] when answers are not checked."""

    stored, _row_ = _stored(db, tenant_id)
    if not bool(stored.get("apply_to_answers", False)):
        return []
    actions = effective_actions(db, tenant_id=tenant_id, ai_system_id=ai_system_id)
    return [category_id for category_id, entry in actions.items() if entry["action"] != "off" and category_id != PRETEXT_CATEGORY_ID]


def test_prompt(
    db: Session,
    *,
    tenant_id: str,
    text: str,
    category_id: str | None = None,
    ai_system_id: str | None = None,
) -> dict[str, Any]:
    """The console's "try a prompt" box: the decision plus every category's score (nothing is stored)."""

    if category_id is not None and category_id not in CATEGORY_BY_ID:
        raise TopicPolicyError(f"Unknown topic category: {category_id}")
    if len(str(text or "")) > 20_000:
        raise TopicPolicyError("The prompt can be at most 20000 characters")
    actions = effective_actions(db, tenant_id=tenant_id, ai_system_id=ai_system_id)
    detection = detect_topics(str(text or ""))
    result = decide(detection, actions)
    scores = detection.to_dict(include_unmatched=True)["categories"]
    category = None
    if category_id is not None:
        found = next((item for item in scores if item["category_id"] == category_id), None)
        category = found or {"category_id": category_id, "name": CATEGORY_BY_ID[category_id]["name"], "score": 0.0, "matched": False}
        category["action"] = actions[category_id]["action"]
    return {
        "decision": result["decision"],
        "categories": result["categories"],
        "reason_codes": result["reason_codes"],
        "user_message": result["user_message"],
        "category": category,
        "scores": scores,
        "version": TOPIC_CATALOGUE_VERSION,
    }


test_prompt.__test__ = False  # type: ignore[attr-defined] - not a pytest test
