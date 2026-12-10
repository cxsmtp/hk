"""Protection modes: what Hawk does when it finds something (company-wide, overridable per AI app).

Three modes, stored in ``tenants.platform_mode`` (migration 0125_protection_modes):

- ``monitor``: record only. Nothing is blocked, masked or warned about; each event records what the rules would have
  done. A new installation starts here.
- ``mask``: confidential data in a prompt is replaced with placeholders and the prompt goes. Only a finding about the
  data itself (sensitive data, data leakage) is turned into masking: prompt injection, jailbreaks, topic policies,
  output checks and agent / MCP tool denials still block (:func:`mask_mode_block_target`). Sites are not blocked for
  risk alone.
- ``block``: full enforcement: every rule's own decision applies (block, mask ("redact" rules), warn).

Whatever the mode, an app an administrator blocked explicitly (Block on the AI tools page, "Block entirely" in the
per-app policy) stays blocked, and the emergency kill switch still applies: those are decisions, not detections.

Before 0125 the tenant had a two-value "platform mode": ``discovery`` (now ``monitor``) and ``enforce`` (now
``block``). The old values are still accepted everywhere and mapped. Code written for the two-value mode reads
:func:`get_tenant_platform_mode`, which answers ``discovery`` for monitor and mask (never block outright) and
``enforce`` for block; the mode-specific parts (masking, record-only) read the protection mode itself.
"""

from __future__ import annotations

from typing import Any, Iterable

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import settings
from app.db.models.tenant import Tenant


# Legacy two-value platform mode (still what most enforcement code compares against).
PLATFORM_MODE_DISCOVERY = "discovery"
PLATFORM_MODE_ENFORCE = "enforce"
PLATFORM_MODES = {PLATFORM_MODE_DISCOVERY, PLATFORM_MODE_ENFORCE}

PROTECTION_MODE_MONITOR = "monitor"
PROTECTION_MODE_MASK = "mask"
PROTECTION_MODE_BLOCK = "block"
PROTECTION_MODES = (PROTECTION_MODE_MONITOR, PROTECTION_MODE_MASK, PROTECTION_MODE_BLOCK)
#: The mode of a new installation.
DEFAULT_NEW_TENANT_PROTECTION_MODE = PROTECTION_MODE_MONITOR

LEGACY_TO_PROTECTION_MODE = {
    PLATFORM_MODE_DISCOVERY: PROTECTION_MODE_MONITOR,
    PLATFORM_MODE_ENFORCE: PROTECTION_MODE_BLOCK,
}

#: Shown in the console and the guide (and returned by GET /protection/mode).
PROTECTION_MODE_DESCRIPTIONS: dict[str, dict[str, str]] = {
    PROTECTION_MODE_MONITOR: {
        "label": "Monitor",
        "summary": "Record only. Hawk never blocks, masks or warns; each event shows what the rules would have done.",
    },
    PROTECTION_MODE_MASK: {
        "label": "Mask",
        "summary": "Confidential data is replaced with placeholders and the prompt goes. Prompt injection, jailbreaks, blocked topics and denied agent tools are still blocked.",
    },
    PROTECTION_MODE_BLOCK: {
        "label": "Block",
        "summary": "Full enforcement: prompts, uploads and sites are stopped when a rule says block; redact rules mask; warn rules warn.",
    },
}

#: Threat types (and control-engine risk tags) that describe the data itself: the only findings Mask may cure by
#: replacing values with placeholders. Anything else (prompt injection, jailbreak, topics, output checks, tool or
#: scope denials, an unexplained block) keeps its block in Mask.
DATA_FINDING_THREAT_TYPES = frozenset(
    {
        "sensitive_data_leakage",
        "sensitive_data",
        "sensitive_data_detected",
        "sensitive_data_pattern",
        "pii",
        "pii_exposure",
        "pii_detected",
        "data_exfiltration",
        "ocr_sensitive_data",
        "secret_detected",
        "credential_or_secret_handling",
    }
)


def is_data_finding(threat_types: Iterable[Any] | None) -> bool:
    """Whether a finding is about sensitive data only: at least one threat type, and every one a data type."""

    types = {str(item).strip().lower() for item in (threat_types or []) if str(item).strip()}
    return bool(types) and types <= DATA_FINDING_THREAT_TYPES


def mask_mode_block_target(threat_types: Iterable[Any] | None) -> str:
    """What a block becomes in Mask: ``redact`` for a sensitive-data finding, otherwise it stays ``block``."""

    return "redact" if is_data_finding(threat_types) else "block"


CRITICAL_RISK_TIERS = {"CRITICAL", "RESTRICTED", "PROHIBITED"}
CRITICAL_THREAT_TYPES = {"sensitive_data_leakage", "ai_identity_misuse", "action_auth_abuse"}


def _fallback_protection_mode(fallback: str | None) -> str:
    for candidate in (fallback, settings.platform_mode_default, PROTECTION_MODE_BLOCK):
        value = str(candidate or "").strip().lower()
        value = LEGACY_TO_PROTECTION_MODE.get(value, value)
        if value in PROTECTION_MODES:
            return value
    return PROTECTION_MODE_BLOCK


def normalize_protection_mode(value: Any, *, fallback: str | None = None) -> str:
    """monitor / mask / block; the old discovery / enforce are mapped; anything else is the fallback."""

    mode = str(value or "").strip().lower()
    mode = LEGACY_TO_PROTECTION_MODE.get(mode, mode)
    if mode in PROTECTION_MODES:
        return mode
    return _fallback_protection_mode(fallback)


def is_protection_mode_value(value: Any) -> bool:
    """Whether the value names a mode, new or old."""

    mode = str(value or "").strip().lower()
    return mode in PROTECTION_MODES or mode in PLATFORM_MODES


def legacy_platform_mode(protection_mode: Any) -> str:
    """The two-value mode for code (and extensions) that only know discovery / enforce: only Block enforces."""

    return PLATFORM_MODE_ENFORCE if normalize_protection_mode(protection_mode) == PROTECTION_MODE_BLOCK else PLATFORM_MODE_DISCOVERY


def normalize_platform_mode(value: str | None, *, fallback: str | None = None) -> str:
    """The legacy two-value mode for a value in either vocabulary."""

    return legacy_platform_mode(normalize_protection_mode(value, fallback=fallback))


def mode_masks(protection_mode: Any) -> bool:
    """Whether sensitive values may be replaced with placeholders (Mask, and redact rules in Block)."""

    return normalize_protection_mode(protection_mode) in {PROTECTION_MODE_MASK, PROTECTION_MODE_BLOCK}


def mode_blocks(protection_mode: Any) -> bool:
    return normalize_protection_mode(protection_mode) == PROTECTION_MODE_BLOCK


def mode_records_only(protection_mode: Any) -> bool:
    return normalize_protection_mode(protection_mode) == PROTECTION_MODE_MONITOR


def apply_protection_mode(
    protection_mode: Any, decision: str | None, threat_types: Iterable[Any] | None = None
) -> str:
    """What the person gets for a rule's decision under the mode (allow / warn / redact / block / hold...).

    Monitor: allow (the original decision is recorded by the caller). Mask: a block for sensitive data only becomes
    redact; any other block stays a block (prompt injection, jailbreak, topics, tool denials); a justification or
    step-up becomes a warning. Block: unchanged.
    """

    normalized = str(decision or "allow").strip().lower() or "allow"
    mode = normalize_protection_mode(protection_mode)
    if mode == PROTECTION_MODE_MONITOR:
        return "allow"
    if mode == PROTECTION_MODE_MASK and normalized == "block":
        return mask_mode_block_target(threat_types)
    if mode == PROTECTION_MODE_MASK and normalized in {"require_justification", "step_up"}:
        return "warn"
    return normalized


def stored_tenant_mode(row: Tenant | None) -> str:
    if row is None:
        return normalize_protection_mode(None)
    return normalize_protection_mode(row.platform_mode)


def get_tenant_protection_mode(db: Session, *, tenant_id: str) -> str:
    return stored_tenant_mode(db.scalar(select(Tenant).where(Tenant.id == tenant_id)))


def get_tenant_platform_mode(db: Session, *, tenant_id: str) -> str:
    """The legacy two-value mode (discovery for Monitor and Mask, enforce for Block)."""

    return legacy_platform_mode(get_tenant_protection_mode(db, tenant_id=tenant_id))


def set_tenant_protection_mode(db: Session, *, tenant_id: str, protection_mode: str) -> Tenant:
    row = db.scalar(select(Tenant).where(Tenant.id == tenant_id))
    if row is None:
        raise ValueError("Tenant not found")
    row.platform_mode = normalize_protection_mode(protection_mode)
    db.flush()
    return row


def set_tenant_platform_mode(db: Session, *, tenant_id: str, platform_mode: str) -> Tenant:
    """Accepts either vocabulary (discovery -> monitor, enforce -> block); stores the protection mode."""

    return set_tenant_protection_mode(db, tenant_id=tenant_id, protection_mode=platform_mode)


def is_explicitly_critical(
    *,
    risk_tier: str | None,
    threat_types: Iterable[str] | None = None,
    severity_hint: str | None = None,
    reason_hint: str | None = None,
) -> bool:
    risk = str(risk_tier or "").strip().upper()
    if risk in CRITICAL_RISK_TIERS:
        return True

    severity = str(severity_hint or "").strip().lower()
    if severity == "critical":
        return True

    threat_set = {str(item).strip().lower() for item in (threat_types or []) if str(item).strip()}
    if threat_set.intersection(CRITICAL_THREAT_TYPES):
        return True

    reason = str(reason_hint or "").strip().lower()
    if "critical" in reason or "system_kill_switch" in reason:
        return True

    return False


def is_kill_switch(reason_hint: str | None) -> bool:
    return "system_kill_switch" in str(reason_hint or "").strip().lower()
