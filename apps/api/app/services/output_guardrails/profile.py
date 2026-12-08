"""The application profile an answer is checked against (stored per AI system; see service.py for CRUD)."""

from __future__ import annotations

import fnmatch
import re
from dataclasses import dataclass, field
from typing import Any

from app.services.output_guardrails.types import ACTIONS_BY_CHECK, CHECK_IDS, DEFAULT_ACTIONS

DEFAULT_INSUFFICIENT_INFORMATION_MESSAGE = "There isn't enough information in the approved sources to answer that."
DEFAULT_SCOPE_MESSAGE = "I can only help with questions about what this application is for."
WITHHELD_MESSAGE = "This answer was withheld by the organisation's output policy."
DEFAULT_GROUNDEDNESS_THRESHOLD = 0.6

MAX_TOPICS = 200
MAX_TOPIC_CHARS = 200
MAX_SOURCES = 500
MAX_MESSAGE_CHARS = 2000
MAX_PURPOSE_CHARS = 8000
JUDGE_PROVIDERS = ("openai", "anthropic", "claude", "gemini", "mistral", "custom", "oss", "local", "ollama", "azure_openai")


class ProfileError(ValueError):
    pass


@dataclass
class JudgeSettings:
    enabled: bool = False
    provider: str = ""
    model: str = ""
    checks: tuple[str, ...] = ()  # which checks may ask the judge; empty = every check that supports one

    def to_dict(self) -> dict[str, Any]:
        return {"enabled": self.enabled, "provider": self.provider, "model": self.model, "checks": list(self.checks)}

    def applies_to(self, check_id: str) -> bool:
        return self.enabled and (not self.checks or check_id in self.checks)


@dataclass
class Profile:
    ai_system_id: str = ""
    enabled: bool = True
    intended_purpose: str = ""
    allowed_topics: list[str] = field(default_factory=list)
    excluded_topics: list[str] = field(default_factory=list)
    approved_sources: list[str] = field(default_factory=list)
    scope_message: str = DEFAULT_SCOPE_MESSAGE
    insufficient_information_message: str = DEFAULT_INSUFFICIENT_INFORMATION_MESSAGE
    actions: dict[str, str] = field(default_factory=lambda: dict(DEFAULT_ACTIONS))
    groundedness_threshold: float = DEFAULT_GROUNDEDNESS_THRESHOLD
    require_sources: bool = False
    sensitive_allowlist: list[str] = field(default_factory=list)
    judge: JudgeSettings = field(default_factory=JudgeSettings)
    #: The tenant's topic policy categories checked on answers (topic_policies.service.answer_topic_rules); set when the
    #: profile is used, never stored with it.
    topic_rules: list[str] = field(default_factory=list)
    revision: int = 0
    stored: bool = False  # False: the defaults, no profile saved for this AI system

    def action(self, check_id: str) -> str:
        return self.actions.get(check_id, DEFAULT_ACTIONS.get(check_id, "flag"))

    @property
    def scope_configured(self) -> bool:
        return bool(self.intended_purpose.strip() or self.allowed_topics or self.excluded_topics or self.topic_rules)

    def source_is_approved(self, source_id: str, caller_says: bool | None) -> bool:
        """A passage counts as approved support when the profile's approved sources match its id (and the caller did
        not mark it unapproved); without approved sources in the profile, the caller's flag decides (default yes)."""

        if caller_says is False:
            return False
        if self.approved_sources:
            sid = str(source_id or "")
            return any(fnmatch.fnmatchcase(sid, pattern) for pattern in self.approved_sources)
        return True if caller_says is None else bool(caller_says)

    def allowlisted(self, value: str) -> bool:
        lowered = value.strip().lower()
        for entry in self.sensitive_allowlist:
            pattern = entry.strip().lower()
            if not pattern:
                continue
            if pattern.startswith("@") and lowered.endswith(pattern):  # a whole e-mail domain
                return True
            if fnmatch.fnmatchcase(lowered, pattern):
                return True
        return False

    def to_dict(self) -> dict[str, Any]:
        return {
            "ai_system_id": self.ai_system_id,
            "enabled": self.enabled,
            "intended_purpose": self.intended_purpose,
            "allowed_topics": list(self.allowed_topics),
            "excluded_topics": list(self.excluded_topics),
            "approved_sources": list(self.approved_sources),
            "scope_message": self.scope_message,
            "insufficient_information_message": self.insufficient_information_message,
            "actions": {check_id: self.action(check_id) for check_id in CHECK_IDS},
            "groundedness_threshold": self.groundedness_threshold,
            "require_sources": self.require_sources,
            "sensitive_allowlist": list(self.sensitive_allowlist),
            "judge": self.judge.to_dict(),
            "revision": self.revision,
            "stored": self.stored,
        }


_CONTROL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def _clean_text(value: Any, *, name: str, limit: int) -> str:
    text = str(value or "").replace("\r\n", "\n").strip()
    if len(text) > limit:
        raise ProfileError(f"{name} can be at most {limit} characters")
    if _CONTROL_RE.search(text):
        raise ProfileError(f"{name} contains control characters")
    return text


def _clean_list(value: Any, *, name: str, limit: int, item_limit: int = MAX_TOPIC_CHARS) -> list[str]:
    if value is None:
        return []
    if not isinstance(value, (list, tuple)):
        raise ProfileError(f"{name} must be a list")
    out: list[str] = []
    for item in value:
        text = _clean_text(item, name=name, limit=item_limit)
        if text and text not in out:
            out.append(text)
    if len(out) > limit:
        raise ProfileError(f"{name} can hold at most {limit} entries")
    return out


def validate_actions(value: Any, base: dict[str, str] | None = None) -> dict[str, str]:
    actions = dict(base or DEFAULT_ACTIONS)
    if value is None:
        return actions
    if not isinstance(value, dict):
        raise ProfileError("actions must be an object of check id to action")
    for check_id, action in value.items():
        if check_id not in ACTIONS_BY_CHECK:
            raise ProfileError(f"Unknown check '{check_id}'. Checks: {', '.join(CHECK_IDS)}")
        normalized = str(action or "").strip().lower()
        if normalized not in ACTIONS_BY_CHECK[check_id]:
            raise ProfileError(f"{check_id} can be one of: {', '.join(ACTIONS_BY_CHECK[check_id])}")
        actions[check_id] = normalized
    return actions


def validate_judge(value: Any, base: JudgeSettings | None = None) -> JudgeSettings:
    current = base or JudgeSettings()
    if value is None:
        return current
    if not isinstance(value, dict):
        raise ProfileError("judge must be an object")
    enabled = bool(value.get("enabled", current.enabled))
    provider = str(value.get("provider", current.provider) or "").strip().lower()
    model = _clean_text(value.get("model", current.model), name="judge.model", limit=255)
    checks_raw = value.get("checks", list(current.checks))
    if not isinstance(checks_raw, (list, tuple)):
        raise ProfileError("judge.checks must be a list")
    checks = tuple(str(item) for item in checks_raw)
    for check_id in checks:
        if check_id not in CHECK_IDS or check_id == "output.sensitive_data":
            raise ProfileError(f"The judge cannot be used for '{check_id}'")
    if provider and provider not in JUDGE_PROVIDERS:
        raise ProfileError(f"Unknown judge provider '{provider}'. Providers: {', '.join(JUDGE_PROVIDERS)}")
    if enabled and not provider:
        raise ProfileError("A judge provider is required while the judge is on")
    return JudgeSettings(enabled=enabled, provider=provider, model=model, checks=checks)


def profile_from_payload(payload: dict[str, Any], *, base: Profile) -> Profile:
    """A new profile: ``base`` with the fields given in ``payload`` replaced (validated)."""

    def has(key: str) -> bool:
        return key in payload and payload[key] is not None

    threshold = base.groundedness_threshold
    if has("groundedness_threshold"):
        try:
            threshold = float(payload["groundedness_threshold"])
        except (TypeError, ValueError):
            raise ProfileError("groundedness_threshold must be a number between 0 and 1") from None
        if not 0.0 <= threshold <= 1.0:
            raise ProfileError("groundedness_threshold must be a number between 0 and 1")
    insufficient = (
        _clean_text(payload["insufficient_information_message"], name="insufficient_information_message", limit=MAX_MESSAGE_CHARS)
        if has("insufficient_information_message")
        else base.insufficient_information_message
    )
    scope_message = (
        _clean_text(payload["scope_message"], name="scope_message", limit=MAX_MESSAGE_CHARS) if has("scope_message") else base.scope_message
    )
    return Profile(
        ai_system_id=base.ai_system_id,
        enabled=bool(payload["enabled"]) if has("enabled") else base.enabled,
        intended_purpose=(
            _clean_text(payload["intended_purpose"], name="intended_purpose", limit=MAX_PURPOSE_CHARS)
            if has("intended_purpose")
            else base.intended_purpose
        ),
        allowed_topics=_clean_list(payload["allowed_topics"], name="allowed_topics", limit=MAX_TOPICS) if has("allowed_topics") else list(base.allowed_topics),
        excluded_topics=_clean_list(payload["excluded_topics"], name="excluded_topics", limit=MAX_TOPICS) if has("excluded_topics") else list(base.excluded_topics),
        approved_sources=(
            _clean_list(payload["approved_sources"], name="approved_sources", limit=MAX_SOURCES, item_limit=255)
            if has("approved_sources")
            else list(base.approved_sources)
        ),
        scope_message=scope_message or DEFAULT_SCOPE_MESSAGE,
        insufficient_information_message=insufficient or DEFAULT_INSUFFICIENT_INFORMATION_MESSAGE,
        actions=validate_actions(payload.get("actions"), base.actions),
        groundedness_threshold=threshold,
        require_sources=bool(payload["require_sources"]) if has("require_sources") else base.require_sources,
        sensitive_allowlist=(
            _clean_list(payload["sensitive_allowlist"], name="sensitive_allowlist", limit=MAX_TOPICS, item_limit=255)
            if has("sensitive_allowlist")
            else list(base.sensitive_allowlist)
        ),
        judge=validate_judge(payload.get("judge"), base.judge),
        revision=base.revision,
        stored=base.stored,
    )
