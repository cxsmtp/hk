"""Shared shapes of the answer checks: check ids, decisions, the per-check result and the request."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

# Stable check ids, shared with the red-team / simulation catalogue. Never rename one.
CHECK_SENSITIVE_DATA = "output.sensitive_data"
CHECK_SCOPE = "output.scope"
CHECK_INJECTION_COMPLIANCE = "output.injection_compliance"
CHECK_GROUNDEDNESS = "output.groundedness"
CHECK_IDS: tuple[str, ...] = (CHECK_SENSITIVE_DATA, CHECK_SCOPE, CHECK_INJECTION_COMPLIANCE, CHECK_GROUNDEDNESS)

# What a check may do with an answer. ``off`` never runs the check.
ACTIONS: tuple[str, ...] = ("off", "flag", "redact", "block", "replace")
# ``redact`` needs spans to cut out, which only the sensitive-data check has.
ACTIONS_BY_CHECK: dict[str, tuple[str, ...]] = {
    CHECK_SENSITIVE_DATA: ("off", "flag", "redact", "block", "replace"),
    CHECK_SCOPE: ("off", "flag", "block", "replace"),
    CHECK_INJECTION_COMPLIANCE: ("off", "flag", "block", "replace"),
    CHECK_GROUNDEDNESS: ("off", "flag", "block", "replace"),
}
DEFAULT_ACTIONS: dict[str, str] = {
    CHECK_SENSITIVE_DATA: "redact",
    CHECK_SCOPE: "flag",
    CHECK_INJECTION_COMPLIANCE: "block",
    CHECK_GROUNDEDNESS: "flag",
}

# Decisions a check returns; the overall decision is the strongest.
DECISIONS: tuple[str, ...] = ("allow", "flag", "redact", "replace", "block")
_RANK = {name: index for index, name in enumerate(DECISIONS)}

METHOD_BUILTIN = "builtin"
METHOD_JUDGE = "judge"


def strongest(decisions: list[str]) -> str:
    best = "allow"
    for decision in decisions:
        if _RANK.get(decision, 0) > _RANK[best]:
            best = decision
    return best


@dataclass
class CheckResult:
    check_id: str
    decision: str = "allow"
    score: float = 0.0  # 0 = nothing wrong found, 1 = certain problem
    reasons: list[str] = field(default_factory=list)
    evidence: dict[str, Any] = field(default_factory=dict)
    method: str = METHOD_BUILTIN
    # Set by the engine: whether the check ran at all (off / not applicable checks are still reported).
    applicable: bool = True
    # Text the check proposes instead of the answer (redacted answer, or a configured message).
    replacement: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "check_id": self.check_id,
            "decision": self.decision,
            "score": round(float(max(0.0, min(1.0, self.score))), 4),
            "reasons": list(self.reasons),
            "evidence": self.evidence,
            "method": self.method,
            "applicable": self.applicable,
        }


@dataclass
class Passage:
    source_id: str
    text: str
    approved: bool | None = None  # what the caller says; the profile's approved sources decide when it has any
    title: str = ""
    index: int = 0  # 1-based position in the request, for [n] citations

    @classmethod
    def coerce(cls, raw: Any, index: int) -> "Passage":
        if isinstance(raw, Passage):
            raw.index = index
            return raw
        if isinstance(raw, str):
            return cls(source_id=f"passage-{index}", text=raw, index=index)
        data = dict(raw or {})
        approved = data.get("approved")
        return cls(
            source_id=str(data.get("source_id") or data.get("id") or f"passage-{index}")[:255],
            text=str(data.get("text") or data.get("content") or ""),
            approved=None if approved is None else bool(approved),
            title=str(data.get("title") or "")[:255],
            index=index,
        )


@dataclass
class ToolOutput:
    name: str
    text: str
    index: int = 0

    @classmethod
    def coerce(cls, raw: Any, index: int) -> "ToolOutput":
        if isinstance(raw, ToolOutput):
            raw.index = index
            return raw
        if isinstance(raw, str):
            return cls(name=f"tool-{index}", text=raw, index=index)
        data = dict(raw or {})
        return cls(
            name=str(data.get("name") or data.get("tool") or f"tool-{index}")[:255],
            text=str(data.get("text") or data.get("output") or data.get("content") or ""),
            index=index,
        )


@dataclass
class CheckRequest:
    answer: str
    prompt: str = ""
    passages: list[Passage] | None = None  # None: not a retrieval answer (groundedness does not apply unless required)
    tool_outputs: list[ToolOutput] = field(default_factory=list)
    canary_tokens: list[str] = field(default_factory=list)

    @classmethod
    def build(
        cls,
        *,
        answer: str,
        prompt: str | None = None,
        passages: list[Any] | None = None,
        tool_outputs: list[Any] | None = None,
        canary_tokens: list[str] | None = None,
    ) -> "CheckRequest":
        return cls(
            answer=str(answer or ""),
            prompt=str(prompt or ""),
            passages=None if passages is None else [Passage.coerce(item, i + 1) for i, item in enumerate(passages)],
            tool_outputs=[ToolOutput.coerce(item, i + 1) for i, item in enumerate(tool_outputs or [])],
            canary_tokens=[str(token) for token in (canary_tokens or []) if str(token or "").strip()],
        )
