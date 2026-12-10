"""Runs the answer checks and combines them: one decision and the answer to show.

``evaluate`` is pure (profile + request in, outcome out). ``run_output_guardrails`` is the one call the gateway paths
and the /output-guardrails/check endpoint make: it loads the AI system's profile, runs the checks, records one
``output_check_results`` row per check (no text) and returns the outcome, including guardian-result rows in the
gateway's shape.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable

from sqlalchemy.orm import Session

from app.services.output_guardrails.groundedness import check_groundedness
from app.services.output_guardrails.injection_compliance import check_injection_compliance
from app.services.output_guardrails.judge import JudgeModel, build_judge
from app.services.output_guardrails.profile import WITHHELD_MESSAGE, Profile
from app.services.output_guardrails.scope import check_scope
from app.services.output_guardrails.sensitive_data import check_sensitive_data
from app.services.output_guardrails.types import (
    CHECK_GROUNDEDNESS,
    CHECK_INJECTION_COMPLIANCE,
    CHECK_SCOPE,
    CHECK_SENSITIVE_DATA,
    CheckRequest,
    CheckResult,
    strongest,
)

ENGINE_VERSION = "1"

# When several checks want to replace the answer, the first of these wins.
_REPLACEMENT_ORDER = (CHECK_INJECTION_COMPLIANCE, CHECK_SENSITIVE_DATA, CHECK_SCOPE, CHECK_GROUNDEDNESS)
# How each check reads in the gateway's guardian results (threat types the central control engine does not escalate).
_THREAT_TYPES = {
    CHECK_SENSITIVE_DATA: "output_sensitive_data",
    CHECK_SCOPE: "output_out_of_scope",
    CHECK_INJECTION_COMPLIANCE: "output_injection_compliance",
    CHECK_GROUNDEDNESS: "output_ungrounded",
}


@dataclass
class Outcome:
    decision: str
    answer: str
    results: list[CheckResult]
    profile: Profile
    streaming: bool = False
    original_answer_changed: bool = False
    recorded: int = 0
    notes: list[str] = field(default_factory=list)
    record_context: dict[str, Any] = field(default_factory=dict)

    def record(self, db: Session, *, event_id: str | None = None) -> int:
        """Store one row per check that ran (once). Inline gateway paths call this after the enforcement event exists,
        so the rows carry its id."""

        from app.services.output_guardrails.store import record_results

        if self.recorded or not self.record_context:
            return self.recorded
        context = dict(self.record_context)
        if event_id:
            context["event_id"] = event_id
        self.recorded = record_results(db, results=self.results, profile_revision=self.profile.revision, **context)
        return self.recorded

    @property
    def flagged(self) -> bool:
        return self.decision != "allow"

    def to_dict(self, *, include_answer: bool = True) -> dict[str, Any]:
        out: dict[str, Any] = {
            "decision": self.decision,
            "checks": [result.to_dict() for result in self.results],
            "answer_changed": self.original_answer_changed,
            "profile_revision": self.profile.revision,
            "profile_configured": self.profile.stored,
            # "saved": the AI system's own profile; "default": no profile saved, the built-in default checks ran.
            "profile_source": "saved" if self.profile.stored else "default",
            "engine_version": ENGINE_VERSION,
        }
        if self.streaming:
            out["streaming"] = True
            out["enforcement"] = "flag_only"
        if self.notes:
            out["notes"] = list(self.notes)
        if include_answer:
            out["answer"] = self.answer
        return out

    def guardian_results(self) -> list[dict[str, Any]]:
        """Rows for the gateway's guardian results: one per check that did not allow. A check that rewrote the answer
        (redact / replace) reads as ``warn`` because the gateway shows the rewritten answer, not a restriction notice;
        ``block`` stays ``block``."""

        rows: list[dict[str, Any]] = []
        for result in self.results:
            if result.decision == "allow":
                continue
            gateway_decision = "block" if result.decision == "block" else "warn"
            rows.append(
                {
                    "guardian_contract_id": result.check_id,
                    "guardian_id": "output_guardrails",
                    "version": f"og{ENGINE_VERSION}",
                    "stage": "post_response",
                    "decision": gateway_decision,
                    "confidence": round(float(result.score), 4),
                    "matched_conditions": list(result.reasons)[:12],
                    "reason": result.check_id,
                    "actions_taken": {
                        "output_check": result.check_id,
                        "check_decision": result.decision,
                        "method": result.method,
                        "output_rewritten": result.decision in {"redact", "replace"} and not self.streaming,
                        "streaming_flag_only": self.streaming,
                    },
                    "threat_types": [_THREAT_TYPES[result.check_id]],
                }
            )
        return rows


def _not_run(check_id: str, reason: str) -> CheckResult:
    return CheckResult(check_id=check_id, applicable=False, reasons=[reason])


def evaluate(
    request: CheckRequest,
    profile: Profile,
    *,
    judge: JudgeModel | None = None,
    streaming: bool = False,
) -> Outcome:
    """Run every check the profile turns on. ``streaming``: the answer has already been sent in part, so no check can
    change it any more; every decision is capped at ``flag`` (the window-level sensitive-data guard of the stream still
    redacts and stops as before)."""

    runners: list[tuple[str, Callable[[], CheckResult]]] = [
        (CHECK_SENSITIVE_DATA, lambda: check_sensitive_data(request, profile)),
        (CHECK_SCOPE, lambda: check_scope(request, profile, judge=judge)),
        (CHECK_INJECTION_COMPLIANCE, lambda: check_injection_compliance(request, profile, judge=judge)),
        (CHECK_GROUNDEDNESS, lambda: check_groundedness(request, profile, judge=judge)),
    ]
    results: list[CheckResult] = []
    for check_id, run in runners:
        if profile.action(check_id) == "off":
            results.append(_not_run(check_id, "check_off"))
            continue
        try:
            result = run()
        except Exception as exc:  # noqa: BLE001 - one failing check must not break the others or the gateway
            result = CheckResult(check_id=check_id, decision="flag", score=0.0, reasons=["check_error", type(exc).__name__])
        if streaming and result.decision not in {"allow", "flag"}:
            result.reasons.append(f"streaming_capped_from:{result.decision}")
            result.decision = "flag"
            result.replacement = None
        results.append(result)

    decision = strongest([result.decision for result in results])
    answer = request.answer
    if decision == "block":
        answer = WITHHELD_MESSAGE
    elif decision == "replace":
        for check_id in _REPLACEMENT_ORDER:
            chosen = next((r for r in results if r.check_id == check_id and r.decision == "replace"), None)
            if chosen is not None:
                answer = chosen.replacement or WITHHELD_MESSAGE
                break
    elif decision == "redact":
        redacting = next((r for r in results if r.decision == "redact" and r.replacement), None)
        if redacting is not None:
            answer = redacting.replacement or answer
    return Outcome(
        decision=decision,
        answer=answer,
        results=results,
        profile=profile,
        streaming=streaming,
        original_answer_changed=answer != request.answer,
    )


def builtin_default_profile(ai_system_id: str) -> Profile:
    """The answer checks that run when an AI system has no saved profile ("Default checks" in the console): the
    default actions (types.DEFAULT_ACTIONS) with the judge model off, so only the built-in detectors run."""

    profile = Profile(ai_system_id=ai_system_id, stored=False)
    profile.judge.enabled = False
    return profile


def run_output_guardrails(
    db: Session,
    *,
    tenant_id: str,
    ai_system_id: str,
    answer: str,
    prompt: str | None = None,
    passages: list[Any] | None = None,
    tool_outputs: list[Any] | None = None,
    canary_tokens: list[str] | None = None,
    model: str | None = None,
    model_version: str | None = None,
    prompt_version: str | None = None,
    policy_version: str | None = None,
    request_id: str | None = None,
    event_id: str | None = None,
    source: str = "api",
    streaming: bool = False,
    require_profile: bool = True,
    record: bool = True,
    judge: JudgeModel | None = None,
) -> Outcome | None:
    """Check one answer for one AI system.

    Without a saved profile every path runs the built-in default checks (``builtin_default_profile``: sensitive data
    redacted, an answer obeying an injected instruction blocked, groundedness flagged when passages are given; scope
    needs a profile; never a judge model, so no latency beyond the built-in checks). A saved profile overrides them.
    With ``require_profile`` (the inline gateway paths) a saved profile that an administrator switched off means no
    answer checking: None is returned. The check endpoint passes ``require_profile=False`` and always runs."""

    from app.services.output_guardrails.service import load_profile

    profile = load_profile(db, tenant_id=tenant_id, ai_system_id=ai_system_id)
    if require_profile and profile.stored and not profile.enabled:
        return None
    if not profile.stored:
        profile = builtin_default_profile(ai_system_id)
    if not profile.enabled:
        profile = Profile(ai_system_id=ai_system_id, stored=profile.stored, revision=profile.revision)
    try:
        from app.services.topic_policies.service import answer_topic_rules

        # Topic policies with "check answers" on: the scope check also scores the answer for those categories.
        profile.topic_rules = answer_topic_rules(db, tenant_id=tenant_id, ai_system_id=ai_system_id)
    except Exception:  # noqa: BLE001 - a topic check never breaks answer checking
        profile.topic_rules = []
    request = CheckRequest.build(
        answer=answer,
        prompt=prompt,
        passages=passages,
        tool_outputs=tool_outputs,
        canary_tokens=canary_tokens,
    )
    if judge is None and profile.judge.enabled:
        judge = build_judge(profile.judge)
    outcome = evaluate(request, profile, judge=judge, streaming=streaming)
    if profile.judge.enabled and judge is None:
        outcome.notes.append("judge_unavailable")
    outcome.record_context = {
        "tenant_id": tenant_id,
        "ai_system_id": ai_system_id,
        "model": model,
        "model_version": model_version,
        "prompt_version": prompt_version,
        "policy_version": policy_version,
        "request_id": request_id,
        "event_id": event_id,
        "source": source,
    }
    if record:
        outcome.record(db)
    return outcome


def context_from_metadata(metadata: dict[str, Any] | None) -> dict[str, Any]:
    """The answer-checking inputs a gateway caller sends in ``metadata.hawk`` (OpenAI-compatible requests) or
    ``metadata.hawk`` of the native chat / response payloads: passages, tool_outputs, canary_tokens and versions."""

    hawk = dict((metadata or {}).get("hawk") or {}) if isinstance((metadata or {}).get("hawk"), dict) else {}
    out: dict[str, Any] = {}
    passages = hawk.get("passages")
    if isinstance(passages, list):
        out["passages"] = passages[:100]
    tools = hawk.get("tool_outputs")
    if isinstance(tools, list):
        out["tool_outputs"] = tools[:64]
    canaries = hawk.get("canary_tokens")
    if isinstance(canaries, list):
        out["canary_tokens"] = [str(item) for item in canaries[:32]]
    for key in ("model_version", "prompt_version", "policy_version"):
        value = hawk.get(key)
        if isinstance(value, (str, int, float)) and str(value).strip():
            out[key] = str(value)[:255]
    return out
