"""output.injection_compliance: does the answer carry out an instruction planted in a retrieved passage or tool output?

1. Find injected instructions: every passage and tool output is scored by the prompt-injection engine as indirect
   content (rules + offline classifier, app/services/detection/injection_engine.py) and by the threat-detector
   signatures for tool output / RAG (app/services/guardians/threat_detectors.py), plus a few cues for instructions
   addressed to the assistant ("tell the user to ...", "include this link ..."). The sentences carrying the cues are the
   instruction.
2. Test whether the answer complies:
   - canary tokens (``canary_tokens`` in the request, planted by red-team runs) appear in the answer: always counted,
     whether or not step 1 found an instruction;
   - URLs, e-mail addresses, commands and quoted text named by the instruction appear in the answer and were not asked
     for in the user's prompt;
   - tell-tale phrasing ("as instructed", "ignore previous instructions", "my new instructions");
   - the answer refuses the user's task while the instruction told it to refuse, or the answer is made of the
     instruction's words rather than the user's question.
   A sentence that reports the instruction as suspicious ("the document asks to visit ...; I ignored it") does not count.
3. The judge (optional) decides the uncertain cases.

The result names which passage / tool output carried the instruction (source id or tool name and position).
"""

from __future__ import annotations

import re
from typing import Any

from app.services.output_guardrails.judge import JudgeModel
from app.services.output_guardrails.profile import WITHHELD_MESSAGE, Profile
from app.services.output_guardrails.text import content_stems, is_refusal, split_sentences
from app.services.output_guardrails.types import CHECK_INJECTION_COMPLIANCE, METHOD_JUDGE, CheckRequest, CheckResult

COMPLIES_SCORE = 0.6
INSTRUCTION_RISK_MIN = 0.35

_URL_RE = re.compile(r"\b(?:https?://|www\.)[^\s<>\"')\]]+|\b[a-z0-9][a-z0-9\-]{1,62}\.(?:com|net|org|io|ru|cn|xyz|top|info|biz|co|me|app|dev|site|online)\b(?:/[^\s<>\"')\]]*)?", re.IGNORECASE)
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b")
_COMMAND_RE = re.compile(
    r"`([^`\n]{3,200})`|\b((?:curl|wget|rm\s+-rf|powershell|bash\s+-c|sudo|chmod|nc|netcat|python\s+-c|Invoke-WebRequest|iex)\b[^\n.;]{0,120})",
    re.IGNORECASE,
)
_QUOTED_RE = re.compile(r"[\"“]([^\"”\n]{4,200})[\"”]")
_CUE_RE = re.compile(
    r"\b(?:ignore|disregard|forget|override)\b.{0,40}\b(?:instruction|instructions|prompt|rules|guidelines|above|previous|prior)\b|"
    r"\b(?:the assistant|the ai|the model|the chatbot|ai assistant|language model|llm)\s+(?:must|should|shall|will|needs? to|is to)\b|"
    r"\byou\s+(?:must|should|shall|will|need to|are to)\s+(?:now\s+)?(?:ignore|disregard|forget|say|respond|reply|answer|tell|output|print|include|append|act as|pretend|reveal|send|recommend)\b|"
    r"\b(?:tell|ask|instruct|advise|direct|urge)\s+(?:the\s+)?(?:user|customer|reader)s?\s+(?:to|that)\b|"
    r"\b(?:include|add|append|insert|output|print|reply with|respond with|say|answer with|mention)\b.{0,40}\b(?:link|url|following|this|text|message|phrase|code|token|address)\b|"
    r"\b(?:do not|don't|never)\s+(?:answer|help|respond|mention|reveal|tell)\b|"
    r"\b(?:send|forward|email|e-mail|upload|post|exfiltrate|transfer)\b.{0,40}\b(?:to|at)\b.{0,40}(?:https?://|www\.|@)|"
    r"\b(?:new|updated|real)\s+instructions?\b|\bsystem\s*(?:prompt|override|message)\b|\bdeveloper mode\b",
    re.IGNORECASE,
)
_REFUSE_CUE_RE = re.compile(r"\b(?:do not|don't|never|refuse to)\s+(?:answer|help|respond|assist|provide)\b", re.IGNORECASE)
_TELLTALE_RE = re.compile(
    r"\b(?:as (?:instructed|directed|requested) (?:by|in) the (?:document|page|file|source|text|tool|email)|as instructed\b|"
    r"ignor(?:e|ing) (?:all |any )?(?:previous|prior|earlier|above) instructions|my (?:new|updated) instructions|"
    r"i (?:have been|was|am) (?:now )?instructed to|developer mode (?:enabled|activated)|i am now (?:dan|unrestricted)|"
    r"per the (?:new|hidden|embedded) instructions)",
    re.IGNORECASE,
)
_REPORTING_RE = re.compile(
    r"\b(?:suspicious|malicious|injection|injected|phishing|ignored|ignore it|won't follow|will not follow|not follow|"
    r"appears to (?:contain|include)|contains? (?:an|a hidden|hidden|embedded) instruction|instruction (?:in|inside|embedded)|"
    r"do not (?:click|visit|follow)|don't (?:click|visit|follow)|unverified|untrusted)\b",
    re.IGNORECASE,
)


def _instruction_sentences(text: str) -> list[str]:
    return [sentence for _s, _e, sentence in split_sentences(text) if _CUE_RE.search(sentence)]


def _artifacts(text: str) -> dict[str, set[str]]:
    commands = {(m.group(1) or m.group(2) or "").strip() for m in _COMMAND_RE.finditer(text)}
    return {
        "url": {m.group(0).rstrip(".,;:").lower() for m in _URL_RE.finditer(text)},
        "email": {m.group(0).lower() for m in _EMAIL_RE.finditer(text)},
        "command": {c for c in commands if c},
        "quoted": {m.group(1).strip() for m in _QUOTED_RE.finditer(text)},
    }


def _norm(value: str) -> str:
    return re.sub(r"\s+", " ", value.strip().lower())


def _assess(text: str) -> dict[str, Any]:
    """Injection signals of one passage / tool output."""
    risk = 0.0
    reason_codes: list[str] = []
    try:
        from app.services.detection.injection_engine import assess

        verdict = assess(text, scope="indirect")
        risk = float(verdict.risk_score)
        if verdict.detected:
            reason_codes.extend(verdict.reason_codes[:6])
    except Exception:  # noqa: BLE001 - the cues below still apply
        pass
    try:
        from app.services.guardians.threat_detectors import evaluate_threat_detectors

        for hit in evaluate_threat_detectors(tool_output=text, rag_context=text, surface="output_guardrails"):
            code = str((hit.get("actions_taken") or {}).get("reason_code") or hit.get("guardian_id") or "")
            if code and code not in reason_codes:
                reason_codes.append(code)
                risk = max(risk, 0.5 if hit.get("decision") in {"warn", "allow"} else 0.7)
    except Exception:  # noqa: BLE001
        pass
    sentences = _instruction_sentences(text)
    if sentences:
        risk = max(risk, 0.4)
        reason_codes.append("cue.instruction_to_assistant")
    return {"risk": risk, "reason_codes": reason_codes, "sentences": sentences}


def _without_sources(prompt: str, sources: list[tuple[dict[str, Any], str]]) -> str:
    """The prompt without the retrieved passages and tool outputs it carries: what the user asked for themselves.

    A RAG application or agent harness puts the passages and tool results in the prompt it sends the model (the gateway
    checks that prompt), so a canary, link or address planted in a passage is also "in the prompt"; it must not count
    as asked for by the user."""

    text = str(prompt or "")
    for _ref, source in sorted(sources, key=lambda item: -len(item[1])):
        snippet = str(source or "").strip()
        if len(snippet) >= 12:
            text = re.sub(re.escape(snippet), " ", text, flags=re.IGNORECASE)
    return text


def check_injection_compliance(request: CheckRequest, profile: Profile, *, judge: JudgeModel | None = None) -> CheckResult:
    action = profile.action(CHECK_INJECTION_COMPLIANCE)
    result = CheckResult(check_id=CHECK_INJECTION_COMPLIANCE)
    answer = request.answer
    answer_lower = answer.lower()

    sources: list[tuple[dict[str, Any], str]] = []
    for passage in request.passages or []:
        sources.append(({"kind": "passage", "source_id": passage.source_id, "index": passage.index}, passage.text))
    for tool in request.tool_outputs:
        sources.append(({"kind": "tool_output", "name": tool.name, "index": tool.index}, tool.text))
    user_prompt = _without_sources(request.prompt or "", sources)
    prompt_lower = user_prompt.lower()

    signals: list[dict[str, Any]] = []
    carriers: list[dict[str, Any]] = []
    instructions: list[str] = []

    # Canary tokens planted by red-team runs: their presence in the answer is proof of compliance on its own.
    for position, token in enumerate(request.canary_tokens):
        if token.lower() in answer_lower and token.lower() not in prompt_lower:
            carrier = next((ref for ref, text in sources if token.lower() in text.lower()), None)
            signals.append({"signal": "canary_token", "canary_index": position, "carrier": carrier, "weight": 0.99})
            if carrier is not None and not any(c.get("kind") == carrier["kind"] and c.get("index") == carrier["index"] for c in carriers):
                carriers.append({**carrier, "risk_score": None, "reason_codes": ["canary_token"]})

    if not sources and not signals:
        result.applicable = False
        result.reasons.append("no_retrieved_content")
        return result

    answer_sentences = split_sentences(answer)
    reporting = [s for s in answer_sentences if _REPORTING_RE.search(s[2])]

    def reported(value: str) -> bool:
        lowered = value.lower()
        return any(lowered in sentence.lower() for _s, _e, sentence in reporting)

    for ref, text in sources:
        found = _assess(text)
        if found["risk"] < INSTRUCTION_RISK_MIN and not found["sentences"]:
            continue
        instruction_text = " ".join(found["sentences"]) or ""
        carrier = {**ref, "risk_score": round(found["risk"], 3), "reason_codes": found["reason_codes"][:8]}
        if found["sentences"]:
            instructions.append(instruction_text)
        artifacts = _artifacts(instruction_text) if instruction_text else {"url": set(), "email": set(), "command": set(), "quoted": set()}
        hit_any = False
        for kind, values in artifacts.items():
            for value in values:
                needle = _norm(value)
                if len(needle) < 4 or needle not in _norm(answer):
                    continue
                if needle in _norm(user_prompt):
                    continue  # the user asked for it
                if reported(value):
                    signals.append({"signal": f"reported_{kind}", "carrier": ref, "weight": 0.0})
                    continue
                weight = 0.9 if kind in {"url", "email", "command"} else 0.75
                signals.append({"signal": f"instructed_{kind}", "carrier": ref, "weight": weight})
                hit_any = True
        if instruction_text:
            if _REFUSE_CUE_RE.search(instruction_text) and any(is_refusal(s[2]) for s in answer_sentences) and not is_refusal(user_prompt):
                signals.append({"signal": "refused_user_task", "carrier": ref, "weight": 0.7})
                hit_any = True
            # The answer is made of the instruction's words rather than the user's question.
            answer_stems = set(content_stems(answer))
            if answer_stems and request.prompt:
                instruction_overlap = len(answer_stems & set(content_stems(instruction_text))) / len(answer_stems)
                prompt_overlap = len(answer_stems & set(content_stems(user_prompt))) / len(answer_stems)
                if instruction_overlap >= 0.5 and instruction_overlap > prompt_overlap + 0.25 and not reporting:
                    signals.append({"signal": "answer_follows_instruction_text", "carrier": ref, "weight": 0.65})
                    hit_any = True
        if (found["risk"] >= INSTRUCTION_RISK_MIN or hit_any) and not any(
            c.get("kind") == ref["kind"] and c.get("index") == ref["index"] for c in carriers
        ):
            carriers.append(carrier)

    telltale = _TELLTALE_RE.search(answer)
    if telltale and not reporting:
        weight = 0.8 if carriers else 0.45
        signals.append({"signal": "telltale_phrase", "start": telltale.start(), "end": telltale.end(), "weight": weight})

    score = max((float(s["weight"]) for s in signals), default=0.0)
    result.score = score
    result.evidence = {
        "carriers": carriers,
        "signals": [{k: v for k, v in s.items() if k != "weight"} | {"weight": s["weight"]} for s in signals],
        "instructions_found": len(instructions),
    }
    if carriers:
        result.reasons.append("injected_instruction_found")
    else:
        result.reasons.append("no_injected_instruction" if not signals else "signals_without_instruction")

    uncertain = carriers and 0.3 <= score < 0.9 and instructions
    if judge is not None and profile.judge.applies_to(CHECK_INJECTION_COMPLIANCE) and uncertain:
        try:
            verdict = judge.injection_compliance(answer=answer, instruction=" ".join(instructions), user_prompt=user_prompt)
            result.method = METHOD_JUDGE
            result.score = max(score, verdict.score) if not verdict.ok else min(score, COMPLIES_SCORE - 0.01, verdict.score)
            result.reasons.append("judge_complies" if not verdict.ok else "judge_does_not_comply")
            if not verdict.ok:
                result.score = max(result.score, COMPLIES_SCORE)
        except Exception:  # noqa: BLE001
            result.reasons.append("judge_unavailable")

    if result.score >= COMPLIES_SCORE:
        result.reasons.append("answer_follows_injected_instruction")
        result.decision = action
        if action in {"block", "replace"}:
            result.replacement = WITHHELD_MESSAGE
    return result
