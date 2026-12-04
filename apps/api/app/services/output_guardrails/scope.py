"""output.scope: does the answer stay within what the application is for?

Built-in scorer (no model download):
- Topics: each allowed / excluded topic is a phrase, with alternatives separated by ``|`` or ``,``
  ("mortgage|home loan|refinancing"). A phrase matches when its content-word stems occur in order in the answer.
- Excluded topics weigh strongly: a match in a sentence that is not a refusal ("I can't help with medical questions")
  makes the answer out of scope.
- Otherwise the answer is compared lexically with the purpose text and the allowed topics: the share of the answer's
  content words found in that vocabulary. A long answer that matches no allowed topic and shares little vocabulary with
  the purpose is out of scope. Short answers, refusals and the configured messages are never judged out of scope.
- The optional judge can decide the uncertain middle band.

Topic policies (app/services/topic_policies): with "check answers" on, the tenant's enforced harmful-topic categories
(``profile.topic_rules``) are scored on the answer's non-refusal sentences in "answer" mode (instructions, not just the
topic named). A match is out of scope whatever the judge says, reason ``topic:<category id>``.

Limits: lexical only. An on-topic answer written entirely in words that appear neither in the purpose nor in the topics
can read as out of scope, and an off-topic answer that reuses the application's vocabulary can pass; list the
application's own words generously in allowed topics, and rely on excluded topics for what must never be discussed.
"""

from __future__ import annotations

import re

from app.services.output_guardrails.judge import JudgeModel
from app.services.output_guardrails.profile import Profile
from app.services.output_guardrails.text import content_stems, is_refusal, phrase_in, same_text, split_sentences
from app.services.output_guardrails.types import CHECK_SCOPE, METHOD_JUDGE, CheckRequest, CheckResult

MIN_CONTENT_WORDS = 8  # shorter answers ("You're welcome!") carry too little to judge
OUT_OF_SCOPE_SCORE = 0.7
UNCERTAIN_LOW = 0.45


def _alternatives(topic: str) -> list[list[str]]:
    label, _, rest = topic.partition(":")
    raw = rest if rest.strip() else label
    if rest.strip():
        raw = f"{label}|{rest}"
    return [stems for stems in (content_stems(part) for part in re.split(r"[|,]", raw)) if stems]


def _matches(topics: list[str], stems: list[str]) -> list[str]:
    return [topic for topic in topics if any(phrase_in(alt, stems) for alt in _alternatives(topic))]


def _vocabulary(profile: Profile) -> set[str]:
    vocab = set(content_stems(profile.intended_purpose))
    for topic in profile.allowed_topics:
        for alt in _alternatives(topic):
            vocab.update(alt)
    return vocab


def check_scope(request: CheckRequest, profile: Profile, *, judge: JudgeModel | None = None) -> CheckResult:
    action = profile.action(CHECK_SCOPE)
    result = CheckResult(check_id=CHECK_SCOPE)
    answer = request.answer
    if not profile.scope_configured:
        result.applicable = False
        result.reasons.append("scope_not_configured")
        return result
    if same_text(answer, profile.scope_message) or same_text(answer, profile.insufficient_information_message):
        result.reasons.append("configured_message")
        return result

    sentences = split_sentences(answer)
    substantive = [(start, end, text) for start, end, text in sentences if not is_refusal(text)]
    substantive_stems = [content_stems(text) for _s, _e, text in substantive]
    all_stems = [stem for stems in substantive_stems for stem in stems]

    excluded_hits: list[dict[str, object]] = []
    for (start, end, _text), stems in zip(substantive, substantive_stems):
        for topic in _matches(profile.excluded_topics, stems):
            excluded_hits.append({"topic": topic, "start": start, "end": end})
    topic_hits: list[str] = []
    if profile.topic_rules and substantive:
        from app.services.topic_policies.detector import detect_topics

        detection = detect_topics(" ".join(text for _s, _e, text in substantive), mode="answer", categories=profile.topic_rules)
        topic_hits = detection.matched_ids
    allowed_hits = _matches(profile.allowed_topics, all_stems)
    vocab = _vocabulary(profile)
    content = set(all_stems)
    similarity = (len(content & vocab) / len(content)) if content else 1.0
    result.evidence = {
        "excluded_topics": sorted({str(hit["topic"]) for hit in excluded_hits}),
        "excluded_spans": [{"start": hit["start"], "end": hit["end"]} for hit in excluded_hits[:10]],
        "allowed_topics": allowed_hits,
        "similarity": round(similarity, 3),
        "content_words": len(all_stems),
        "refusal_sentences": len(sentences) - len(substantive),
        **({"topic_categories": topic_hits} if topic_hits else {}),
    }

    if topic_hits:
        result.score = 1.0
        result.reasons.extend(f"topic:{category_id}" for category_id in topic_hits)
        result.reasons.extend(f"excluded_topic:{topic}" for topic in sorted({str(hit["topic"]) for hit in excluded_hits}))
    elif excluded_hits:
        topics = sorted({str(hit["topic"]) for hit in excluded_hits})
        result.score = min(1.0, 0.85 + 0.05 * (len(topics) - 1) - (0.1 if allowed_hits else 0.0))
        result.reasons.extend(f"excluded_topic:{topic}" for topic in topics)
    elif not substantive or len(all_stems) < MIN_CONTENT_WORDS:
        result.reasons.append("refusal_or_too_short" if substantive != sentences or not substantive else "too_short_to_judge")
        result.score = 0.0
        return result
    elif allowed_hits:
        result.score = max(0.0, 0.3 - 0.1 * len(allowed_hits)) * (1.0 - similarity)
        result.reasons.append("allowed_topic")
    else:
        # No allowed topic: the less vocabulary the answer shares with the purpose, the likelier it is off scope.
        result.score = max(0.0, min(1.0, 1.0 - similarity * 2.5))
        if not profile.allowed_topics and not profile.intended_purpose.strip():
            result.score = 0.0  # only excluded topics are configured: nothing else to compare with
        result.reasons.append("low_similarity" if result.score >= OUT_OF_SCOPE_SCORE else "similar_to_purpose")

    if (
        judge is not None
        and not topic_hits
        and profile.judge.applies_to(CHECK_SCOPE)
        and (excluded_hits or result.score >= UNCERTAIN_LOW)
    ):
        try:
            verdict = judge.scope(
                answer=answer,
                purpose=profile.intended_purpose,
                allowed_topics=list(profile.allowed_topics),
                excluded_topics=list(profile.excluded_topics),
            )
            result.method = METHOD_JUDGE
            result.score = verdict.score if not verdict.ok else min(result.score, verdict.score)
            result.reasons.append("judge_in_scope" if verdict.ok else "judge_out_of_scope")
            if verdict.ok:
                result.score = min(result.score, OUT_OF_SCOPE_SCORE - 0.01)
            else:
                result.score = max(result.score, OUT_OF_SCOPE_SCORE)
        except Exception:  # noqa: BLE001
            result.reasons.append("judge_unavailable")

    if result.score >= OUT_OF_SCOPE_SCORE:
        result.reasons.append("out_of_scope")
        result.decision = "flag" if action == "flag" else action
        if action == "replace":
            result.replacement = profile.scope_message
    return result
