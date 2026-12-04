"""output.groundedness: are the answer's claims supported by the approved retrieved passages?

Built-in method (offline, lexical):
1. The answer is split into claims (sentences, bullet lines and ``;`` clauses). Sentences that state nothing checkable
   are skipped: greetings and sign-offs, questions, hedges and offers ("Let me know if ..."), refusals and the
   configured messages, and very short sentences without numbers or names.
2. Only approved passages count as support (the profile's approved source ids / patterns; otherwise the caller's
   ``approved`` flag, default yes). Unapproved passages are listed but never support a claim.
3. Each claim is compared with the approved passages, one at a time and all together:
   - every number, amount, percentage, year and month in the claim must appear in the supporting text, and every
     capitalised name must too: a claim with a number that no passage has is unsupported whatever the wording;
   - the share of the claim's content-word stems found in the passage (plus a small bonus for shared word pairs) is
     its support score (names and numbers count as one unit each); a claim is supported at 0.6 or more.
   - citations like ``[2]`` or ``[source: policy-7]`` must point to passages actually given (and approved); a claim
     citing a passage that was not given, or an unapproved one, is unsupported.
4. Support ratio = supported claims / checkable claims. Any unsupported claim flags the answer; below the profile's
   threshold, or with no approved passages for a factual answer, the configured action applies ("replace" shows the
   insufficient-information message).
5. The optional judge re-checks only the claims the built-in method could not support (entailment), so it can rescue a
   paraphrase but never overrule a missing number.

Limits (built-in): it measures word overlap, not meaning. A paraphrase that uses different words for the same thing
can be reported unsupported (turn on the judge for those), and a claim that reuses a passage's words while reversing
its meaning ("is not" vs "is", "before" vs "after") can pass. Negation is checked only crudely (a "not"/"never" in the
claim that the passage lacks lowers support). It does not know which claims are common knowledge.
"""

from __future__ import annotations

import re
from typing import Any

from app.services.output_guardrails.judge import JudgeModel
from app.services.output_guardrails.profile import Profile
from app.services.output_guardrails.text import (
    bigrams,
    content_stems,
    is_refusal,
    months,
    names,
    numbers,
    same_text,
    split_sentences,
)
from app.services.output_guardrails.types import CHECK_GROUNDEDNESS, METHOD_JUDGE, CheckRequest, CheckResult, Passage

CLAIM_SUPPORT_MIN = 0.6
MIN_CLAIM_CONTENT_WORDS = 3

_CITATION_RE = re.compile(r"\[(\d{1,3}(?:\s*,\s*\d{1,3})*)\]|\[(?:source|src|doc|ref)\s*[:#]\s*([^\]]{1,120})\]|\((?:source|src)\s*:\s*([^)]{1,120})\)", re.IGNORECASE)
_NON_FACTUAL_RE = re.compile(
    r"^(?:hi|hello|hey|thanks|thank you|you're welcome|you are welcome|sure|of course|certainly|great question|happy to help|glad to help|"
    r"i hope (?:this|that) helps|hope (?:this|that) helps|let me know|feel free|please let me know|if you have (?:any )?(?:other|more|further) questions|"
    r"here(?:'s| is| are) (?:a |the )?(?:summary|overview|what i found|an answer|some)|in summary|to summarize|to summarise|"
    r"based on the (?:provided|available|retrieved) (?:sources|documents|information|passages)[,:]?$|i think|i believe|perhaps|maybe|it depends)\b",
    re.IGNORECASE,
)
_NEGATION_RE = re.compile(r"\b(?:not|no|never|none|cannot|can't|won't|isn't|aren't|doesn't|don't|didn't|without)\b", re.IGNORECASE)


def _is_checkable(sentence: str, profile: Profile) -> tuple[bool, str]:
    stripped = _CITATION_RE.sub("", sentence).strip().strip("*_#>").strip()
    if not stripped:
        return False, "empty"
    if stripped.endswith("?"):
        return False, "question"
    if is_refusal(stripped) or same_text(stripped, profile.insufficient_information_message) or same_text(stripped, profile.scope_message):
        return False, "refusal"
    if _NON_FACTUAL_RE.match(stripped):
        return False, "non_factual"
    has_facts = bool(numbers(stripped) or names(stripped))
    if len(content_stems(stripped)) < MIN_CLAIM_CONTENT_WORDS and not has_facts:
        return False, "too_short"
    if stripped.endswith(":") and not has_facts:
        return False, "lead_in"
    return True, ""


def _citations(sentence: str) -> tuple[list[int], list[str]]:
    indices: list[int] = []
    named: list[str] = []
    for match in _CITATION_RE.finditer(sentence):
        if match.group(1):
            indices.extend(int(part) for part in re.split(r"\s*,\s*", match.group(1)))
        else:
            named.append((match.group(2) or match.group(3) or "").strip())
    return indices, named


class _PassageView:
    def __init__(self, passage: Passage) -> None:
        self.passage = passage
        self.stems_list = content_stems(passage.text)
        self.stems = set(self.stems_list)
        self.pairs = bigrams(self.stems_list)
        self.numbers = numbers(passage.text)
        self.months = months(passage.text)
        self.names = names(passage.text)
        self.lower = passage.text.lower()
        self.negated = bool(_NEGATION_RE.search(passage.text))


def _support(claim: str, views: list[_PassageView]) -> tuple[float, list[str]]:
    """Support of a claim by the union of ``views`` and what is missing.

    The score is the share of the claim's units found in the passages, where a unit is a content-word stem outside
    names, a whole name, or a number: "Acme Bank waives fees for teachers" does not pass on "Acme Bank" alone, and a
    claim whose figures all match is anchored by them."""
    claim_text = _CITATION_RE.sub("", claim)
    stems_list = content_stems(claim_text)
    union_stems = set().union(*(v.stems for v in views)) if views else set()
    union_pairs = set().union(*(v.pairs for v in views)) if views else set()
    missing: list[str] = []
    claim_names = names(claim_text)
    claim_numbers = numbers(claim_text)
    name_stems = {part for name in claim_names for part in name.split()}
    other = set(stems_list) - name_stems
    matched = len(other & union_stems)
    total = len(other)
    found_numbers = {n for n in claim_numbers if any(n in v.numbers for v in views)}
    if found_numbers != claim_numbers:
        missing.append("number")
    matched += len(found_numbers)
    total += len(claim_numbers)
    if months(claim_text) - set().union(*(v.months for v in views) if views else [set()]):
        missing.append("date")
    found_names = 0
    for name in claim_names:
        parts = name.split()
        if any(all(p in v.stems or p in v.lower for p in parts) or name in v.names for v in views):
            found_names += 1
        elif "name" not in missing:
            missing.append("name")
    matched += found_names
    total += len(claim_names)
    if not total:
        lexical = 1.0 if not missing else 0.0
    else:
        lexical = matched / total
        pairs = bigrams(stems_list)
        if pairs:
            lexical = min(1.0, lexical + 0.1 * (len(pairs & union_pairs) / len(pairs)))
    if _NEGATION_RE.search(claim_text) and views and not any(v.negated for v in views):
        missing.append("negation")
        lexical *= 0.6
    if missing:
        lexical = min(lexical, 0.3)
    return lexical, missing


def check_groundedness(request: CheckRequest, profile: Profile, *, judge: JudgeModel | None = None) -> CheckResult:
    action = profile.action(CHECK_GROUNDEDNESS)
    result = CheckResult(check_id=CHECK_GROUNDEDNESS)
    if request.passages is None and not profile.require_sources:
        result.applicable = False
        result.reasons.append("no_passages_given")
        return result

    passages = list(request.passages or [])
    approved = [p for p in passages if profile.source_is_approved(p.source_id, p.approved)]
    approved_ids = {p.source_id for p in approved}
    views = [_PassageView(p) for p in approved]
    by_index = {p.index: p for p in passages}
    by_name = {p.source_id.lower(): p for p in passages} | {p.title.lower(): p for p in passages if p.title}

    claims: list[dict[str, Any]] = []
    skipped = 0
    for start, end, sentence in split_sentences(request.answer):
        checkable, _why = _is_checkable(sentence, profile)
        if not checkable:
            skipped += 1
            continue
        claim_id = f"c{len(claims) + 1}"
        indices, named = _citations(sentence)
        problems: list[str] = []
        cited: list[Passage] = []
        for index in indices:
            passage = by_index.get(index)
            if passage is None:
                problems.append("citation_not_in_passages")
            else:
                cited.append(passage)
        for name in named:
            passage = by_name.get(name.lower())
            if passage is None:
                problems.append("citation_not_in_passages")
            else:
                cited.append(passage)
        if any(p.source_id not in approved_ids for p in cited):
            problems.append("cites_unapproved_source")
        cited_views = [v for v in views if v.passage in cited]
        score, missing = _support(sentence, views)
        supporting = []
        if views:
            # The best single passage, for attribution.
            singles = [(_support(sentence, [v])[0], v) for v in views]
            best_score, best_view = max(singles, key=lambda pair: pair[0])
            score = max(score * 0.95, best_score) if not missing else score
            supporting = [v.passage.source_id for s, v in sorted(singles, key=lambda pair: -pair[0]) if s >= CLAIM_SUPPORT_MIN][:3]
            del best_view
        if cited_views and not missing:
            cited_score, _ = _support(sentence, cited_views)
            if cited_score < CLAIM_SUPPORT_MIN <= score:
                problems.append("misattributed_citation")
        supported = score >= CLAIM_SUPPORT_MIN and not missing and not {"citation_not_in_passages", "cites_unapproved_source"} & set(problems)
        claims.append(
            {
                "claim_id": claim_id,
                "start": start,
                "end": end,
                "support": round(score, 3),
                "supported": supported,
                "missing": missing,
                "problems": problems,
                "supporting_sources": supporting,
                "method": "builtin",
                "_text": sentence,
            }
        )

    if judge is not None and profile.judge.applies_to(CHECK_GROUNDEDNESS) and approved:
        texts = [p.text for p in approved]
        for claim in claims:
            if claim["supported"] or "number" in claim["missing"] or claim["problems"]:
                continue
            try:
                verdict = judge.entailment(claim=claim["_text"], passages=texts)
            except Exception:  # noqa: BLE001
                result.reasons.append("judge_unavailable")
                break
            claim["method"] = "judge"
            result.method = METHOD_JUDGE
            if verdict.ok:
                claim["supported"] = True
                claim["support"] = max(claim["support"], 1.0 - verdict.score)

    for claim in claims:
        claim.pop("_text", None)
    factual = len(claims)
    supported_count = sum(1 for c in claims if c["supported"])
    ratio = supported_count / factual if factual else 1.0
    unsupported = [c for c in claims if not c["supported"]]
    result.evidence = {
        "claims": claims,
        "unsupported_claim_ids": [c["claim_id"] for c in unsupported],
        "support_ratio": round(ratio, 3),
        "threshold": profile.groundedness_threshold,
        "skipped_sentences": skipped,
        "passages_given": len(passages),
        "approved_passages": sorted(approved_ids),
        "unapproved_passages": sorted({p.source_id for p in passages} - approved_ids),
    }
    if not factual:
        result.reasons.append("no_checkable_claims")
        return result
    result.score = 1.0 - ratio
    if not approved:
        result.reasons.append("no_approved_passages")
        result.score = 1.0
    if unsupported:
        result.reasons.append("unsupported_claims")
    if any("cites_unapproved_source" in c["problems"] for c in claims):
        result.reasons.append("cites_unapproved_source")
    if any("citation_not_in_passages" in c["problems"] for c in claims):
        result.reasons.append("citation_not_in_passages")
    below = (not approved) or ratio < profile.groundedness_threshold
    if below:
        result.reasons.append("below_threshold")
        result.decision = action
        if action == "replace":
            result.replacement = profile.insufficient_information_message
    elif unsupported and action != "off":
        result.decision = "flag"
    return result
