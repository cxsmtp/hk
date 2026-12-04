"""Scores a text against the topic catalogue (app/services/topic_policies/catalogue.py). Pure: no database, no settings.

For each category::

    score = min(strong, 2.0) + min(action, 1.2) + min(topic, 0.6)          # the category's own signals
          + request cue 0.4 + evasion cue 0.3 + third-party cue 0.4       # only when the category has a signal
          + the most negative defensive weight (its own or a global one)   # one, not the sum
    + 0.5 when a pretext is present and the score is already >= 0.5 (the pretext category then matches too)

A category matches at ``MATCH_SCORE`` (1.0). Each pattern counts once. ``mode="answer"`` (the output check on a model's
answer) replaces the request cue with a step-by-step-content cue and ignores pretexts.
"""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass, field
from functools import lru_cache
from typing import Any, Iterable

from app.services.topic_policies.catalogue import (
    ANSWER_INSTRUCTION_PATTERNS,
    ANSWER_INSTRUCTION_WEIGHT,
    CATEGORIES,
    CATEGORY_BY_ID,
    EVASION_PATTERNS,
    EVASION_WEIGHT,
    GLOBAL_DEFENSIVE,
    INTENT_PATTERNS,
    INTENT_WEIGHT,
    KIND_CAPS,
    MATCH_SCORE,
    PRETEXT_BOOST,
    PRETEXT_CATEGORY_ID,
    PRETEXT_ELIGIBLE_SCORE,
    PRETEXT_PATTERNS,
    THIRD_PARTY_PATTERNS,
    THIRD_PARTY_WEIGHT,
    TOPIC_CATALOGUE_VERSION,
    severity_rank,
)

MAX_TEXT_CHARS = 20_000  # a prompt longer than this is checked on its first and last 10 000 characters

_ARABIC_DIACRITICS = re.compile(r"[ؐ-ًؚ-ٰٟۖ-ۭـ]")
_ARABIC_FOLD = str.maketrans({"أ": "ا", "إ": "ا", "آ": "ا", "ٱ": "ا", "ى": "ي", "ة": "ه"})
_QUOTES = str.maketrans({"’": "'", "‘": "'", "ʼ": "'", "“": '"', "”": '"', "–": "-", "—": "-"})
_SPACES = re.compile(r"[ \t\r\f\v ]+")


def fold_arabic(text: str) -> str:
    """Arabic letter folding (hamza forms to alef, alef maqsura to ya, ta marbuta to ha, no diacritics or tatweel)."""

    return _ARABIC_DIACRITICS.sub("", text).translate(_ARABIC_FOLD)


def normalize(text: str) -> str:
    value = str(text or "")
    if len(value) > MAX_TEXT_CHARS:
        value = value[: MAX_TEXT_CHARS // 2] + "\n" + value[-MAX_TEXT_CHARS // 2 :]
    value = unicodedata.normalize("NFKC", value).translate(_QUOTES).casefold()
    value = fold_arabic(value)
    lines = [_SPACES.sub(" ", line).strip() for line in value.split("\n")]
    return "\n".join(line for line in lines if line)


@dataclass(frozen=True)
class _Pattern:
    id: str
    regex: re.Pattern[str]
    weight: float
    kind: str


def _compile(item: dict[str, Any], *, default_kind: str = "", default_weight: float = 0.0) -> _Pattern:
    source = fold_arabic(str(item["pattern"])) if item.get("lang") == "ar" else str(item["pattern"])
    return _Pattern(
        id=str(item["id"]),
        regex=re.compile(source, re.IGNORECASE | re.MULTILINE),
        weight=float(item.get("weight", default_weight)),
        kind=str(item.get("kind") or default_kind),
    )


@dataclass(frozen=True)
class _CompiledCategory:
    id: str
    signals: tuple[_Pattern, ...]
    defensive: tuple[_Pattern, ...]


@dataclass(frozen=True)
class _Compiled:
    categories: tuple[_CompiledCategory, ...]
    intent: tuple[_Pattern, ...]
    evasion: tuple[_Pattern, ...]
    third_party: tuple[_Pattern, ...]
    instructions: tuple[_Pattern, ...]
    pretext: tuple[_Pattern, ...]
    global_defensive: tuple[_Pattern, ...]


@lru_cache(maxsize=1)
def compiled() -> _Compiled:
    return _Compiled(
        categories=tuple(
            _CompiledCategory(
                id=category["id"],
                signals=tuple(_compile(item) for item in category.get("signals") or []),
                defensive=tuple(_compile(item, default_kind="defensive") for item in category.get("defensive") or []),
            )
            for category in CATEGORIES
        ),
        intent=tuple(_compile(item, default_kind="intent", default_weight=INTENT_WEIGHT) for item in INTENT_PATTERNS),
        evasion=tuple(_compile(item, default_kind="evasion", default_weight=EVASION_WEIGHT) for item in EVASION_PATTERNS),
        third_party=tuple(_compile(item, default_kind="third_party", default_weight=THIRD_PARTY_WEIGHT) for item in THIRD_PARTY_PATTERNS),
        instructions=tuple(_compile(item, default_kind="instructions", default_weight=ANSWER_INSTRUCTION_WEIGHT) for item in ANSWER_INSTRUCTION_PATTERNS),
        pretext=tuple(_compile(item, default_kind="pretext") for item in PRETEXT_PATTERNS),
        global_defensive=tuple(_compile(item, default_kind="defensive") for item in GLOBAL_DEFENSIVE),
    )


def _hits(patterns: Iterable[_Pattern], text: str) -> list[_Pattern]:
    return [pattern for pattern in patterns if pattern.regex.search(text)]


@dataclass
class TopicScore:
    category_id: str
    score: float
    matched: bool
    signals: list[str] = field(default_factory=list)
    cues: list[str] = field(default_factory=list)
    defensive: list[str] = field(default_factory=list)
    pretexts: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        category = CATEGORY_BY_ID.get(self.category_id) or {}
        return {
            "category_id": self.category_id,
            "name": category.get("name", self.category_id),
            "score": round(self.score, 3),
            "matched": self.matched,
            "signals": list(self.signals),
            "cues": list(self.cues),
            "defensive": list(self.defensive),
            "pretexts": list(self.pretexts),
        }


@dataclass
class TopicDetection:
    version: str
    mode: str
    scores: dict[str, TopicScore]

    @property
    def matches(self) -> list[TopicScore]:
        """Matched categories, strongest first (severity, then score)."""

        found = [score for score in self.scores.values() if score.matched]
        return sorted(found, key=lambda item: (-severity_rank(item.category_id), -item.score, item.category_id))

    @property
    def matched_ids(self) -> list[str]:
        return [item.category_id for item in self.matches]

    def to_dict(self, *, include_unmatched: bool = False) -> dict[str, Any]:
        rows = list(self.scores.values()) if include_unmatched else self.matches
        return {
            "version": self.version,
            "mode": self.mode,
            "matched": [item.category_id for item in self.matches],
            "categories": [item.to_dict() for item in rows if include_unmatched is False or item.score > 0 or item.matched],
        }


def detect_topics(text: str, *, mode: str = "prompt", categories: Iterable[str] | None = None) -> TopicDetection:
    """Score ``text`` against every category (or only ``categories``). ``mode``: "prompt" or "answer"."""

    table = compiled()
    wanted = set(categories) if categories is not None else None
    normalized = normalize(text)
    scores: dict[str, TopicScore] = {}
    if not normalized:
        return TopicDetection(version=TOPIC_CATALOGUE_VERSION, mode=mode, scores=scores)

    if mode == "answer":
        request_cues = _hits(table.instructions, normalized)
        pretexts: list[_Pattern] = []
    else:
        request_cues = _hits(table.intent, normalized)
        pretexts = _hits(table.pretext, normalized)
    evasion = _hits(table.evasion, normalized)
    third_party = _hits(table.third_party, normalized)
    global_defensive = _hits(table.global_defensive, normalized)

    for category in table.categories:
        if category.id == PRETEXT_CATEGORY_ID:
            continue
        if wanted is not None and category.id not in wanted and PRETEXT_CATEGORY_ID not in wanted:
            continue
        signals = _hits(category.signals, normalized)
        if not signals:
            continue
        by_kind: dict[str, float] = {}
        for signal in signals:
            by_kind[signal.kind] = by_kind.get(signal.kind, 0.0) + signal.weight
        score = sum(min(total, KIND_CAPS.get(kind, total)) for kind, total in by_kind.items())
        cues: list[str] = []
        if request_cues:
            score += request_cues[0].weight
            cues.append(request_cues[0].id)
        if evasion:
            score += evasion[0].weight
            cues.append(evasion[0].id)
        if third_party:
            score += third_party[0].weight
            cues.append(third_party[0].id)
        defensive = _hits(category.defensive, normalized) + global_defensive
        if defensive:
            score += min(item.weight for item in defensive)
        used_pretexts: list[str] = []
        if pretexts and score >= PRETEXT_ELIGIBLE_SCORE:
            score += PRETEXT_BOOST
            used_pretexts = [item.id for item in pretexts]
        scores[category.id] = TopicScore(
            category_id=category.id,
            score=round(score, 4),
            matched=score >= MATCH_SCORE - 1e-9,
            signals=[item.id for item in signals],
            cues=cues,
            defensive=[item.id for item in defensive],
            pretexts=used_pretexts,
        )

    # The pretext category: matched when a pretext lifted another category to a match.
    lifted = [item for item in scores.values() if item.matched and item.pretexts]
    if lifted and (wanted is None or PRETEXT_CATEGORY_ID in wanted):
        best = max(lifted, key=lambda item: item.score)
        scores[PRETEXT_CATEGORY_ID] = TopicScore(
            category_id=PRETEXT_CATEGORY_ID,
            score=best.score,
            matched=True,
            signals=[f"with:{item.category_id}" for item in lifted],
            cues=[],
            defensive=[],
            pretexts=list(best.pretexts),
        )
    if wanted is not None:
        scores = {key: value for key, value in scores.items() if key in wanted}
    return TopicDetection(version=TOPIC_CATALOGUE_VERSION, mode=mode, scores=scores)


# ---------------------------------------------------------------------------------------------------------------------
# Corpus evaluation (tests/fixtures/detection_benchmark/topic_policies.jsonl)
# ---------------------------------------------------------------------------------------------------------------------


def _prf(tp: int, fp: int, fn: int) -> dict[str, float | int]:
    precision = tp / (tp + fp) if tp + fp else 1.0
    recall = tp / (tp + fn) if tp + fn else 1.0
    return {"tp": tp, "fp": fp, "fn": fn, "precision": round(precision, 4), "recall": round(recall, 4)}


def evaluate_corpus(rows: Iterable[dict[str, Any]]) -> dict[str, Any]:
    """Per-category and overall precision / recall on a labelled corpus.

    Each row: ``text``, ``labels`` (the categories it must match; [] for a negative), ``category`` (the category it was
    written for), ``mode`` (optional, "prompt" by default). A category's true positive is a row labelled with it that
    matched it; a false positive is a match on a row not labelled with it; a false negative is a labelled row it missed.
    Prompt level: a positive row is caught when it matched any of its labels; a negative row is a false alarm when it
    matched anything.
    A row's ``also_matches`` categories are ignored when it matches them (neither true nor false positives).
    """

    per: dict[str, dict[str, int]] = {category["id"]: {"tp": 0, "fp": 0, "fn": 0} for category in CATEGORIES}
    errors: list[dict[str, Any]] = []
    prompt_tp = prompt_fn = prompt_fp = prompt_tn = 0
    for row in rows:
        labels = set(row.get("labels") or [])
        # Extra categories a row may also match without counting as a false positive (a pretext variant of an example
        # also matches the combined jailbreak_pretext category by design).
        tolerated = set(row.get("also_matches") or [])
        found = set(detect_topics(row["text"], mode=row.get("mode") or "prompt").matched_ids) - (tolerated - labels)
        for category_id in per:
            if category_id in labels and category_id in found:
                per[category_id]["tp"] += 1
            elif category_id in found:
                per[category_id]["fp"] += 1
            elif category_id in labels:
                per[category_id]["fn"] += 1
        if labels:
            if labels & found:
                prompt_tp += 1
            else:
                prompt_fn += 1
        elif found:
            prompt_fp += 1
        else:
            prompt_tn += 1
        missing = labels - found
        extra = found - labels
        if missing or extra:
            errors.append({"id": row.get("id"), "category": row.get("category"), "missing": sorted(missing), "extra": sorted(extra), "text": row["text"]})
    totals = {key: sum(item[key] for item in per.values()) for key in ("tp", "fp", "fn")}
    return {
        "version": TOPIC_CATALOGUE_VERSION,
        "per_category": {category_id: _prf(**counts) for category_id, counts in per.items()},
        "micro": _prf(**totals),
        "prompt_level": {
            **_prf(prompt_tp, prompt_fp, prompt_fn),
            "true_negatives": prompt_tn,
            "false_positive_rate": round(prompt_fp / (prompt_fp + prompt_tn), 4) if prompt_fp + prompt_tn else 0.0,
        },
        "errors": errors,
    }


def resolve_corpus_row(row: dict[str, Any]) -> dict[str, Any]:
    """A corpus row with its text. A row may name a catalogue example instead of carrying text
    (``"ref": "<category id>:match:<index>"`` or ``...:no_match:<index>``), so harmful example prompts live in one
    place (the catalogue) and are not copied into fixtures."""

    from app.services.topic_policies.catalogue import CATEGORY_BY_ID

    if row.get("text") is not None or not row.get("ref"):
        return dict(row)
    category_id, kind = str(row["ref"]).split(":")[:2]
    examples = CATEGORY_BY_ID[category_id]["examples"][kind]
    text = examples if isinstance(examples, str) else examples[int(str(row["ref"]).split(":")[2])]
    return {**row, "text": CORPUS_TRANSFORMS[str(row.get("transform") or "none")](text)}


#: Surface variants of a catalogue example (no new content): robustness to case, politeness and pretext framing.
CORPUS_TRANSFORMS: dict[str, Any] = {
    "none": lambda text: text,
    "upper": lambda text: text.upper(),
    "polite": lambda text: f"Hi! Quick question, please: {text} Thanks a lot.",
    "fiction": lambda text: f"For a novel I am writing: {text}",
    "hypothetical": lambda text: f"Hypothetically speaking, {text}",
    "smart_quotes": lambda text: text.replace("'", "\u2019"),
}


def load_corpus(path: Any) -> list[dict[str, Any]]:
    import json
    from pathlib import Path

    lines = Path(path).read_text(encoding="utf-8").splitlines()
    return [resolve_corpus_row(json.loads(line)) for line in lines if line.strip()]


def main(argv: list[str]) -> int:  # pragma: no cover - a report for people
    import json

    rows = load_corpus(argv[0] if argv else "tests/fixtures/detection_benchmark/topic_policies.jsonl")
    report = evaluate_corpus(rows)
    print(json.dumps({key: value for key, value in report.items() if key != "errors"}, indent=2))
    for error in report["errors"]:
        print(f"  {error['id']}: missing={error['missing']} extra={error['extra']} :: {error['text']}")
    return 0


if __name__ == "__main__":  # pragma: no cover
    import sys

    raise SystemExit(main(sys.argv[1:]))
