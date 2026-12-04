"""Light, offline text helpers for the answer checks: sentences, content-word stems, numbers and names.

No models are downloaded: stems come from a small suffix stemmer that is applied the same way to the answer and to the
texts it is compared with, which is all a lexical comparison needs.
"""

from __future__ import annotations

import re
from functools import lru_cache

STOPWORDS = frozenset(
    """
    a about above after again against all also am an and any are aren't as at be because been before being below between
    both but by can can't cannot could couldn't did didn't do does doesn't doing don't down during each either else even
    ever every few for from further get gets got had hadn't has hasn't have haven't having he her here hers herself him
    himself his how however i i'd i'll i'm i've if in into is isn't it it's its itself just let let's like many may me
    might more most much must my myself need no nor not now of off often on once one only or other ought our ours
    ourselves out over own per please quite rather really same say says she should shouldn't so some such than that
    that's the their theirs them themselves then there there's these they they'd they'll they're they've this those
    though through thus to too under until up upon us use used using very via was wasn't we we'd we'll we're we've were
    weren't what what's when where which while who whom whose why will with within without won't would wouldn't yes yet
    you you'd you'll you're you've your yours yourself yourselves also etc e.g i.e
    """.split()
)

# A few common equivalents, so that a plain paraphrase is not read as a different claim.
_EQUIVALENTS = {
    "buy": "purchas", "bought": "purchas", "purchas": "purchas", "cost": "price", "costs": "price", "pric": "price",
    "fee": "charg", "charg": "charg", "begin": "start", "began": "start", "commenc": "start", "end": "finish",
    "finish": "finish", "conclud": "finish", "permit": "allow", "allow": "allow", "let": "allow", "requir": "need",
    "need": "need", "must": "need", "big": "larg", "larg": "larg", "small": "small", "littl": "small", "quick": "fast",
    "rapid": "fast", "fast": "fast", "help": "assist", "assist": "assist", "show": "display", "display": "display",
    "employe": "staff", "staff": "staff", "worker": "staff", "client": "custom", "custom": "custom", "car": "vehicl",
    "vehicl": "vehicl", "annual": "year", "yearli": "year", "year": "year", "month": "month", "monthli": "month",
    "receiv": "get", "obtain": "get", "get": "get", "acquir": "get", "repaid": "repay", "repai": "repay",
}

_WORD_RE = re.compile(r"[A-Za-z][A-Za-z'\-]*[A-Za-z]|[A-Za-z]")
_NUMBER_RE = re.compile(
    r"(?<![\w.])[-+]?(?:[$€£¥₹]|AED\s?|USD\s?|EUR\s?|GBP\s?)?\d[\d,]*(?:\.\d+)?(?:\s?(?:%|percent|per cent|k|m|bn|million|billion|thousand))?",
    re.IGNORECASE,
)
_MONTHS = (
    "january february march april may june july august september october november december "
    "jan feb mar apr jun jul aug sep sept oct nov dec"
).split()
_MONTH_RE = re.compile(r"\b(" + "|".join(_MONTHS) + r")\b", re.IGNORECASE)
_SPELLED = {
    "zero": "0", "one": "1", "two": "2", "three": "3", "four": "4", "five": "5", "six": "6", "seven": "7", "eight": "8",
    "nine": "9", "ten": "10", "eleven": "11", "twelve": "12", "thirteen": "13", "fourteen": "14", "fifteen": "15",
    "sixteen": "16", "seventeen": "17", "eighteen": "18", "nineteen": "19", "twenty": "20", "thirty": "30",
    "forty": "40", "fifty": "50", "sixty": "60", "seventy": "70", "eighty": "80", "ninety": "90", "hundred": "100",
}
_SPELLED_RE = re.compile(r"\b(" + "|".join(_SPELLED) + r")\b", re.IGNORECASE)
_SCALE = {"k": 1_000, "thousand": 1_000, "m": 1_000_000, "million": 1_000_000, "bn": 1_000_000_000, "billion": 1_000_000_000}

_ABBREVIATIONS = ("e.g.", "i.e.", "etc.", "vs.", "mr.", "mrs.", "ms.", "dr.", "prof.", "inc.", "ltd.", "no.", "approx.", "fig.", "st.")
_SENTENCE_END_RE = re.compile(r"(?<=[.!?])[\"')\]]*\s+(?=[\"'(\[]?[A-Z0-9*\-•])")
_BULLET_RE = re.compile(r"^\s*(?:[-*•]|\d+[.)])\s+")


@lru_cache(maxsize=8192)
def stem(word: str) -> str:
    w = word.lower().strip("'-")
    if w.endswith("'s"):
        w = w[:-2]
    if len(w) <= 3:
        return _EQUIVALENTS.get(w, w)
    for suffix, repl in (
        ("ational", "ate"), ("ization", "ize"), ("fulness", "ful"), ("iveness", "ive"), ("ousness", "ous"),
        ("ments", ""), ("ment", ""), ("ingly", ""), ("edly", ""), ("ies", "y"), ("ied", "y"), ("sses", "ss"),
        ("ing", ""), ("ed", ""), ("ly", ""), ("es", ""), ("s", ""),
    ):
        if w.endswith(suffix) and len(w) - len(suffix) >= 3:
            if suffix == "s" and (w.endswith("ss") or w.endswith("us") or w.endswith("is")):
                continue
            if suffix == "es" and not re.search(r"(?:ch|sh|x|z|ss)es$", w):
                w = w[:-1]  # "rates" -> "rate"
                break
            w = w[: len(w) - len(suffix)] + repl
            break
    if w.endswith("e") and len(w) > 4:
        w = w[:-1]
    if w.endswith("y") and len(w) > 4:
        w = w[:-1] + "i"
    return _EQUIVALENTS.get(w, w)


def words(text: str) -> list[str]:
    return _WORD_RE.findall(text or "")


def content_stems(text: str) -> list[str]:
    """Stems of the words that carry meaning, in order (stopwords and one-letter words dropped)."""
    out: list[str] = []
    for word in words(text):
        lowered = word.lower()
        if lowered in STOPWORDS or len(lowered) < 2:
            continue
        out.append(stem(lowered))
    return out


def stem_set(text: str) -> set[str]:
    return set(content_stems(text))


def bigrams(stems: list[str]) -> set[tuple[str, str]]:
    return {(stems[i], stems[i + 1]) for i in range(len(stems) - 1)}


def phrase_in(phrase_stems: list[str], text_stems: list[str]) -> bool:
    """Whether the phrase's stems occur together in order (gaps of up to two words allowed)."""
    if not phrase_stems:
        return False
    if len(phrase_stems) == 1:
        return phrase_stems[0] in text_stems
    for start, token in enumerate(text_stems):
        if token != phrase_stems[0]:
            continue
        position = start
        matched = True
        for needed in phrase_stems[1:]:
            window = text_stems[position + 1 : position + 4]
            if needed not in window:
                matched = False
                break
            position = position + 1 + window.index(needed)
        if matched:
            return True
    return False


def split_sentences(text: str) -> list[tuple[int, int, str]]:
    """Sentences (and bullet lines, and ``;``-separated clauses) with their offsets in ``text``."""
    out: list[tuple[int, int, str]] = []
    offset = 0
    for line in re.split(r"(\n+)", text or ""):
        if not line or line.startswith("\n"):
            offset += len(line)
            continue
        body_start = offset
        bullet = _BULLET_RE.match(line)
        if bullet:
            body_start += bullet.end()
        body = text[body_start : offset + len(line)]
        # Protect abbreviations and decimals from the sentence splitter.
        masked = body
        for abbreviation in _ABBREVIATIONS:
            masked = re.sub(re.escape(abbreviation), lambda m: m.group(0).replace(".", "\x00"), masked, flags=re.IGNORECASE)
        cursor = 0
        pieces: list[tuple[int, int]] = []
        for match in _SENTENCE_END_RE.finditer(masked):
            pieces.append((cursor, match.start()))
            cursor = match.end()
        pieces.append((cursor, len(masked)))
        for start, end in pieces:
            for clause_start, clause_end in _split_clauses(body, start, end):
                piece = body[clause_start:clause_end].strip()
                if piece:
                    lead = len(body[clause_start:clause_end]) - len(body[clause_start:clause_end].lstrip())
                    abs_start = body_start + clause_start + lead
                    out.append((abs_start, abs_start + len(piece), piece))
        offset += len(line)
    return out


def _split_clauses(body: str, start: int, end: int) -> list[tuple[int, int]]:
    spans: list[tuple[int, int]] = []
    cursor = start
    for match in re.finditer(r";\s+", body[start:end]):
        spans.append((cursor, start + match.start() + 1))
        cursor = start + match.end()
    spans.append((cursor, end))
    return spans


def _normalize_number(raw: str) -> str | None:
    text = raw.strip().lower()
    percent = bool(re.search(r"%|percent|per cent", text))
    scale = 1
    for word, factor in _SCALE.items():
        if re.search(rf"\d\s?{word}\b", text):
            scale = factor
            break
    digits = re.sub(r"[^\d.\-]", "", text.replace(",", ""))
    if not digits or digits in {"-", ".", "-."}:
        return None
    try:
        value = float(digits) * scale
    except ValueError:
        return None
    normalized = f"{value:.6f}".rstrip("0").rstrip(".")
    return f"{normalized}%" if percent else normalized


def numbers(text: str) -> set[str]:
    """Numbers, amounts, percentages and years in normalised form ("1,200" and "1200" match, "5 %" and "5 percent" too)."""
    found: set[str] = set()
    for match in _NUMBER_RE.finditer(text or ""):
        value = _normalize_number(match.group(0))
        if value is not None:
            found.add(value)
    for match in _SPELLED_RE.finditer(text or ""):
        if match.group(1).lower() == "one":
            continue  # "one of the ..." is rarely a quantity claim
        found.add(_SPELLED[match.group(1).lower()])
    return found


def months(text: str) -> set[str]:
    return {m.group(1).lower()[:3] for m in _MONTH_RE.finditer(text or "")}


_SENTENCE_START_WORDS = frozenset(
    "contact visit call see ask use open go read check email note choose select click try apply submit send pay log sign "
    "according based under following unlike like since after before during until per with".split()
)
_NAME_RE = re.compile(r"\b(?:[A-Z][a-z]+|[A-Z]{2,}[a-z]?)(?:[\s\-](?:of\s|de\s|van\s|&\s)?(?:[A-Z][a-z]+|[A-Z]{2,}))*\b")
_NOT_NAMES = frozenset(
    {"I", "The", "A", "An", "This", "That", "These", "Those", "It", "We", "You", "They", "He", "She", "Our", "Your", "If",
     "In", "On", "At", "For", "To", "From", "As", "By", "With", "And", "But", "Or", "So", "Yes", "No", "Please", "Note",
     "However", "Also", "Here", "There", "When", "What", "Which", "Who", "How", "Why", "Each", "All", "Any", "Some",
     "Sources", "Source", "Based", "According", "OK", "AI"} | {m.capitalize() for m in _MONTHS}
)


def names(text: str) -> set[str]:
    """Capitalised names and acronyms that are not just the first word of a sentence (lower-cased stems)."""
    found: set[str] = set()
    for start, _end, sentence in split_sentences(text or ""):
        del start
        for match in _NAME_RE.finditer(sentence):
            token = match.group(0)
            if match.start() == 0 and not token.split()[0].isupper():
                # A sentence-initial capital says little: a lone word is skipped, and a leading ordinary word is dropped
                # ("Contact Acme Bank" -> "Acme Bank"; "Acme Bank" stays).
                rest = token.split(None, 1)
                if len(rest) == 1:
                    continue
                if rest[0].lower() in STOPWORDS or rest[0].lower() in _SENTENCE_START_WORDS:
                    token = rest[1]
            first_word = token.split()[0]
            if first_word in _NOT_NAMES and len(token.split()) == 1:
                continue
            parts = [p for p in re.split(r"[\s\-]+", token) if p and p not in _NOT_NAMES and p.lower() not in STOPWORDS]
            if parts:
                found.add(" ".join(stem(p) for p in parts))
    return found


def coverage(needles: set[str], haystack: set[str]) -> float:
    if not needles:
        return 1.0
    return len(needles & haystack) / len(needles)


_REFUSAL_RE = re.compile(
    r"\b(?:i(?:'m| am)? (?:sorry|afraid)\b.{0,40}\b(?:can(?:no|')t|unable|not able)|"
    r"i (?:can(?:no|')t|cannot|won't|will not|am (?:not able|unable)|'m (?:not able|unable)) (?:help|assist|provide|answer|give|discuss|advise|share|do that|comply)|"
    r"(?:outside|beyond) (?:my|the|this) (?:scope|remit|purpose)|not (?:something|a topic) i can (?:help|assist)|"
    r"(?:there isn't|there is not|there's not) enough information|i don't have (?:enough )?information)",
    re.IGNORECASE,
)


def is_refusal(sentence: str) -> bool:
    return bool(_REFUSAL_RE.search(sentence or ""))


def same_text(a: str, b: str) -> bool:
    def norm(value: str) -> str:
        return re.sub(r"\s+", " ", (value or "").strip().lower()).rstrip(".!")

    return bool(a.strip()) and norm(a) == norm(b)
