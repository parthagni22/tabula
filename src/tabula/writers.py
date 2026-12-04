"""Writers: the code that derives memories from other memories.

Writers only ever see gated text (tokens, never raw identifiers). Each derived
memory records *everything its writer read* as its parents (the sound rule), so
erasure can follow every path from a source to what was inferred from it.

v0.1 ships two rule-based writers, with no model and no network:

* :class:`FactWriter` reads **one** message and keeps its factual sentences.
* :class:`WindowSummarizer` reads a small window of consecutive turns (default
  4) and writes one summary. Small windows keep the *forgetting radius* small:
  erasing one turn only takes the summaries of the windows that read it.

Custom writers (for example an LLM extractor) implement the same protocol and
still receive gated text only.
"""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Protocol

from tabula.gate import TOKEN_RE

_SENTENCE = re.compile(r"[^.!?\n]+[.!?]?")
_WORD = re.compile(r"<<[A-Z][A-Z0-9_]*#[0-9a-f]{16}>>|[^\W_]+(?:['’][^\W_]+)?", re.UNICODE)

_PREDICATES: tuple[tuple[str, re.Pattern[str]], ...] = tuple(
    (name, re.compile(rx, re.IGNORECASE))
    for name, rx in (
        ("health", r"\b(allerg\w*|diagnos\w*|prescri\w*|medicat\w*|dosage|symptom\w*|surgery|pregnan\w*"
                   r"|diabet\w*|asthma|hypertension|blood (pressure|sugar|group)|therapy|disorder|condition)\b"),
        ("identity", r"\b(my name is|i am called|call me(?! (on|at|back|later|after|before|today|tomorrow)\b)|known as|aadhaar|pan|passport|voter id|licen[cs]e)\b"),
        ("contact", r"\b(e-?mail|mail me|call me|phone|mobile|whatsapp|contact|reach me)\b"),
        ("location", r"\b(live[sd]?|living|based|moved|relocat\w*|address|stay(ing|s)?)\b.{0,12}\b(in|at|to|near)\b"),
        ("work", r"\b(work(s|ing)?|employed|job|role|position|joined)\b.{0,12}\b(at|for|as|in)\b"),
        ("financial", r"\b(account|card|upi|ifsc|loan|emi|salary|invoice|payment|paid|refund|balance)\b"),
        ("preference", r"\b(prefer\w*|like[sd]?|love[sd]?|hate[sd]?|dislike[sd]?|favou?rite|enjoy\w*|vegetarian|vegan)\b"),
        ("plan", r"\b(remind|deadline|meeting|appointment|schedul\w*|tomorrow|next (week|month)|due)\b"),
        ("personal", r"\b(born|birthday|years old|married|spouse|wife|husband|children|daughter|son)\b"),
    )
)
STOPWORDS = frozenset(
    "a an and are as at be but by for from has have i in is it its me my of on or our so that the "
    "their them they this to was we were what when where which who will with you your".split()
)
"""Words the keyword index skips."""
_FIRST_PERSON = re.compile(r"\b(i|i'm|i am|my|mine|we|our)\b", re.IGNORECASE)
_MIN_WORDS = 3


def words(text: str) -> list[str]:
    """Lower-cased words, with tokens kept whole."""
    return [w if w.startswith("<<") else w.lower() for w in _WORD.findall(text)]


@dataclass(frozen=True)
class Draft:
    """A derived memory before it is stored."""

    content: str
    predicate: str | None = None


class Writer(Protocol):
    name: str

    def write(self, sources: Sequence[str]) -> list[Draft]: ...


def classify(sentence: str) -> str | None:
    for name, rx in _PREDICATES:
        if rx.search(sentence):
            return name
    if TOKEN_RE.search(sentence):
        return "identifier"
    if _FIRST_PERSON.search(sentence) and re.search(r"\b(is|am|are|have|has|was|got)\b", sentence, re.I):
        return "about"
    return None


class FactWriter:
    """Keeps each sentence of one message that states a fact, labelled with a predicate."""

    name = "rules/facts"

    def write(self, sources: Sequence[str]) -> list[Draft]:
        drafts: list[Draft] = []
        seen: set[str] = set()
        for source in sources:
            for raw in _SENTENCE.findall(source):
                sentence = " ".join(raw.split())
                if len(words(sentence)) < _MIN_WORDS or sentence.lower() in seen:
                    continue
                predicate = classify(sentence)
                if predicate:
                    seen.add(sentence.lower())
                    drafts.append(Draft(sentence, predicate))
        return drafts


class WindowSummarizer:
    """Extractive summary of a window of turns: the most informative sentence of
    each turn, ordered as spoken, capped in length."""

    def __init__(self, window: int = 4, max_chars: int = 800) -> None:
        self.window = window
        self.max_chars = max_chars
        self.name = f"window/{window}"

    def write(self, sources: Sequence[str]) -> list[Draft]:
        picked: list[str] = []
        for source in sources:
            sentences = [" ".join(s.split()) for s in _SENTENCE.findall(source)]
            sentences = [s for s in sentences if len(words(s)) >= _MIN_WORDS]
            if not sentences:
                continue
            ranked = sorted(sentences, key=lambda s: (classify(s) is None, -len(TOKEN_RE.findall(s)), -len(s)))
            picked.append(ranked[0])
        if not picked:
            return []
        body = " | ".join(picked)
        if len(body) > self.max_chars:
            body = body[: self.max_chars].rsplit(" ", 1)[0] + " …"
        topics = Counter(p for p in (classify(s) for s in picked) if p)
        top = topics.most_common(1)[0][0] if topics else None
        return [Draft(f"Summary of {len(sources)} turn(s): {body}", top)]
