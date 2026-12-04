"""The write gate: every text passes through Gupt before Tabula stores, indexes,
extracts from or searches with it.

Detected values become deterministic tokens such as ``<<EMAIL_ADDRESS#9f2c4e1a0b7d3c55>>``.
The tag is an HMAC of the *normalized* value under a key derived from the root
key, so:

* the same person gets the same token in every message, whoever wrote it, and
  without the identifier itself being stored anywhere readable;
* ``id:<tag>`` doubles as the subject id that the subject index and erasure use;
* without the root key nobody can compute a tag from a guessed value.
"""

from __future__ import annotations

import re
import unicodedata
from collections import Counter
from collections.abc import Collection
from dataclasses import dataclass, field

from gupt_mcp.engine import Engine, PatternEngine
from gupt_mcp.recognizers import BUILTIN_RULES
from gupt_mcp.redactor import Redactor, Settings, merge_spans

from tabula.config import Config
from tabula.crypto import KeyRing
from tabula.errors import InvalidInputError

TOKEN_RE = re.compile(r"<<([A-Z][A-Z0-9_]*)#([0-9a-f]{16})>>")
# Anything that merely *looks* like a token arriving from outside is defanged, so
# a writer cannot plant a token to link text to someone else's identity.
_TOKEN_LIKE = re.compile(r"<<([A-Za-z0-9_]+#[0-9A-Fa-f]{4,64})>>")
_PHONE_TYPES = frozenset({"PHONE_NUMBER", "IN_PHONE"})
_COMPACT_DROP = re.compile(r"[\s\-./()+]")


def normalize(entity_type: str, value: str) -> str:
    """Canonical form of an identifier, so formatting differences ("2341 2341
    2346" vs "234123412346", "Asha@X.com" vs "asha@x.com") map to one subject."""
    v = re.sub(r"\s+", " ", unicodedata.normalize("NFKC", value).casefold().strip())
    compact = _COMPACT_DROP.sub("", v)
    if compact.isalnum() and any(c.isdigit() for c in compact):
        if entity_type in _PHONE_TYPES and compact.isdigit() and len(compact) > 10:
            compact = compact[-10:]  # drop country code / trunk prefix
        return compact
    return v


def subject_of(tag: str) -> str:
    return "id:" + tag


@dataclass(frozen=True)
class Gated:
    """A text after the gate: tokens only, plus what the vault must keep."""

    text: str
    #: token -> (subject id, original value). Goes to the vault, never the graph.
    originals: dict[str, tuple[str, str]] = field(default_factory=dict)
    subjects: frozenset[str] = frozenset()
    types: dict[str, int] = field(default_factory=dict)


def build_engine(config: Config) -> Engine:
    pattern = PatternEngine(BUILTIN_RULES, deny_terms=config.deny_list)
    if config.engine == "pattern":
        return pattern
    try:
        from gupt_mcp.engine import SpacyNerEngine, StackedEngine

        return StackedEngine([pattern, SpacyNerEngine("en_core_web_sm")])
    except ImportError:
        if config.engine == "ner":
            raise
        return pattern


class Gate:
    def __init__(self, keyring: KeyRing, config: Config, *, engine: Engine | None = None) -> None:
        self._keys = keyring
        self.policy = config.policy
        self._max = config.max_chars
        self._redactor = Redactor(
            engine or build_engine(config),
            Settings(default_policy=config.policy, allow_values=frozenset(config.allow_list),
                     max_chars=max(config.max_chars, 1)),
        )

    def token_for(self, entity_type: str, value: str) -> tuple[str, str]:
        tag = self._keys.token_tag(normalize(entity_type, value))
        return f"<<{entity_type}#{tag}>>", subject_of(tag)

    def subject_for_value(self, value: str) -> str:
        """Subject id of a raw identifier, e.g. an email in an erasure request.
        Runs detection first so the value is normalized the way a message would be."""
        found = merge_spans(self._redactor.scan(value, policy="all"), value)
        etype = found[0].entity_type if len(found) == 1 and found[0].text.strip() == value.strip() else ""
        return subject_of(self._keys.token_tag(normalize(etype, value)))

    def apply(self, text: str, *, keep: Collection[str] = ()) -> Gated:
        """Tokenize ``text``. Token-shaped strings are defanged, except genuine
        tokens listed in ``keep`` (tokens Tabula itself issued for the sources a
        writer read), which pass through untouched and keep their subject link."""
        if not isinstance(text, str) or not text.strip():
            raise InvalidInputError("text must be a non-empty string")
        if len(text) > self._max:
            raise InvalidInputError(f"text is longer than {self._max} characters")
        kept = {t for t in keep if TOKEN_RE.fullmatch(t)}
        out: list[str] = []
        originals: dict[str, tuple[str, str]] = {}
        counts: Counter[str] = Counter()
        cursor = 0
        for m in TOKEN_RE.finditer(text):
            if m.group(0) in kept:
                out.append(self._gate_segment(text[cursor:m.start()], originals, counts))
                out.append(m.group(0))
                cursor = m.end()
        out.append(self._gate_segment(text[cursor:], originals, counts))
        joined = "".join(out)
        return Gated(
            text=joined,
            originals=originals,
            subjects=frozenset(s for s, _ in originals.values()) | subjects_in_kept(joined, kept),
            types=dict(counts),
        )

    def _gate_segment(self, text: str, originals: dict[str, tuple[str, str]], counts: Counter[str]) -> str:
        if not text.strip():
            return text
        text = _TOKEN_LIKE.sub(lambda m: f"‹‹{m.group(1)}››", text)
        out: list[str] = []
        cursor = 0
        for span in merge_spans(self._redactor.scan(text, policy=self.policy), text):
            token, subject = self.token_for(span.entity_type, span.text)
            originals.setdefault(token, (subject, span.text))
            counts[span.entity_type] += 1
            out += [text[cursor:span.start], token]
            cursor = span.end
        out.append(text[cursor:])
        return "".join(out)


def subjects_in_kept(text: str, kept: Collection[str]) -> frozenset[str]:
    return frozenset(subject_of(m.group(2)) for m in TOKEN_RE.finditer(text) if m.group(0) in kept)


def tokens_in(text: str) -> list[str]:
    return [m.group(0) for m in TOKEN_RE.finditer(text)]


def subjects_in(text: str) -> set[str]:
    return {subject_of(m.group(2)) for m in TOKEN_RE.finditer(text)}
