"""Hash-chained audit log.

Every write, read and erasure appends one entry::

    entry_hash = SHA-256( prev_hash || canonical_json({seq, ts, kind, ref, details}) )

The first entry links to 64 zeros. Entries hold ids, entity types and counts,
never values, so the log survives erasure without holding personal data.
Changing, inserting or removing any entry breaks every hash after it.
"""

from __future__ import annotations

import json
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from tabula.crypto import canonical_json, sha256_hex
from tabula.store import Store

GENESIS = "0" * 64


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="microseconds")


def entry_digest(prev_hash: str, seq: int, ts: str, kind: str, ref: str, details: Mapping[str, Any]) -> str:
    body = canonical_json({"seq": seq, "ts": ts, "kind": kind, "ref": ref, "details": details})
    return sha256_hex(prev_hash.encode() + body)


@dataclass(frozen=True)
class ChainReport:
    ok: bool
    entries: int
    head: str
    broken_at: int | None = None
    reason: str = ""

    def as_dict(self) -> dict[str, Any]:
        return {"ok": self.ok, "entries": self.entries, "head": self.head,
                "broken_at": self.broken_at, "reason": self.reason}


def verify_entries(entries: Iterable[Mapping[str, Any]]) -> ChainReport:
    """Check a chain offline, e.g. from an evidence pack's ``audit.jsonl``."""
    prev, count = GENESIS, 0
    for count, e in enumerate(entries, start=1):
        if int(e["seq"]) != count:
            return ChainReport(False, count, prev, count, "sequence gap")
        if e["prev_hash"] != prev:
            return ChainReport(False, count, prev, count, "prev_hash does not link")
        digest = entry_digest(prev, int(e["seq"]), e["ts"], e["kind"], e["ref"], e["details"])
        if digest != e["entry_hash"]:
            return ChainReport(False, count, prev, count, "entry_hash mismatch")
        prev = digest
    return ChainReport(True, count, prev)


class AuditLog:
    def __init__(self, store: Store, mirror: str = "") -> None:
        self._store = store
        self._mirror = Path(mirror).expanduser() if mirror else None

    def append(self, kind: str, ref: str, details: Mapping[str, Any] | None = None) -> str:
        """Append inside the caller's transaction (or its own) and return the new head."""
        details = dict(details or {})
        with self._store.lock:
            last = self._store.db.execute(
                "SELECT seq, entry_hash FROM audit ORDER BY seq DESC LIMIT 1"
            ).fetchone()
            seq = 1 if last is None else int(last["seq"]) + 1
            prev = GENESIS if last is None else str(last["entry_hash"])
            ts = now_iso()
            digest = entry_digest(prev, seq, ts, kind, ref, details)
            self._store.db.execute(
                "INSERT INTO audit(seq, ts, kind, ref, details, prev_hash, entry_hash) "
                "VALUES(?,?,?,?,?,?,?)",
                (seq, ts, kind, ref, json.dumps(details, sort_keys=True), prev, digest),
            )
        if self._mirror is not None:
            line = {"seq": seq, "ts": ts, "kind": kind, "ref": ref, "details": details,
                    "prev_hash": prev, "entry_hash": digest}
            self._mirror.parent.mkdir(parents=True, exist_ok=True)
            with self._mirror.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(line, sort_keys=True) + "\n")
        return digest

    def entries(self) -> list[dict[str, Any]]:
        rows = self._store.q("SELECT * FROM audit ORDER BY seq")
        return [
            {"seq": r["seq"], "ts": r["ts"], "kind": r["kind"], "ref": r["ref"],
             "details": json.loads(r["details"]), "prev_hash": r["prev_hash"], "entry_hash": r["entry_hash"]}
            for r in rows
        ]

    def head(self) -> str:
        row = self._store.one("SELECT entry_hash FROM audit ORDER BY seq DESC LIMIT 1")
        return GENESIS if row is None else str(row["entry_hash"])

    def verify(self) -> ChainReport:
        return verify_entries(self.entries())
