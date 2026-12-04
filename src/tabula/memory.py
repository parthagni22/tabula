"""Tabula: governed memory for AI agents.

Write path::

    text ─> Gupt gate ─> tokens ─┬─> message memory (encrypted under its lineage key)
                                 ├─> FactWriter ─> fact memories   (parent: the message)
                                 ├─> WindowSummarizer ─> summary  (parents: every turn it read)
                                 ├─> blind keyword index (HMAC'd terms)
                                 └─> subject index (token ids -> memories)
    originals ─> vault (encrypted under one key per subject)

Forget path::

    preview ─> manifest hash ─> confirm ─> destroy subject keys ─> erase the closure
            ─> re-derive summaries from surviving turns ─> garbage-collect orphaned
               values ─> signed receipt ─> audit entry ─> VACUUM
"""

from __future__ import annotations

import json
import math
import re
import secrets
import time
from collections import Counter, deque
from collections.abc import Iterable, Sequence
from datetime import datetime, timezone
from typing import Any

from gupt_mcp.errors import GuptError

from tabula import __version__
from tabula.audit import AuditLog, now_iso
from tabula.config import TRUST_LEVELS, Config, load_config
from tabula.crypto import (
    KeyRing,
    Signer,
    canonical_json,
    decode_root_key,
    load_or_create_key_file,
    new_key,
    object_key,
    open_sealed,
    seal,
    sha256_hex,
)
from tabula.errors import (
    DisabledError,
    IntegrityError,
    InvalidInputError,
    KeyMaterialError,
    ManifestMismatchError,
    NotFoundError,
    TabulaError,
)
from tabula.gate import TOKEN_RE, Gate, subjects_in, tokens_in
from tabula.guard import instruction_signals
from tabula.receipts import build_receipt, subject_commitment, verify_receipt
from tabula.store import Store, placeholders
from tabula.writers import STOPWORDS, Draft, FactWriter, WindowSummarizer, words

_MAX_K = 50


def _ts(value: float | None) -> str | None:
    return None if value is None else datetime.fromtimestamp(value, timezone.utc).isoformat(timespec="seconds")


class Tabula:
    """The memory service. Every public method returns JSON-ready data that never
    contains a raw identifier, except :meth:`restore` (off by default)."""

    def __init__(self, config: Config | None = None, *, engine: Any = None,
                 fact_writer: Any = None, summarizer: Any = None) -> None:
        self.config = config or load_config()
        data_dir = self.config.data_dir
        root = (decode_root_key(self.config.root_key) if self.config.root_key
                else load_or_create_key_file(data_dir / "root.key"))
        self.keys = KeyRing(root)
        self.store = Store(data_dir)
        self._bind_root_key()
        self.gate = Gate(self.keys, self.config, engine=engine)
        self.audit = AuditLog(self.store, self.config.audit_file)
        self.signer = Signer.load(keyring=self.keys, data_dir=data_dir, pem_path=self.config.signing_key_path)
        (data_dir / "signing.pub.pem").write_text(self.signer.public_pem(), encoding="ascii")
        self.fact_writer = fact_writer or FactWriter()
        self.summarizer = summarizer or WindowSummarizer(self.config.summary_window)
        self._key_cache: dict[str, bytes] = {}

    # ------------------------------------------------------------------ setup

    def _bind_root_key(self) -> None:
        for schema in ("main", "vault"):
            stored = self.store.meta("key_check", schema)
            if stored is None:
                self.store.set_meta("key_check", self.keys.check, schema)
                self.store.set_meta("schema", "1", schema)
            elif stored != self.keys.check:
                raise KeyMaterialError(
                    f"this store was created with a different root key ({schema} check failed)"
                )

    def close(self) -> None:
        self.store.close()

    # ------------------------------------------------------------------ keys

    def _subject_key(self, subject: str, *, create: bool = False) -> bytes | None:
        row = self.store.one("SELECT wrapped FROM vault.subject_keys WHERE subject_id = ?", (subject,))
        if row is not None:
            return open_sealed(self.keys.kek, bytes(row["wrapped"]), "subject:" + subject)
        if not create:
            return None
        key = new_key()
        self.store.db.execute(
            "INSERT INTO vault.subject_keys(subject_id, wrapped, created_at) VALUES(?,?,?)",
            (subject, seal(self.keys.kek, key, "subject:" + subject), time.time()),
        )
        return key

    def _memory_key(self, memory_id: str) -> bytes:
        """Recompute a memory's lineage key. Fails if any ancestor's secret or any
        subject key on the path has been destroyed."""
        cached = self._key_cache.get(memory_id)
        if cached is not None:
            return cached
        row = self.store.one("SELECT wrapped FROM vault.object_secrets WHERE memory_id = ?", (memory_id,))
        if row is None:
            raise IntegrityError(f"memory {memory_id} has no key material (erased)")
        secret = open_sealed(self.keys.kek, bytes(row["wrapped"]), "object:" + memory_id)
        parents = [r["parent"] for r in self.store.q("SELECT parent FROM lineage WHERE child = ?", (memory_id,))]
        subjects = [r["subject_id"] for r in self.store.q(
            "SELECT subject_id FROM subjects WHERE memory_id = ?", (memory_id,))]
        skeys: list[tuple[str, bytes]] = []
        for s in subjects:
            k = self._subject_key(s)
            if k is None:
                raise IntegrityError(f"memory {memory_id} depends on a destroyed subject key")
            skeys.append((s, k))
        key = object_key(memory_id, secret, [(p, self._memory_key(p)) for p in parents], skeys)
        self._key_cache[memory_id] = key
        return key

    def _read(self, memory_id: str) -> str:
        row = self.store.one("SELECT content FROM memories WHERE id = ?", (memory_id,))
        if row is None:
            raise NotFoundError(f"memory {memory_id} not found")
        return open_sealed(self._memory_key(memory_id), bytes(row["content"]), "memory:" + memory_id).decode()

    # ------------------------------------------------------------------ write

    def _insert(self, *, kind: str, text: str, author: str, session: str, writer: str, trust: str,
                purpose: str, parents: Sequence[str], subjects: Iterable[str], predicate: str | None = None,
                types: dict[str, int] | None = None, flags: Sequence[str] = (), status: str = "active",
                consumed: int = 0, expires_at: float | None = None, request_id: str | None = None) -> str:
        db = self.store.db
        mid = "m_" + secrets.token_hex(12)
        secret = new_key()
        subject_set = sorted(set(subjects) | {author})
        skeys = [(s, self._subject_key(s, create=True)) for s in subject_set]
        key = object_key(mid, secret, [(p, self._memory_key(p)) for p in parents],
                         [(s, k) for s, k in skeys if k is not None])
        db.execute(
            "INSERT INTO memories(id, kind, author, session, writer, trust, purpose, predicate, types, flags,"
            " status, consumed, created_at, expires_at, request_id, content) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (mid, kind, author, session, writer, trust, purpose, predicate, json.dumps(types or {}, sort_keys=True),
             json.dumps(list(flags)), status, consumed, time.time(), expires_at, request_id,
             seal(key, text.encode(), "memory:" + mid)),
        )
        db.execute("INSERT INTO vault.object_secrets(memory_id, wrapped) VALUES(?,?)",
                   (mid, seal(self.keys.kek, secret, "object:" + mid)))
        db.executemany("INSERT INTO lineage(child, parent) VALUES(?,?)", [(mid, p) for p in parents])
        db.executemany("INSERT INTO subjects(memory_id, subject_id) VALUES(?,?)", [(mid, s) for s in subject_set])
        tf = Counter(self.keys.term(w) for w in words(text) if w not in STOPWORDS)
        db.executemany("INSERT INTO postings(term, memory_id, tf) VALUES(?,?,?)",
                       [(t, mid, n) for t, n in tf.items()])
        self._key_cache[mid] = key
        return mid

    def _store_originals(self, originals: dict[str, tuple[str, str]]) -> None:
        for token, (subject, value) in originals.items():
            key = self._subject_key(subject, create=True)
            assert key is not None
            self.store.db.execute(
                "INSERT OR IGNORE INTO vault.originals(token, subject_id, sealed) VALUES(?,?,?)",
                (token, subject, seal(key, value.encode(), "original:" + token)),
            )

    def _expiry(self, purpose: str, retention_days: int | None) -> float | None:
        days = self.config.retention_for(purpose) if retention_days is None else retention_days
        return None if days <= 0 else time.time() + days * 86400

    def _check_purpose(self, purpose: str | None) -> str:
        purpose = (purpose or self.config.default_purpose).strip()
        if not purpose:
            raise InvalidInputError("purpose cannot be empty")
        if self.config.purposes and purpose not in self.config.purposes:
            raise InvalidInputError(f"purpose {purpose!r} is not allowed; choose from {list(self.config.purposes)}")
        return purpose

    def _derive(self, message_id: str, text: str, meta: dict[str, Any]) -> list[str]:
        """Run the fact writer on one message (its only parent)."""
        out = []
        for draft in self.fact_writer.write([text]):
            out.append(self._insert_draft(draft, [message_id], self.fact_writer.name, "fact", meta,
                                          keep=tokens_in(text)))
        return out

    def _insert_draft(self, draft: Draft, parents: Sequence[str], writer: str, kind: str,
                      meta: dict[str, Any], flags: Sequence[str] = (),
                      extra_subjects: Iterable[str] = (), keep: Iterable[str] = ()) -> str:
        # Re-gate writer output: a custom writer must not be able to smuggle values in,
        # nor invent tokens that were not in what it read (``keep``).
        if TOKEN_RE.sub("", draft.content).strip():
            gated = self.gate.apply(draft.content, keep=set(keep))
            content, extra = gated.text, gated.subjects
            self._store_originals(gated.originals)
        else:
            content, extra = draft.content, frozenset()
        return self._insert(
            kind=kind, text=content, author=meta["author"], session=meta["session"], writer=writer,
            trust=meta["trust"], purpose=meta["purpose"], parents=parents,
            subjects=subjects_in(content) | extra | set(extra_subjects), predicate=draft.predicate, flags=flags,
            expires_at=meta["expires_at"],
        )

    def _maybe_summarize(self, session: str) -> str | None:
        window = self.summarizer.window
        rows = self.store.q(
            "SELECT id, author, trust, purpose, expires_at FROM memories WHERE session = ? AND kind = 'message'"
            " AND status = 'active' AND consumed = 0 ORDER BY created_at, rowid LIMIT ?", (session, window))
        if len(rows) < window:
            return None
        return self._summarize([r["id"] for r in rows], session)

    def _summarize(self, parent_ids: Sequence[str], session: str, flags: Sequence[str] = ()) -> str | None:
        rows = self.store.q(
            f"SELECT id, author, trust, purpose, expires_at FROM memories WHERE id IN ({placeholders(len(parent_ids))})"
            " ORDER BY created_at, rowid", list(parent_ids))
        if not rows:
            return None
        texts = [self._read(r["id"]) for r in rows]
        drafts = self.summarizer.write(texts)
        self.store.db.execute(
            f"UPDATE memories SET consumed = 1 WHERE id IN ({placeholders(len(rows))})", [r["id"] for r in rows])
        if not drafts:
            return None
        authors = {r["author"] for r in rows}
        expiries = [r["expires_at"] for r in rows if r["expires_at"] is not None]
        meta = {
            "author": rows[-1]["author"],
            "session": session,
            # a summary is only as trusted as the least-trusted turn it read
            "trust": max((r["trust"] for r in rows), key=TRUST_LEVELS.index),
            "purpose": rows[-1]["purpose"],
            "expires_at": min(expiries) if expiries else None,
        }
        # every author whose turn was read is a subject: each of their keys is required
        return self._insert_draft(drafts[0], [r["id"] for r in rows], self.summarizer.name, "summary", meta,
                                  flags, extra_subjects=authors, keep={t for x in texts for t in tokens_in(x)})

    def remember(self, text: str, *, user_id: str, session_id: str | None = None, source: str = "user",
                 purpose: str | None = None, retention_days: int | None = None,
                 request_id: str | None = None) -> dict[str, Any]:
        """Gate, store and derive. Returns ids, entity types and counts, never values."""
        if not user_id or not user_id.strip():
            raise InvalidInputError("user_id is required")
        if source not in TRUST_LEVELS:
            raise InvalidInputError(f"source must be one of {list(TRUST_LEVELS)}")
        purpose = self._check_purpose(purpose)
        try:
            gated = self.gate.apply(text)
        except GuptError as exc:
            raise InvalidInputError(f"detection failed safely: {exc}") from exc
        signals = instruction_signals(text)
        quarantined = bool(signals) and source in self.config.quarantine_sources
        author = self.keys.user_subject(user_id.strip())
        session = self.keys.opaque("session", session_id or f"default\x1f{user_id.strip()}")
        expires_at = self._expiry(purpose, retention_days)
        meta = {"author": author, "session": session, "trust": source, "purpose": purpose,
                "expires_at": expires_at}
        flags = [f"instruction_like:{s}" for s in signals]
        with self.store.tx():
            self._store_originals(gated.originals)
            mid = self._insert(
                kind="message", text=gated.text, author=author, session=session, writer="input", trust=source,
                purpose=purpose, parents=(), subjects=gated.subjects, types=gated.types, flags=flags,
                status="quarantined" if quarantined else "active", consumed=int(quarantined),
                expires_at=expires_at, request_id=request_id,
            )
            facts = [] if quarantined else self._derive(mid, gated.text, meta)
            summary = None if quarantined else self._maybe_summarize(session)
            self.audit.append("remember", mid, {
                "types": gated.types, "facts": len(facts), "summary": summary is not None,
                "quarantined": quarantined, "source": source, "purpose": purpose,
            })
        return {
            "memory_id": mid,
            "status": "quarantined" if quarantined else "stored",
            "entities": gated.types,
            "entity_count": sum(gated.types.values()),
            "facts": facts,
            "summary_id": summary,
            "quarantine_reasons": signals if quarantined else [],
            "purpose": purpose,
            "expires_at": _ts(expires_at),
        }

    # ------------------------------------------------------------------ read

    def recall(self, query: str, *, user_id: str | None = None, purpose: str | None = None, k: int = 5,
               kinds: Sequence[str] = ("message", "fact", "summary"), include_quarantined: bool = False
               ) -> dict[str, Any]:
        """Keyword search over the blind index. Returns tokens, never originals."""
        k = max(1, min(int(k), _MAX_K))
        try:
            gated = self.gate.apply(query, keep=set(tokens_in(query)))
        except GuptError as exc:
            raise InvalidInputError(f"detection failed safely: {exc}") from exc
        terms = sorted({self.keys.term(w) for w in words(gated.text) if w not in STOPWORDS})
        results: list[dict[str, Any]] = []
        if terms:
            postings = self.store.q(
                f"SELECT term, memory_id, tf FROM postings WHERE term IN ({placeholders(len(terms))})", terms)
            total = (self.store.one("SELECT COUNT(*) AS n FROM memories") or {"n": 0})["n"]
            df = Counter(p["term"] for p in postings)
            scores: Counter[str] = Counter()
            for p in postings:
                idf = math.log(1 + (total - df[p["term"]] + 0.5) / (df[p["term"]] + 0.5))
                scores[p["memory_id"]] += idf * p["tf"] / (p["tf"] + 1.2)
            if scores:
                ids = list(scores)
                rows = {r["id"]: r for r in self.store.q(
                    f"SELECT * FROM memories WHERE id IN ({placeholders(len(ids))})", ids)}
                now = time.time()
                author = self.keys.user_subject(user_id) if user_id else None
                statuses = {"active", "quarantined"} if include_quarantined else {"active"}
                seen: set[str] = set()
                for mid, score in scores.most_common():
                    r = rows.get(mid)
                    if r is None or r["status"] not in statuses or r["kind"] not in kinds:
                        continue
                    if r["expires_at"] is not None and r["expires_at"] <= now:
                        continue
                    if purpose and r["purpose"] != purpose:
                        continue
                    if author and r["author"] != author:
                        continue
                    try:
                        content = self._read(mid)
                    except TabulaError:
                        continue  # key material gone: erased, never readable
                    if content in seen:
                        continue  # a fact that repeats its message verbatim adds nothing
                    seen.add(content)
                    results.append({
                        "memory_id": mid, "kind": r["kind"], "content": content, "score": round(score, 4),
                        "predicate": r["predicate"], "status": r["status"],
                        "provenance": self._provenance(r),
                    })
                    if len(results) >= k:
                        break
        self.audit.append("recall", "-", {"results": len(results), "terms": len(terms)})
        return {"results": results, "count": len(results)}

    def _provenance(self, r: Any) -> dict[str, Any]:
        parents = [p["parent"] for p in self.store.q("SELECT parent FROM lineage WHERE child = ?", (r["id"],))]
        return {"writer": r["writer"], "trust": r["trust"], "purpose": r["purpose"], "parents": parents,
                "created_at": _ts(r["created_at"]), "expires_at": _ts(r["expires_at"])}

    def explain(self, memory_id: str) -> dict[str, Any]:
        r = self.store.one("SELECT * FROM memories WHERE id = ?", (memory_id,))
        if r is None:
            raise NotFoundError(f"memory {memory_id} not found (never existed, expired and purged, or erased)")
        children = [c["child"] for c in self.store.q("SELECT child FROM lineage WHERE parent = ?", (memory_id,))]
        n_subjects = (self.store.one("SELECT COUNT(*) AS n FROM subjects WHERE memory_id = ?", (memory_id,))
                      or {"n": 0})["n"]
        return {
            "memory_id": memory_id, "kind": r["kind"], "status": r["status"], "predicate": r["predicate"],
            "entities": json.loads(r["types"]), "flags": json.loads(r["flags"]),
            "subjects": n_subjects, "children": children, "descendants": len(self._closure([memory_id])) - 1,
            "request_id": r["request_id"], **self._provenance(r),
        }

    def restore(self, text: str, *, operator: bool = False) -> dict[str, Any]:
        """Swap tokens back to original values. Off unless ``allow_restore``."""
        if not (operator or self.config.allow_restore):
            raise DisabledError("restore is off; set TABULA_ALLOW_RESTORE=1 to permit it")
        restored = unresolved = 0
        cache: dict[str, str | None] = {}

        def swap(m: re.Match[str]) -> str:
            nonlocal restored, unresolved
            token = m.group(0)
            if token not in cache:
                cache[token] = self._original(token)
            value = cache[token]
            if value is None:
                unresolved += 1
                return token
            restored += 1
            return value

        out = TOKEN_RE.sub(swap, text)
        with self.store.tx():
            self.audit.append("restore", "-", {"restored": restored, "unresolved": unresolved})
        return {"text": out, "restored": restored, "unresolved": unresolved}

    def _original(self, token: str) -> str | None:
        row = self.store.one("SELECT subject_id, sealed FROM vault.originals WHERE token = ?", (token,))
        if row is None:
            return None
        key = self._subject_key(row["subject_id"])
        if key is None:
            return None
        return open_sealed(key, bytes(row["sealed"]), "original:" + token).decode()

    # ------------------------------------------------------------------ lineage

    def _closure(self, seeds: Iterable[str]) -> set[str]:
        seen = set(seeds)
        queue = deque(seen)
        while queue:
            node = queue.popleft()
            for row in self.store.q("SELECT child FROM lineage WHERE parent = ?", (node,)):
                if row["child"] not in seen:
                    seen.add(row["child"])
                    queue.append(row["child"])
        return seen

    def _erase(self, ids: set[str]) -> dict[str, int]:
        """Delete memories and every trace of them (inside a transaction)."""
        if not ids:
            return {"messages": 0, "facts": 0, "summaries": 0, "index_postings": 0}
        db, idl = self.store.db, sorted(ids)
        kinds: Counter[str] = Counter()
        postings = 0
        for chunk in (idl[i:i + 500] for i in range(0, len(idl), 500)):
            ph = placeholders(len(chunk))
            kinds.update(r["kind"] for r in db.execute(f"SELECT kind FROM memories WHERE id IN ({ph})", chunk))
            postings += db.execute(f"DELETE FROM postings WHERE memory_id IN ({ph})", chunk).rowcount
            db.execute(f"DELETE FROM vault.object_secrets WHERE memory_id IN ({ph})", chunk)
            db.execute(f"DELETE FROM lineage WHERE child IN ({ph}) OR parent IN ({ph})", chunk + chunk)
            db.execute(f"DELETE FROM subjects WHERE memory_id IN ({ph})", chunk)
            db.execute(f"DELETE FROM memories WHERE id IN ({ph})", chunk)
        for mid in ids:
            self._key_cache.pop(mid, None)
        return {"messages": kinds["message"], "facts": kinds["fact"], "summaries": kinds["summary"],
                "index_postings": postings}

    def _destroy_subjects(self, subjects: Iterable[str]) -> tuple[int, int]:
        """Destroy subject keys (crypto-shredding) and their encrypted originals."""
        db, keys, values = self.store.db, 0, 0
        for s in subjects:
            values += db.execute("DELETE FROM vault.originals WHERE subject_id = ?", (s,)).rowcount
            keys += db.execute("DELETE FROM vault.subject_keys WHERE subject_id = ?", (s,)).rowcount
        self._key_cache.clear()  # cached keys may depend on a destroyed subject key
        return keys, values

    def _orphans(self) -> list[str]:
        """Subjects whose key no memory needs any more."""
        return [r["subject_id"] for r in self.store.db.execute(
            "SELECT subject_id FROM vault.subject_keys WHERE subject_id NOT IN (SELECT subject_id FROM subjects)")]

    def _rederive_jobs(self, erased: set[str], substitutions: dict[str, str]) -> list[tuple[str, list[str]]]:
        """For every summary about to be erased: the turns that survive it (with
        corrections substituted), so the window writer can run again over them."""
        jobs = []
        for r in self.store.db.execute(
            f"SELECT id, session, flags FROM memories WHERE kind = 'summary' AND id IN ({placeholders(len(erased))})",
            sorted(erased),
        ).fetchall() if erased else []:
            parents = [p["parent"] for p in self.store.db.execute(
                "SELECT parent FROM lineage WHERE child = ?", (r["id"],))]
            survivors = [substitutions.get(p, p) for p in parents if p not in erased or p in substitutions]
            if survivors:
                jobs.append((r["session"], survivors))
        return jobs

    def _plan(self, user_id: str | None, identifiers: Sequence[str]) -> dict[str, Any]:
        subjects: set[str] = set()
        if user_id and user_id.strip():
            subjects.add(self.keys.user_subject(user_id.strip()))
        for value in identifiers:
            if value and value.strip():
                subjects.add(self.gate.subject_for_value(value.strip()))
        if not subjects:
            raise InvalidInputError("name a user_id and/or one or more identifiers to forget")
        ph = placeholders(len(subjects))
        seeds = {r["memory_id"] for r in self.store.q(
            f"SELECT memory_id FROM subjects WHERE subject_id IN ({ph})", sorted(subjects))}
        closure = self._closure(seeds)
        rows = self.store.q(
            f"SELECT id, kind FROM memories WHERE id IN ({placeholders(len(closure))})", sorted(closure)
        ) if closure else []
        kinds = Counter(r["kind"] for r in rows)
        derived_total = (self.store.one("SELECT COUNT(*) AS n FROM memories WHERE kind != 'message'")
                         or {"n": 0})["n"]
        vault_values = (self.store.one(
            f"SELECT COUNT(*) AS n FROM vault.originals WHERE subject_id IN ({ph})", sorted(subjects)) or {"n": 0})["n"]
        subject_keys = (self.store.one(
            f"SELECT COUNT(*) AS n FROM vault.subject_keys WHERE subject_id IN ({ph})", sorted(subjects))
            or {"n": 0})["n"]
        with self.store.lock:
            rederivable = len(self._rederive_jobs(closure, {}))
        manifest = {"subjects": sorted(subjects), "memories": sorted(closure),
                    "vault_values": vault_values, "subject_keys": subject_keys}
        derived = kinds["fact"] + kinds["summary"]
        return {
            "subjects": subjects,
            "closure": closure,
            "preview": {
                "manifest_hash": sha256_hex(canonical_json(manifest)),
                "subjects": len(subjects),
                "memories": [{"memory_id": r["id"], "kind": r["kind"]} for r in sorted(rows, key=lambda x: x["id"])],
                "counts": {"messages": kinds["message"], "facts": kinds["fact"], "summaries": kinds["summary"],
                           "vault_values": vault_values, "subject_keys": subject_keys},
                "radius": {
                    "seeds": len(seeds), "descendants": len(closure - seeds), "derived_erased": derived,
                    "derived_total": derived_total,
                    "fraction_of_derived": round(derived / derived_total, 4) if derived_total else 0.0,
                    "rederivable_summaries": rederivable,
                },
            },
        }

    def forget_preview(self, *, user_id: str | None = None, identifiers: Sequence[str] = ()) -> dict[str, Any]:
        """Read-only: everything ``forget`` would erase, and the manifest hash to confirm with."""
        plan = self._plan(user_id, identifiers)
        with self.store.tx():
            self.audit.append("forget_preview", plan["preview"]["manifest_hash"][:16],
                              {"memories": len(plan["closure"])})
        return {"status": "preview", **plan["preview"]}

    def forget(self, *, confirm: str, user_id: str | None = None, identifiers: Sequence[str] = (),
               requested_by: str = "api", request_id: str | None = None, operator: bool = False) -> dict[str, Any]:
        """Erase a person everywhere and return a signed receipt.

        ``confirm`` must be the ``manifest_hash`` of a preview taken against the
        current data; if anything changed since, nothing is erased.
        """
        if not (operator or self.config.allow_forget):
            raise DisabledError("forget is off; set TABULA_ALLOW_FORGET=1 to permit it")
        with self.store.lock:
            plan = self._plan(user_id, identifiers)
            preview = plan["preview"]
            if not confirm or confirm != preview["manifest_hash"]:
                raise ManifestMismatchError(
                    "confirm does not match the current manifest; review the new preview and retry",
                    details={"preview": preview},
                )
            closure, subjects = plan["closure"], plan["subjects"]
            with self.store.tx():
                jobs = self._rederive_jobs(closure, {})
                erased = self._erase(closure)
                keys, values = self._destroy_subjects(subjects)
                rederived = [s for s in (self._summarize(parents, session, ("rederived",))
                                         for session, parents in jobs) if s]
                orphans = self._orphans()
                o_keys, o_values = self._destroy_subjects(orphans)
                counts = {**erased, "vault_values": values, "subject_keys": keys,
                          "orphaned_subject_keys": o_keys, "orphaned_values": o_values}
                radius = {**preview["radius"], "rederived": len(rederived)}
                receipt_id = "r_" + secrets.token_hex(12)
                head = self.audit.append("forget", receipt_id, {"counts": counts, "radius": radius,
                                                                "requested_by": requested_by})
                receipt = build_receipt(
                    self.signer, receipt_id=receipt_id, subjects=subjects, manifest_hash=preview["manifest_hash"],
                    counts=counts, radius=radius, audit_head=head, requested_by=requested_by,
                    request_id=request_id, version=__version__,
                )
                self.store.db.execute("INSERT INTO receipts(id, issued_at, body) VALUES(?,?,?)",
                                      (receipt_id, receipt["issued_at"], json.dumps(receipt, sort_keys=True)))
            self.store.compact()
        return {"status": "erased", "receipt": receipt, "rederived": rederived}

    def correct(self, memory_id: str, text: str, *, request_id: str | None = None) -> dict[str, Any]:
        """Replace a message with corrected text. The old message and everything
        derived from it are erased; facts and summaries are re-derived."""
        r = self.store.one("SELECT * FROM memories WHERE id = ?", (memory_id,))
        if r is None:
            raise NotFoundError(f"memory {memory_id} not found")
        if r["kind"] != "message":
            parents = [p["parent"] for p in self.store.q("SELECT parent FROM lineage WHERE child = ?", (memory_id,))]
            raise InvalidInputError("only source messages can be corrected; correct a parent instead",
                                    details={"parents": parents})
        try:
            gated = self.gate.apply(text, keep=set(tokens_in(self._read(memory_id))))
        except GuptError as exc:
            raise InvalidInputError(f"detection failed safely: {exc}") from exc
        meta = {"author": r["author"], "session": r["session"], "trust": r["trust"], "purpose": r["purpose"],
                "expires_at": r["expires_at"]}
        with self.store.lock, self.store.tx():
            closure = self._closure([memory_id])
            self._store_originals(gated.originals)
            new_id = self._insert(
                kind="message", text=gated.text, author=r["author"], session=r["session"], writer="input",
                trust=r["trust"], purpose=r["purpose"], parents=(), subjects=gated.subjects, types=gated.types,
                flags=["correction"], consumed=r["consumed"], expires_at=r["expires_at"],
                request_id=request_id or r["request_id"],
            )
            jobs = self._rederive_jobs(closure, {memory_id: new_id})
            erased = self._erase(closure)
            facts = self._derive(new_id, gated.text, meta)
            rederived = [s for s in (self._summarize(parents, session, ("rederived",))
                                     for session, parents in jobs) if s]
            o_keys, o_values = self._destroy_subjects(self._orphans())
            self.audit.append("correct", new_id, {
                "replaces": memory_id, "request_id": request_id, "erased": erased, "facts": len(facts),
                "rederived": len(rederived), "orphaned_values": o_values, "orphaned_subject_keys": o_keys,
            })
        self.store.compact()
        return {"memory_id": new_id, "replaced": memory_id, "erased": erased, "facts": facts,
                "rederived": rederived, "entities": gated.types}

    def purge_expired(self) -> dict[str, Any]:
        """Erase memories past their retention, with their descendants."""
        with self.store.lock, self.store.tx():
            expired = {r["id"] for r in self.store.db.execute(
                "SELECT id FROM memories WHERE expires_at IS NOT NULL AND expires_at <= ?", (time.time(),))}
            closure = self._closure(expired)
            jobs = self._rederive_jobs(closure, {})
            erased = self._erase(closure)
            rederived = [s for s in (self._summarize(p, sess, ("rederived",)) for sess, p in jobs) if s]
            o_keys, o_values = self._destroy_subjects(self._orphans())
            self.audit.append("purge", "-", {"erased": erased, "rederived": len(rederived),
                                             "orphaned_values": o_values, "orphaned_subject_keys": o_keys})
        if closure:
            self.store.compact()
        return {"erased": erased, "rederived": len(rederived)}

    # ------------------------------------------------------------------ verification

    def receipts(self) -> list[dict[str, Any]]:
        return [json.loads(r["body"]) for r in self.store.q("SELECT body FROM receipts ORDER BY issued_at")]

    def verify_audit(self) -> dict[str, Any]:
        """Check the hash chain and every receipt (signature + anchoring in the chain)."""
        report = self.audit.verify()
        hashes = {e["entry_hash"] for e in self.audit.entries()}
        bad = []
        receipts = self.receipts()
        for rc in receipts:
            if not verify_receipt(rc, self.signer.public):
                bad.append({"receipt_id": rc.get("receipt_id"), "reason": "bad signature"})
            elif rc.get("audit_head") not in hashes:
                bad.append({"receipt_id": rc.get("receipt_id"), "reason": "audit head not in chain"})
        return {"ok": report.ok and not bad, "chain": report.as_dict(), "receipts": len(receipts),
                "bad_receipts": bad, "key_id": self.signer.key_id}

    def verify_erasure(self, *, user_id: str | None = None, identifiers: Sequence[str] = ()) -> dict[str, Any]:
        """Confirm a person is gone from every layer and a valid receipt covers them."""
        plan = self._plan(user_id, identifiers)
        subjects = plan["subjects"]
        ph, sl = placeholders(len(subjects)), sorted(subjects)
        checks = {
            "no_memories": not plan["closure"],
            "no_subject_index": not self.store.q(f"SELECT 1 FROM subjects WHERE subject_id IN ({ph})", sl),
            "no_subject_keys": not self.store.q(
                f"SELECT 1 FROM vault.subject_keys WHERE subject_id IN ({ph})", sl),
            "no_vault_values": not self.store.q(
                f"SELECT 1 FROM vault.originals WHERE subject_id IN ({ph})", sl),
            "no_authored_memories": not self.store.q(f"SELECT 1 FROM memories WHERE author IN ({ph})", sl),
        }
        covering = [rc["receipt_id"] for rc in self.receipts()
                    if verify_receipt(rc, self.signer.public)
                    and any(subject_commitment(rc["nonce"], [s]) in rc.get("subject_commitments", [])
                            for s in subjects)]
        checks["signed_receipt"] = bool(covering)
        return {"ok": all(checks.values()), "checks": checks, "receipts": covering}

    # ------------------------------------------------------------------ info

    def status(self) -> dict[str, Any]:
        counts = {r["kind"]: r["n"] for r in self.store.q("SELECT kind, COUNT(*) AS n FROM memories GROUP BY kind")}
        quarantined = (self.store.one("SELECT COUNT(*) AS n FROM memories WHERE status = 'quarantined'")
                       or {"n": 0})["n"]
        return {
            "version": __version__,
            "policy": self.config.policy,
            "key_mode": self.config.key_mode,
            "restore_enabled": self.config.allow_restore,
            "forget_enabled": self.config.allow_forget,
            "summary_window": self.summarizer.window,
            "writers": [self.fact_writer.name, self.summarizer.name],
            "memories": counts,
            "quarantined": quarantined,
            "subject_keys": (self.store.one("SELECT COUNT(*) AS n FROM vault.subject_keys") or {"n": 0})["n"],
            "receipts": (self.store.one("SELECT COUNT(*) AS n FROM receipts") or {"n": 0})["n"],
            "audit_entries": (self.store.one("SELECT COUNT(*) AS n FROM audit") or {"n": 0})["n"],
            "signing_key_id": self.signer.key_id,
            "purposes": list(self.config.purposes) or "any",
            "retention_days": self.config.retention_days,
            "quarantine_sources": list(self.config.quarantine_sources),
            "network": "none",
        }

    def audit_now(self) -> str:
        return now_iso()
