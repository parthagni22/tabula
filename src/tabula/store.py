"""SQLite storage: the memory graph and the vault, in two separate files.

``memory.db`` (the graph) holds only opaque ids, tokens, HMAC'd index terms and
ciphertext. ``vault.db`` holds the wrapped per-subject keys, the encrypted
original values and each memory's wrapped object secret. The vault is attached
to the graph connection, so one transaction (and one erasure) spans both files
atomically, yet the two can be backed up under different policies.

``secure_delete`` is on for both files: deleted rows are overwritten with
zeros, so erased data does not linger in free pages.
"""

from __future__ import annotations

import sqlite3
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

SCHEMA_VERSION = "1"

_GRAPH = """
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS memories (
    id TEXT PRIMARY KEY,
    kind TEXT NOT NULL,              -- message | fact | summary
    author TEXT NOT NULL,            -- opaque user subject id (u:...)
    session TEXT NOT NULL,           -- opaque session id
    writer TEXT NOT NULL,            -- who produced it: input | rules/facts | window/4 ...
    trust TEXT NOT NULL,
    purpose TEXT NOT NULL,
    predicate TEXT,
    types TEXT NOT NULL DEFAULT '{}',-- entity type -> count (no values)
    flags TEXT NOT NULL DEFAULT '[]',
    status TEXT NOT NULL,            -- active | quarantined
    consumed INTEGER NOT NULL DEFAULT 0, -- message already read by a window writer
    created_at REAL NOT NULL,
    expires_at REAL,
    request_id TEXT,
    content BLOB NOT NULL            -- AES-GCM under the memory's lineage key
);
CREATE INDEX IF NOT EXISTS memories_session ON memories(session, kind, consumed);
CREATE INDEX IF NOT EXISTS memories_author ON memories(author);
CREATE TABLE IF NOT EXISTS lineage (
    child TEXT NOT NULL, parent TEXT NOT NULL, PRIMARY KEY (child, parent)
);
CREATE INDEX IF NOT EXISTS lineage_parent ON lineage(parent);
CREATE TABLE IF NOT EXISTS subjects (
    memory_id TEXT NOT NULL, subject_id TEXT NOT NULL, PRIMARY KEY (subject_id, memory_id)
);
CREATE INDEX IF NOT EXISTS subjects_memory ON subjects(memory_id);
CREATE TABLE IF NOT EXISTS postings (
    term TEXT NOT NULL, memory_id TEXT NOT NULL, tf INTEGER NOT NULL, PRIMARY KEY (term, memory_id)
);
CREATE INDEX IF NOT EXISTS postings_memory ON postings(memory_id);
CREATE TABLE IF NOT EXISTS audit (
    seq INTEGER PRIMARY KEY,
    ts TEXT NOT NULL,
    kind TEXT NOT NULL,
    ref TEXT NOT NULL,
    details TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    entry_hash TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS receipts (
    id TEXT PRIMARY KEY, issued_at TEXT NOT NULL, body TEXT NOT NULL
);
"""

_VAULT = """
CREATE TABLE IF NOT EXISTS vault.meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS vault.subject_keys (
    subject_id TEXT PRIMARY KEY, wrapped BLOB NOT NULL, created_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS vault.originals (
    token TEXT PRIMARY KEY, subject_id TEXT NOT NULL, sealed BLOB NOT NULL
);
CREATE INDEX IF NOT EXISTS vault.originals_subject ON originals(subject_id);
CREATE TABLE IF NOT EXISTS vault.object_secrets (
    memory_id TEXT PRIMARY KEY, wrapped BLOB NOT NULL
);
"""


class Store:
    """One connection, serialized by a lock; every write runs in a transaction."""

    def __init__(self, data_dir: Path) -> None:
        data_dir.mkdir(parents=True, exist_ok=True)
        self.graph_path = data_dir / "memory.db"
        self.vault_path = data_dir / "vault.db"
        self.lock = threading.RLock()
        self.db = sqlite3.connect(self.graph_path, isolation_level=None, check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        self.db.execute("ATTACH DATABASE ? AS vault", (str(self.vault_path),))
        for schema in ("main", "vault"):
            self.db.execute(f"PRAGMA {schema}.secure_delete = ON")
            self.db.execute(f"PRAGMA {schema}.journal_mode = DELETE")
        self.db.executescript(_GRAPH + _VAULT)

    @contextmanager
    def tx(self) -> Iterator[sqlite3.Connection]:
        with self.lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                yield self.db
            except BaseException:
                self.db.execute("ROLLBACK")
                raise
            self.db.execute("COMMIT")

    def q(self, sql: str, params: tuple | list = ()) -> list[sqlite3.Row]:
        with self.lock:
            return self.db.execute(sql, params).fetchall()

    def one(self, sql: str, params: tuple | list = ()) -> sqlite3.Row | None:
        rows = self.q(sql, params)
        return rows[0] if rows else None

    def meta(self, key: str, schema: str = "main") -> str | None:
        row = self.one(f"SELECT value FROM {schema}.meta WHERE key = ?", (key,))
        return None if row is None else str(row["value"])

    def set_meta(self, key: str, value: str, schema: str = "main") -> None:
        with self.lock:
            self.db.execute(
                f"INSERT INTO {schema}.meta(key, value) VALUES(?, ?) "
                "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                (key, value),
            )

    def compact(self) -> None:
        """Rebuild both files so no freed page survives (after an erasure)."""
        with self.lock:
            self.db.execute("VACUUM main")
            self.db.execute("VACUUM vault")

    def close(self) -> None:
        with self.lock:
            self.db.close()


def placeholders(n: int) -> str:
    return ",".join("?" * n)
