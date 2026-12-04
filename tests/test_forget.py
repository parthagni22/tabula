"""Erasure: two-step confirm, cascade, key destruction, receipts and the audit chain."""

from __future__ import annotations

import json

import pytest

from tabula.audit import verify_entries
from tabula.crypto import load_public_pem
from tabula.errors import DisabledError, ManifestMismatchError, TabulaError
from tabula.evidence import verify_pack, write_pack
from tabula.memory import Tabula
from tabula.receipts import verify_receipt

EMAIL = "bina.k@example.org"


def _forget(t: Tabula, **who: object) -> dict:
    preview = t.forget_preview(**who)  # type: ignore[arg-type]
    return t.forget(confirm=preview["manifest_hash"], **who)  # type: ignore[arg-type]


def test_forget_is_off_by_default(locked: Tabula) -> None:
    locked.remember("I like tea.", user_id="bina")
    preview = locked.forget_preview(user_id="bina")
    with pytest.raises(DisabledError):
        locked.forget(confirm=preview["manifest_hash"], user_id="bina")


def test_manifest_mismatch_refuses_and_erases_nothing(tab: Tabula) -> None:
    tab.remember(f"My email is {EMAIL}.", user_id="bina")
    preview = tab.forget_preview(user_id="bina", identifiers=[EMAIL])
    tab.remember(f"Bina's email is {EMAIL}, noted.", user_id="arjun")  # data changes after the preview
    with pytest.raises(ManifestMismatchError):
        tab.forget(confirm=preview["manifest_hash"], user_id="bina", identifiers=[EMAIL])
    assert tab.status()["memories"]["message"] == 2
    with pytest.raises(ManifestMismatchError):
        tab.forget(confirm="", user_id="bina")


def test_preview_is_read_only_and_stable(tab: Tabula) -> None:
    tab.remember(f"My email is {EMAIL}.", user_id="bina")
    a = tab.forget_preview(user_id="bina")
    b = tab.forget_preview(user_id="bina")
    assert a["manifest_hash"] == b["manifest_hash"]
    assert a["counts"]["messages"] == 1


def test_erased_memories_are_cryptographically_unreadable(tab: Tabula) -> None:
    out = tab.remember(f"My email is {EMAIL} and I like tea.", user_id="bina")
    blob = bytes(tab.store.one("SELECT content FROM memories WHERE id = ?", (out["memory_id"],))["content"])
    _forget(tab, user_id="bina")
    # Even with the old ciphertext in hand, the key can no longer be derived.
    tab.store.db.execute("INSERT INTO memories(id, kind, author, session, writer, trust, purpose, status, created_at,"
                         " content) VALUES(?,?,?,?,?,?,?,?,?,?)",
                         (out["memory_id"], "message", "x", "x", "x", "user", "general", "active", 0, blob))
    with pytest.raises(TabulaError):
        tab._read(out["memory_id"])


def test_derived_memories_from_other_writers_survive_and_rederive(tab: Tabula) -> None:
    turns = [f"My email is {EMAIL}.", "I work at a bakery in Kochi.", "I prefer tea over coffee.",
             "Remind me to call the doctor tomorrow."]
    users = ["bina", "ravi", "ravi", "ravi"]
    for text, user in zip(turns, users, strict=True):
        tab.remember(text, user_id=user, session_id="shared")
    out = _forget(tab, user_id="bina", identifiers=[EMAIL])
    assert out["receipt"]["erased"]["summaries"] == 1
    assert len(out["rederived"]) == 1
    summary = tab._read(out["rederived"][0])
    assert "bakery" in summary and "<<" not in summary
    assert tab.verify_erasure(user_id="bina", identifiers=[EMAIL])["ok"]


def test_receipt_verifies_with_public_key_only_and_detects_tampering(tab: Tabula) -> None:
    tab.remember(f"My email is {EMAIL}.", user_id="bina")
    receipt = _forget(tab, user_id="bina", identifiers=[EMAIL])["receipt"]
    public = load_public_pem((tab.config.data_dir / "signing.pub.pem").read_text(encoding="ascii"))
    assert verify_receipt(receipt, public)
    assert EMAIL not in json.dumps(receipt) and "bina" not in json.dumps(receipt)
    forged = {**receipt, "erased": {**receipt["erased"], "messages": 0}}
    assert not verify_receipt(forged, public)


def test_audit_chain_detects_tampering(tab: Tabula) -> None:
    tab.remember("I like tea.", user_id="a")
    tab.recall("tea")
    _forget(tab, user_id="a")
    assert tab.verify_audit()["ok"]
    entries = tab.audit.entries()
    assert verify_entries(entries).ok
    entries[1]["details"] = {"results": 99, "terms": 1}
    report = verify_entries(entries)
    assert not report.ok and report.broken_at == 2
    pristine = tab.audit.entries()
    assert not verify_entries(pristine[:1] + pristine[2:]).ok  # a removed entry breaks the chain
    tab.store.db.execute("UPDATE audit SET details = '{}' WHERE seq = 1")
    assert not tab.verify_audit()["ok"]


def test_tampered_stored_receipt_is_reported(tab: Tabula) -> None:
    tab.remember("I like tea.", user_id="a")
    rid = _forget(tab, user_id="a")["receipt"]["receipt_id"]
    row = tab.store.one("SELECT body FROM receipts WHERE id = ?", (rid,))
    body = json.loads(row["body"])
    body["radius"]["seeds"] = 0
    tab.store.db.execute("UPDATE receipts SET body = ? WHERE id = ?", (json.dumps(body), rid))
    report = tab.verify_audit()
    assert not report["ok"] and report["bad_receipts"][0]["receipt_id"] == rid


def test_verify_erasure_fails_before_forget(tab: Tabula) -> None:
    tab.remember("I like tea.", user_id="a")
    out = tab.verify_erasure(user_id="a")
    assert not out["ok"] and not out["checks"]["no_memories"] and not out["checks"]["signed_receipt"]


def test_evidence_pack_round_trip(tab: Tabula, tmp_path) -> None:  # type: ignore[no-untyped-def]
    tab.remember(f"My email is {EMAIL}.", user_id="bina")
    _forget(tab, user_id="bina", identifiers=[EMAIL])
    pack = tmp_path / "pack"
    write_pack(tab, pack)
    assert verify_pack(pack)["ok"]
    for path in pack.rglob("*"):
        if path.is_file():
            assert EMAIL not in path.read_text(encoding="utf-8")
    (pack / "status.json").write_text("{}", encoding="utf-8")
    assert "file changed: status.json" in verify_pack(pack)["problems"]
