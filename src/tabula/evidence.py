"""Evidence pack: what an auditor or a Data Protection Board would ask for.

``tabula evidence ./pack`` writes a folder that contains no personal data and
can be verified offline with one command (``tabula verify-pack ./pack``) using
only the public key::

    pack/
      MAPPING.md            how Tabula features map to DPDP Act 2023 / GDPR duties
      status.json           configuration in force (policy packs, switches, retention)
      audit.jsonl           the full hash chain (ids, types and counts only)
      audit_report.json     result of verifying that chain
      erasure_register.json one line per erasure: receipt id, date, counts, radius
      receipts/<id>.json    every signed receipt
      public_key.pem        Ed25519 key that signed the receipts and this manifest
      manifest.json         SHA-256 of every file above, signed

The mapping is engineering documentation, not legal advice.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import TYPE_CHECKING, Any

from tabula.audit import now_iso, verify_entries
from tabula.crypto import canonical_json, key_id, load_public_pem, sha256_hex, verify_signature
from tabula.receipts import verify_receipt

if TYPE_CHECKING:
    from tabula.memory import Tabula

MAPPING = """\
# Tabula evidence mapping

> Engineering documentation, **not legal advice**. Compliance depends on the whole
> system and its processes; have counsel review this mapping for your deployment.

## India: Digital Personal Data Protection Act, 2023

| Duty | Section | What Tabula does | Evidence in this pack |
| --- | --- | --- | --- |
| Erase when consent is withdrawn or the purpose is served | s. 8(7) | `forget` erases a person from every layer: memories, derived facts and summaries, the keyword index, the subject index and the vault; keys are destroyed | `erasure_register.json`, `receipts/` |
| Right to correction and erasure | s. 12 | `correct` replaces a message and re-derives what was inferred from it; `forget` handles erasure, with a request id | `audit.jsonl` (`correct`, `forget` entries) |
| Reasonable security safeguards | s. 8(5) | Identifiers are tokenized before storage; originals are encrypted under one key per person; content is encrypted under lineage keys; the log holds no values | `status.json`, `audit_report.json` |
| Purpose limitation and retention | s. 5, s. 6, s. 8(7) | Every memory carries a purpose and an expiry; expired memories are never recalled and are purged with their descendants | `status.json`, `audit.jsonl` (`purge` entries) |
| Accuracy of data used for decisions | s. 8(3) | Every recalled memory carries provenance (writer, parents, trust level); corrections cascade | `audit.jsonl` |

## EU: GDPR

| Duty | Article | What Tabula does |
| --- | --- | --- |
| Right to erasure | Art. 17 | `forget` with cascade to derived memories and a signed receipt |
| Right to rectification | Art. 16 | `correct` with re-derivation |
| Purpose and storage limitation | Art. 5(1)(b), 5(1)(e) | Purpose and retention on every memory |
| Data protection by design | Art. 25 | Redaction before extraction, embedding or storage; local-only, no network |
| Security of processing | Art. 32 | Encryption, key destruction, tamper-evident audit chain |
| Records of processing | Art. 30 | Hash-chained audit log of every write, read and erasure |

## Known limits

- Detection is pattern-based (Gupt). A value Gupt does not recognise is stored encrypted but
  not tokenized; bare names in free text need the NER extra, a deny-list or field hints.
- Backups taken before an erasure still hold the destroyed keys. Keep the vault on a
  short-retention backup policy or rotate the root key.
- The lineage graph's shape (which memory came from which) is stored in clear, using opaque ids.
"""


def _write(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(data, str):
        path.write_text(data, encoding="utf-8")
    else:
        path.write_text(json.dumps(data, indent=2, sort_keys=True, ensure_ascii=False) + "\n", encoding="utf-8")


def write_pack(tabula: Tabula, out_dir: str | Path) -> dict[str, Any]:
    out = Path(out_dir).expanduser()
    if out.exists() and any(out.iterdir()):
        raise FileExistsError(f"{out} is not empty")
    out.mkdir(parents=True, exist_ok=True)
    entries = tabula.audit.entries()
    receipts = tabula.receipts()
    _write(out / "MAPPING.md", MAPPING)
    _write(out / "status.json", tabula.status())
    (out / "audit.jsonl").write_text("".join(json.dumps(e, sort_keys=True) + "\n" for e in entries), encoding="utf-8")
    _write(out / "audit_report.json", tabula.verify_audit())
    _write(out / "erasure_register.json", [
        {k: rc.get(k) for k in ("receipt_id", "issued_at", "request_id", "requested_by", "manifest_hash",
                                "erased", "radius")} for rc in receipts
    ])
    for rc in receipts:
        _write(out / "receipts" / f"{rc['receipt_id']}.json", rc)
    _write(out / "public_key.pem", tabula.signer.public_pem())
    files = {p.relative_to(out).as_posix(): sha256_hex(p.read_bytes())
             for p in sorted(out.rglob("*")) if p.is_file()}
    body = {"created_at": now_iso(), "key_id": tabula.signer.key_id, "files": files}
    _write(out / "manifest.json", {**body, "signature": tabula.signer.sign(canonical_json(body))})
    with tabula.store.tx():
        tabula.audit.append("evidence", "-", {"files": len(files), "receipts": len(receipts)})
    return {"path": str(out), "files": len(files) + 1, "receipts": len(receipts), "key_id": tabula.signer.key_id}


def verify_pack(pack_dir: str | Path, public_key_pem: str | None = None) -> dict[str, Any]:
    """Verify a pack offline. Pass the public key from a trusted channel to rule
    out a pack whose embedded key was swapped."""
    pack = Path(pack_dir).expanduser()
    problems: list[str] = []
    manifest = json.loads((pack / "manifest.json").read_text(encoding="utf-8"))
    embedded = (pack / "public_key.pem").read_text(encoding="utf-8")
    public = load_public_pem(public_key_pem or embedded)
    if public_key_pem and key_id(load_public_pem(embedded)) != key_id(public):
        problems.append("embedded public key differs from the trusted key")
    body = {k: v for k, v in manifest.items() if k != "signature"}
    if not verify_signature(public, canonical_json(body), manifest.get("signature", "")):
        problems.append("manifest signature invalid")
    for name, digest in manifest.get("files", {}).items():
        path = pack / name
        if not path.is_file():
            problems.append(f"missing file: {name}")
        elif sha256_hex(path.read_bytes()) != digest:
            problems.append(f"file changed: {name}")
    listed = set(manifest.get("files", {})) | {"manifest.json"}
    extra = [p.relative_to(pack).as_posix() for p in pack.rglob("*") if p.is_file()
             and p.relative_to(pack).as_posix() not in listed]
    problems += [f"unlisted file: {x}" for x in extra]
    entries = [json.loads(line) for line in (pack / "audit.jsonl").read_text(encoding="utf-8").splitlines() if line]
    chain = verify_entries(entries)
    if not chain.ok:
        problems.append(f"audit chain broken at entry {chain.broken_at}: {chain.reason}")
    hashes = {e["entry_hash"] for e in entries}
    receipts = sorted((pack / "receipts").glob("*.json")) if (pack / "receipts").exists() else []
    for path in receipts:
        rc = json.loads(path.read_text(encoding="utf-8"))
        if not verify_receipt(rc, public):
            problems.append(f"receipt signature invalid: {path.name}")
        if rc.get("audit_head") not in hashes:
            problems.append(f"receipt not anchored in the audit chain: {path.name}")
    return {"ok": not problems, "problems": problems, "receipts": len(receipts),
            "audit_entries": chain.entries, "key_id": key_id(public)}
