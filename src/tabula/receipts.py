"""Signed erasure receipts.

A receipt says *what* was erased (counts per layer, the forgetting radius, the
manifest hash the requester confirmed, the audit head it is anchored to) and
never *whose data* it was in readable form: subjects appear only as salted
commitments ``SHA-256(nonce || subject id)``, and subject ids are themselves
HMACs under the root key. Holding a receipt therefore reveals nothing about the
person, yet the operator can show that a given person's erasure is covered.

Receipts are signed with Ed25519, so anyone holding the public key can verify
them offline, without access to the root key or the database.
"""

from __future__ import annotations

import secrets
from collections.abc import Iterable, Mapping
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from tabula.audit import now_iso
from tabula.crypto import Signer, canonical_json, sha256_hex, verify_signature

RECEIPT_TYPE = "tabula.erasure-receipt"


def subject_commitment(nonce: str, subjects: Iterable[str]) -> str:
    """Commitment to one subject (pass a one-element list)."""
    (subject,) = list(subjects)
    return sha256_hex(f"{nonce}\x1f{subject}".encode())


def build_receipt(signer: Signer, *, receipt_id: str, subjects: Iterable[str], manifest_hash: str,
                  counts: Mapping[str, int], radius: Mapping[str, Any], audit_head: str, requested_by: str,
                  request_id: str | None, version: str) -> dict[str, Any]:
    nonce = secrets.token_hex(16)
    body: dict[str, Any] = {
        "type": RECEIPT_TYPE,
        "format": 1,
        "receipt_id": receipt_id,
        "issued_at": now_iso(),
        "requested_by": requested_by,
        "request_id": request_id,
        "nonce": nonce,
        "subject_commitments": sorted(subject_commitment(nonce, [s]) for s in subjects),
        "manifest_hash": manifest_hash,
        "erased": dict(counts),
        "radius": dict(radius),
        "audit_head": audit_head,
        "key_id": signer.key_id,
        "algorithm": "Ed25519",
        "tabula_version": version,
    }
    return {**body, "signature": signer.sign(canonical_json(body))}


def verify_receipt(receipt: Mapping[str, Any], public: Ed25519PublicKey) -> bool:
    """True if the receipt is untampered and was signed by ``public``."""
    if receipt.get("type") != RECEIPT_TYPE or "signature" not in receipt:
        return False
    body = {k: v for k, v in receipt.items() if k != "signature"}
    return verify_signature(public, canonical_json(body), str(receipt["signature"]))
