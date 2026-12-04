"""Key hierarchy, authenticated encryption and receipt signing.

Everything is derived from one 32-byte *root key* that lives outside the
databases (``TABULA_ROOT_KEY``, or a key file in dev mode)::

    root ──HKDF──> kek          wraps every per-subject key in the vault
         ──HKDF──> token key    deterministic identifier tokens / subject ids
         ──HKDF──> index key    blind keyword index (terms are never stored)
         ──HKDF──> sign wrap    wraps the Ed25519 receipt-signing key
         ──HKDF──> check        proves a store is opened with its own root key

Memory content keys follow the lineage of the memory (see :func:`object_key`):
a memory's key needs the keys of every parent and every subject it mentions,
so destroying one subject key makes every descendant unreadable in one step.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from tabula.errors import IntegrityError, KeyMaterialError

KEY_BYTES = 32
NONCE_BYTES = 12
_DOMAIN = b"tabula/v1/"


def canonical_json(obj: Any) -> bytes:
    """Deterministic JSON bytes used for every hash and signature."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def hkdf(ikm: bytes, label: str, length: int = KEY_BYTES) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=length, salt=None, info=_DOMAIN + label.encode()).derive(ikm)


def new_key() -> bytes:
    return secrets.token_bytes(KEY_BYTES)


def seal(key: bytes, plaintext: bytes, aad: str) -> bytes:
    """AES-256-GCM; output is ``nonce || ciphertext+tag``. ``aad`` binds the
    ciphertext to its row so blobs cannot be swapped between records."""
    nonce = os.urandom(NONCE_BYTES)
    return nonce + AESGCM(key).encrypt(nonce, plaintext, aad.encode())


def open_sealed(key: bytes, blob: bytes, aad: str) -> bytes:
    try:
        return AESGCM(key).decrypt(blob[:NONCE_BYTES], blob[NONCE_BYTES:], aad.encode())
    except (InvalidTag, ValueError) as exc:
        raise IntegrityError("ciphertext failed authentication") from exc


def object_key(memory_id: str, object_secret: bytes, parent_keys: Iterable[tuple[str, bytes]],
               subject_keys: Iterable[tuple[str, bytes]]) -> bytes:
    """Lineage key of one memory.

    ``HKDF(object_secret || parent keys (sorted by id) || subject keys (sorted
    by id))``. Each input is length-prefixed so different parent sets can never
    produce the same input string. Losing *any* input (a destroyed subject key,
    an erased parent's secret) makes the key, and every key derived from it,
    impossible to recompute.
    """
    parts = [object_secret]
    for tag, items in ((b"P", parent_keys), (b"S", subject_keys)):
        for ident, key in sorted(items):
            raw = ident.encode()
            parts += [tag, len(raw).to_bytes(2, "big"), raw, key]
    return hkdf(b"".join(parts), "object/" + memory_id)


class KeyRing:
    """Keys derived from the root key."""

    def __init__(self, root_key: bytes) -> None:
        if len(root_key) != KEY_BYTES:
            raise KeyMaterialError("root key must be exactly 32 bytes")
        self.kek = hkdf(root_key, "kek")
        self.token_key = hkdf(root_key, "token")
        self.index_key = hkdf(root_key, "index")
        self.sign_wrap = hkdf(root_key, "sign-wrap")
        self.check = sha256_hex(hkdf(root_key, "check"))

    def token_tag(self, normalized: str) -> str:
        """64-bit deterministic tag for an identifier value."""
        return hmac.new(self.token_key, normalized.encode(), hashlib.sha256).hexdigest()[:16]

    def opaque(self, kind: str, value: str) -> str:
        """Stable pseudonymous id, so the graph never holds raw user or session ids."""
        digest = hmac.new(self.token_key, f"{kind}\x1f{value}".encode(), hashlib.sha256).hexdigest()
        return f"{kind[0]}:{digest[:24]}"

    def user_subject(self, user_id: str) -> str:
        """Subject id for an author (``u:...``)."""
        return self.opaque("user", user_id)

    def term(self, word: str) -> str:
        """Blind index term: an HMAC of the word, never the word itself."""
        return hmac.new(self.index_key, word.encode(), hashlib.sha256).hexdigest()[:24]


def decode_root_key(text: str) -> bytes:
    try:
        raw = base64.b64decode(text.strip(), validate=True)
    except ValueError as exc:
        raise KeyMaterialError("TABULA_ROOT_KEY is not valid base64") from exc
    if len(raw) != KEY_BYTES:
        raise KeyMaterialError("TABULA_ROOT_KEY must decode to 32 bytes")
    return raw


def generate_root_key() -> str:
    return base64.b64encode(new_key()).decode()


def load_or_create_key_file(path: Path) -> bytes:
    """Dev-mode root key. Production deployments set TABULA_ROOT_KEY instead,
    so the key never sits next to the data it protects."""
    if path.exists():
        return decode_root_key(path.read_text(encoding="ascii"))
    path.parent.mkdir(parents=True, exist_ok=True)
    encoded = generate_root_key()
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="ascii") as fh:
        fh.write(encoded)
    return decode_root_key(encoded)


# ---------------------------------------------------------------------------
# receipt signing (Ed25519)
# ---------------------------------------------------------------------------


class Signer:
    """Ed25519 key that signs erasure receipts. Auditors verify with the public
    key alone; they never need the root key."""

    def __init__(self, private: Ed25519PrivateKey) -> None:
        self._private = private
        self.public = private.public_key()

    @classmethod
    def load(cls, *, keyring: KeyRing, data_dir: Path, pem_path: str = "") -> Signer:
        if pem_path:  # operator-managed PEM (e.g. held by the DPO / security team)
            key = serialization.load_pem_private_key(Path(pem_path).read_bytes(), password=None)
            if not isinstance(key, Ed25519PrivateKey):
                raise KeyMaterialError("TABULA_SIGNING_KEY must be an Ed25519 private key")
            return cls(key)
        wrapped = data_dir / "signing.key"
        if wrapped.exists():
            raw = open_sealed(keyring.sign_wrap, wrapped.read_bytes(), "signing-key")
            return cls(Ed25519PrivateKey.from_private_bytes(raw))
        private = Ed25519PrivateKey.generate()
        raw = private.private_bytes(
            serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption()
        )
        data_dir.mkdir(parents=True, exist_ok=True)
        wrapped.write_bytes(seal(keyring.sign_wrap, raw, "signing-key"))
        return cls(private)

    def sign(self, payload: bytes) -> str:
        return base64.b64encode(self._private.sign(payload)).decode()

    def public_pem(self) -> str:
        return public_pem(self.public)

    @property
    def key_id(self) -> str:
        return key_id(self.public)


def public_pem(public: Ed25519PublicKey) -> str:
    return public.public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode()


def key_id(public: Ed25519PublicKey) -> str:
    raw = public.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return "ed25519:" + sha256_hex(raw)[:16]


def load_public_pem(text: str) -> Ed25519PublicKey:
    key = serialization.load_pem_public_key(text.encode())
    if not isinstance(key, Ed25519PublicKey):
        raise KeyMaterialError("not an Ed25519 public key")
    return key


def verify_signature(public: Ed25519PublicKey, payload: bytes, signature_b64: str) -> bool:
    try:
        public.verify(base64.b64decode(signature_b64), payload)
    except (InvalidSignature, ValueError):
        return False
    return True
