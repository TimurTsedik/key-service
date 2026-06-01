from __future__ import annotations

import base64
import json
import os
from dataclasses import asdict, dataclass
from typing import TypedDict

from cryptography.hazmat.primitives.ciphers.aead import AESGCMSIV
from cryptography.exceptions import InvalidTag

NONCE_LEN = 12
FILE_KEY_LEN = 32
ALGORITHM = "AES-256-GCM-SIV"


class CryptoVerificationError(Exception):
    """The wrapped blob could not be verified/decrypted under this key + context:
    wrong key, AAD/CryptoContext mismatch, tampering, or a malformed blob. Carries
    no detail about which — callers map it to a single safe `context_mismatch`."""


class WrappedBlob(TypedDict):
    context_schema_version: int
    key_version: int
    algorithm: str
    nonce: str
    ciphertext: str
    auth_tag: str


@dataclass(frozen=True)
class CryptoContext:
    environment: str
    document_id: str
    key_version: int
    protection_level: int
    context_schema_version: int


def serialize_aad(ctx: CryptoContext) -> bytes:
    """Deterministic AAD: sorted-key compact JSON (identical at wrap/unwrap)."""
    return json.dumps(asdict(ctx), sort_keys=True, separators=(",", ":")).encode("utf-8")


def gcm_siv_available() -> bool:
    """True if the runtime's OpenSSL provides AES-256-GCM-SIV (ADR-0011).

    Lives in crypto_core so no other module imports the crypto library directly.
    """
    try:
        AESGCMSIV(b"\x00" * 32)  # construct; raises if unsupported
        return True
    except Exception:
        return False


def _b64e(b: bytes) -> str:
    return base64.b64encode(b).decode("ascii")


def _b64d(s: str) -> bytes:
    return base64.b64decode(s.encode("ascii"))


def new_file_key() -> bytes:
    return os.urandom(FILE_KEY_LEN)


def wrap_file_key(master_key: bytes, file_key: bytes, ctx: CryptoContext) -> WrappedBlob:
    nonce = os.urandom(NONCE_LEN)
    aad = serialize_aad(ctx)
    sealed = AESGCMSIV(master_key).encrypt(nonce, file_key, aad)
    ciphertext, tag = sealed[:-16], sealed[-16:]
    return {
        "context_schema_version": ctx.context_schema_version,
        "key_version": ctx.key_version,
        "algorithm": ALGORITHM,
        "nonce": _b64e(nonce),
        "ciphertext": _b64e(ciphertext),
        "auth_tag": _b64e(tag),
    }


def unwrap_file_key(master_key: bytes, blob: dict[str, object], ctx: CryptoContext) -> bytes:
    aad = serialize_aad(ctx)
    try:
        nonce = _b64d(str(blob["nonce"]))
        sealed = _b64d(str(blob["ciphertext"])) + _b64d(str(blob["auth_tag"]))
    except (KeyError, ValueError) as exc:
        # malformed/incomplete blob fields (e.g. bad base64) — not a valid sealed blob
        raise CryptoVerificationError("malformed wrapped blob") from exc
    try:
        return AESGCMSIV(master_key).decrypt(nonce, sealed, aad)
    except InvalidTag as exc:
        raise CryptoVerificationError("AEAD verification failed") from exc
