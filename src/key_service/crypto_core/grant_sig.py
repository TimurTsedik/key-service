from __future__ import annotations

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)


def verify_ed25519(public_key: bytes, message: bytes, signature: bytes) -> bool:
    """True iff `signature` is a valid Ed25519 signature of `message` under
    `public_key` (32 raw bytes). Never raises on bad input — returns False.

    This is the only grant-signature operation the key-service runtime performs:
    it holds issuer PUBLIC keys only and can never mint grants (ADR-0007).
    """
    try:
        Ed25519PublicKey.from_public_bytes(public_key).verify(signature, message)
        return True
    except (InvalidSignature, ValueError):
        return False


def generate_keypair() -> tuple[bytes, bytes]:
    """(private_raw, public_raw). ISSUER/TEST side only — not used by the
    key-service runtime, which never holds a private grant key."""
    sk = Ed25519PrivateKey.generate()
    return sk.private_bytes_raw(), sk.public_key().public_bytes_raw()


def sign_ed25519(private_key: bytes, message: bytes) -> bytes:
    """ISSUER/TEST side only. The key-service runtime must never call this.
    Raises ValueError if private_key is not 32 bytes."""
    return Ed25519PrivateKey.from_private_bytes(private_key).sign(message)
