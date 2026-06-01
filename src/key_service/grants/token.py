from __future__ import annotations

import base64
import json
from dataclasses import asdict, dataclass

_CLAIMS = ("iss", "user_id", "document_id", "purpose", "session_ref", "iat", "exp", "jti")


class GrantParseError(Exception):
    """The grant token is structurally malformed (encoding or claim shape)."""


@dataclass(frozen=True)
class GrantClaims:
    iss: str
    user_id: str
    document_id: str
    purpose: str
    session_ref: str
    iat: int
    exp: int
    jti: str


def _b64url_e(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode("ascii")


def _b64url_d(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def signing_input(claims: GrantClaims) -> bytes:
    """The exact bytes the issuer signs and the verifier checks: the b64url of the
    canonical (sorted-key, compact) claims JSON."""
    payload = json.dumps(asdict(claims), sort_keys=True, separators=(",", ":")).encode("utf-8")
    return _b64url_e(payload).encode("ascii")


def encode_grant(claims: GrantClaims, signature: bytes) -> str:
    """Compact token: `<b64url(canonical-claims-json)>.<b64url(signature)>`."""
    return signing_input(claims).decode("ascii") + "." + _b64url_e(signature)


def decode_grant(token: str) -> tuple[GrantClaims, bytes, bytes]:
    """Parse a compact grant token.

    Returns (claims, signing_input_bytes, signature_bytes). Raises GrantParseError
    on any structural problem. Performs NO signature or time validation.
    """
    parts = token.split(".")
    if len(parts) != 2:
        raise GrantParseError("token must have exactly one '.' separator")
    seg, sig_b64 = parts
    try:
        data = json.loads(_b64url_d(seg))
        signature = _b64url_d(sig_b64)
    except Exception as exc:  # noqa: BLE001 — any decode/parse failure is malformed
        raise GrantParseError("malformed token encoding") from exc
    if not isinstance(data, dict):
        raise GrantParseError("token payload must be a JSON object")
    missing = [c for c in _CLAIMS if c not in data]
    if missing:
        raise GrantParseError(f"missing claims: {missing}")
    try:
        claims = GrantClaims(
            iss=str(data["iss"]),
            user_id=str(data["user_id"]),
            document_id=str(data["document_id"]),
            purpose=str(data["purpose"]),
            session_ref=str(data["session_ref"]),
            iat=int(data["iat"]),
            exp=int(data["exp"]),
            jti=str(data["jti"]),
        )
    except (TypeError, ValueError) as exc:
        raise GrantParseError("bad claim types") from exc
    return claims, seg.encode("ascii"), signature
