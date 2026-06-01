from __future__ import annotations

from key_service.crypto_core import verify_ed25519
from key_service.grants.registry import IssuerRegistry
from key_service.grants.token import GrantClaims, GrantParseError, decode_grant


class GrantRejected(Exception):
    """A grant failed verification. `reason` is a safe Error_Model code string:
    'grant_invalid' or 'grant_expired'."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


def verify_grant(
    token: str,
    registry: IssuerRegistry,
    *,
    now: int,
    skew: int,
    max_ttl: int,
) -> GrantClaims:
    """Checks 3 (signature) and 4 (validity window). Raises GrantRejected.

    Deny-by-default: any structural, signature, or time problem rejects. Does NOT
    check replay, purpose, document match, or the blob AAD — those are the
    endpoint's responsibility (Policy_Model checks 5,6,7,9,10).
    """
    try:
        claims, signing_input, signature = decode_grant(token)
    except GrantParseError as exc:
        raise GrantRejected("grant_invalid") from exc

    public_key = registry.public_key(claims.iss)
    if public_key is None:
        raise GrantRejected("grant_invalid")
    if not verify_ed25519(public_key, signing_input, signature):
        raise GrantRejected("grant_invalid")

    # validity window + sane TTL
    if claims.exp <= claims.iat or (claims.exp - claims.iat) > max_ttl:
        raise GrantRejected("grant_invalid")
    if claims.iat > now + skew:
        raise GrantRejected("grant_invalid")
    if now >= claims.exp:
        raise GrantRejected("grant_expired")

    return claims
