import base64

import pytest

from key_service.crypto_core import generate_keypair, sign_ed25519
from key_service.grants.registry import IssuerRegistry
from key_service.grants.token import GrantClaims, encode_grant, signing_input
from key_service.grants.verifier import GrantRejected, verify_grant

PRIV, PUB = generate_keypair()
REGISTRY = IssuerRegistry({"backend-1": base64.b64encode(PUB).decode()})


def _mint(claims: GrantClaims, priv: bytes = PRIV) -> str:
    return encode_grant(claims, sign_ed25519(priv, signing_input(claims)))


def _claims(**over) -> GrantClaims:
    base = dict(iss="backend-1", user_id="u-1", document_id="doc-1",
                purpose="download", session_ref="s", iat=1000, exp=1060, jti="j-1")
    base.update(over)
    return GrantClaims(**base)


def test_valid_grant_returns_claims():
    token = _mint(_claims())
    out = verify_grant(token, REGISTRY, now=1030, skew=5, max_ttl=120)
    assert out.document_id == "doc-1"
    assert out.jti == "j-1"


def test_unknown_issuer_is_grant_invalid():
    token = _mint(_claims(iss="ghost"))
    with pytest.raises(GrantRejected) as e:
        verify_grant(token, REGISTRY, now=1030, skew=5, max_ttl=120)
    assert e.value.reason == "grant_invalid"


def test_bad_signature_is_grant_invalid():
    other_priv, _ = generate_keypair()
    token = _mint(_claims(), priv=other_priv)  # signed by a non-registered key
    with pytest.raises(GrantRejected) as e:
        verify_grant(token, REGISTRY, now=1030, skew=5, max_ttl=120)
    assert e.value.reason == "grant_invalid"


def test_malformed_token_is_grant_invalid():
    with pytest.raises(GrantRejected) as e:
        verify_grant("garbage", REGISTRY, now=1030, skew=5, max_ttl=120)
    assert e.value.reason == "grant_invalid"


def test_expired_grant_is_grant_expired():
    token = _mint(_claims(iat=1000, exp=1060))
    with pytest.raises(GrantRejected) as e:
        verify_grant(token, REGISTRY, now=2000, skew=5, max_ttl=120)
    assert e.value.reason == "grant_expired"


def test_future_iat_beyond_skew_is_grant_invalid():
    token = _mint(_claims(iat=1000, exp=1060))
    with pytest.raises(GrantRejected) as e:
        verify_grant(token, REGISTRY, now=900, skew=5, max_ttl=120)
    assert e.value.reason == "grant_invalid"


def test_ttl_longer_than_max_is_grant_invalid():
    token = _mint(_claims(iat=1000, exp=1000 + 999))  # 999s TTL > 120
    with pytest.raises(GrantRejected) as e:
        verify_grant(token, REGISTRY, now=1010, skew=5, max_ttl=120)
    assert e.value.reason == "grant_invalid"


def test_grant_valid_one_second_before_expiry():
    token = _mint(_claims(iat=1000, exp=1060))
    out = verify_grant(token, REGISTRY, now=1059, skew=5, max_ttl=120)
    assert out.jti == "j-1"


def test_zero_window_is_grant_invalid():
    token = _mint(_claims(iat=1000, exp=1000))
    with pytest.raises(GrantRejected) as e:
        verify_grant(token, REGISTRY, now=1000, skew=5, max_ttl=120)
    assert e.value.reason == "grant_invalid"
