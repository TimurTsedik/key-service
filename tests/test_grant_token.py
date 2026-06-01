import pytest

from key_service.grants.token import (
    GrantClaims,
    GrantParseError,
    decode_grant,
    encode_grant,
    signing_input,
)

CLAIMS = GrantClaims(
    iss="backend-1", user_id="u-1", document_id="doc-1", purpose="download",
    session_ref="sess-abc", iat=1000, exp=1060, jti="jti-xyz",
)


def test_encode_then_decode_roundtrips():
    token = encode_grant(CLAIMS, signature=b"\x01" * 64)
    claims, si, sig = decode_grant(token)
    assert claims == CLAIMS
    assert si == signing_input(CLAIMS)
    assert sig == b"\x01" * 64


def test_token_without_dot_separator_raises():
    with pytest.raises(GrantParseError):
        decode_grant("no-separator-here")


def test_token_with_bad_base64_raises():
    with pytest.raises(GrantParseError):
        decode_grant("!!!.@@@")


def test_missing_claim_raises():
    import base64
    import json
    payload = {"iss": "b", "user_id": "u"}  # incomplete
    seg = base64.urlsafe_b64encode(json.dumps(payload).encode()).rstrip(b"=").decode()
    with pytest.raises(GrantParseError):
        decode_grant(seg + ".AAAA")


def test_bad_claim_type_raises():
    import base64
    import json
    payload = {
        "iss": "b", "user_id": "u", "document_id": "d", "purpose": "download",
        "session_ref": "s", "iat": "not-an-int", "exp": 1060, "jti": "j",
    }
    seg = base64.urlsafe_b64encode(json.dumps(payload).encode()).rstrip(b"=").decode()
    with pytest.raises(GrantParseError):
        decode_grant(seg + ".AAAA")


def test_non_dict_payload_raises():
    import base64
    import json
    seg = base64.urlsafe_b64encode(json.dumps(123).encode()).rstrip(b"=").decode()
    with pytest.raises(GrantParseError):
        decode_grant(seg + ".AAAA")
