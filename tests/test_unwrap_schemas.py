import pytest

from key_service.api.schemas import UnwrapRequest, UnwrapResponse
from key_service.config import Settings


def test_settings_have_grant_defaults():
    s = Settings()
    assert s.issuer_keys == {}
    assert s.service_token is None
    assert s.allowed_purposes == {"download", "analysis"}
    assert s.clock_skew_seconds == 5
    assert s.max_grant_ttl_seconds == 120


def test_negative_clock_skew_is_rejected():
    with pytest.raises(Exception):
        Settings(clock_skew_seconds=-1)


def test_nonpositive_max_ttl_is_rejected():
    with pytest.raises(Exception):
        Settings(max_grant_ttl_seconds=0)


def test_unwrap_request_parses():
    req = UnwrapRequest(
        request_id="req-1",
        authorization_grant="seg.sig",
        crypto_context={
            "environment": "test", "document_id": "doc-1", "key_version": 1,
            "protection_level": 1, "context_schema_version": 2,
        },
        wrapped_file_key={
            "context_schema_version": 2, "key_version": 1, "algorithm": "AES-256-GCM-SIV",
            "nonce": "AAA=", "ciphertext": "AAA=", "auth_tag": "AAA=",
        },
    )
    assert req.authorization_grant == "seg.sig"
    assert req.crypto_context.document_id == "doc-1"


def test_unwrap_response_holds_plaintext_key():
    resp = UnwrapResponse(request_id="req-1", plaintext_file_key="AAA=")
    assert resp.plaintext_file_key == "AAA="
