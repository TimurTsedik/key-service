import base64
import os
import pytest
from key_service.crypto_core.aead import (
    CryptoContext,
    wrap_file_key,
    unwrap_file_key,
    serialize_aad,
)


def ctx(**over):
    base = dict(environment="test", document_id="doc-1", key_version=1,
                protection_level=1, context_schema_version=2)
    base.update(over)
    return CryptoContext(**base)


def test_aad_is_deterministic_and_sorted():
    a = serialize_aad(ctx())
    b = serialize_aad(ctx())
    assert a == b
    assert a == b'{"context_schema_version":2,"document_id":"doc-1",' \
                b'"environment":"test","key_version":1,"protection_level":1}'


def test_wrap_unwrap_roundtrip():
    master = os.urandom(32)
    fk = os.urandom(32)
    blob = wrap_file_key(master, fk, ctx())
    assert blob["algorithm"] == "AES-256-GCM-SIV"
    assert blob["key_version"] == 1
    out = unwrap_file_key(master, blob, ctx())
    assert out == fk


def test_blob_fields_are_base64_strings():
    master = os.urandom(32)
    blob = wrap_file_key(master, os.urandom(32), ctx())
    for field in ("nonce", "ciphertext", "auth_tag"):
        base64.b64decode(blob[field])  # must not raise


def test_context_mismatch_fails():
    master = os.urandom(32)
    blob = wrap_file_key(master, os.urandom(32), ctx(document_id="doc-1"))
    with pytest.raises(Exception):
        unwrap_file_key(master, blob, ctx(document_id="doc-2"))


def test_level_downgrade_fails():
    master = os.urandom(32)
    blob = wrap_file_key(master, os.urandom(32), ctx(protection_level=2))
    with pytest.raises(Exception):
        unwrap_file_key(master, blob, ctx(protection_level=1))
