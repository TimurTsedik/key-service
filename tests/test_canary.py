from key_service.canary import CanarySet, canary_digest


def test_digest_is_keyed_and_stable():
    k1, k2 = b"key-one", b"key-two"
    assert canary_digest(k1, "doc-x") == canary_digest(k1, "doc-x")   # stable
    assert canary_digest(k1, "doc-x") != canary_digest(k2, "doc-x")   # keyed
    assert canary_digest(k1, "doc-x") != canary_digest(k1, "doc-y")   # value-bound


def test_hits_detects_user_and_document():
    key = b"secret"
    cs = CanarySet(key, {canary_digest(key, "u-canary")}, {canary_digest(key, "doc-canary")})
    assert cs.hits(user_id="u-canary", document_id="d") == "user"
    assert cs.hits(user_id="u", document_id="doc-canary") == "document"
    assert cs.hits(user_id="u", document_id="d") is None


def test_disabled_when_no_key_or_empty():
    key = b"secret"
    assert CanarySet(None, {canary_digest(key, "u")}, set()).enabled is False
    assert CanarySet(None, {canary_digest(key, "u")}, set()).hits(user_id="u", document_id="d") is None
    assert CanarySet(key, set(), set()).enabled is False
    assert CanarySet(key, set(), set()).hits(user_id="u", document_id="d") is None


def test_from_settings_builds_set():
    from key_service.config import Settings
    key = "hmac-key-123"
    digest = canary_digest(key.encode(), "doc-canary")
    s = Settings(canary_hmac_key=key, canary_document_hashes={digest})
    cs = CanarySet.from_settings(s)
    assert cs.enabled is True
    assert cs.hits(user_id="u", document_id="doc-canary") == "document"
