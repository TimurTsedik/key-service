import base64
import os

from fastapi.testclient import TestClient

from key_service.api.app import create_app
from key_service.audit.store import AuditStore
from key_service.config import Settings
from key_service.crypto_core import CryptoContext, generate_keypair, sign_ed25519, wrap_file_key
from key_service.grants.token import GrantClaims, encode_grant, signing_input

PRIV, PUB = generate_keypair()
ISS = "backend-1"


def _settings(**over):
    base = dict(issuer_keys={ISS: base64.b64encode(PUB).decode()})
    base.update(over)
    return Settings(**base)


def _app(tmp_path, settings=None):
    app = create_app(settings or _settings())
    app.state.audit_store = AuditStore(str(tmp_path / "audit.db"))
    app.state.lock_manager.unlock(changed_by="test", reason="test")
    mk = os.urandom(32)
    app.state.master_keys = {1: mk}
    app.state.active_key_version = 1
    return app


def _ctx_dict(doc="doc-1", kv=1, pl=1):
    return {"environment": "test", "document_id": doc, "key_version": kv,
            "protection_level": pl, "context_schema_version": 2}


def _wrapped_for(app, doc="doc-1", kv=1, pl=1):
    ctx = CryptoContext(environment="test", document_id=doc, key_version=kv,
                        protection_level=pl, context_schema_version=2)
    fk = os.urandom(32)
    blob = wrap_file_key(app.state.master_keys[kv], fk, ctx)
    return blob, fk


def _claims(**over):
    base = dict(iss=ISS, user_id="u-1", document_id="doc-1", purpose="download",
                session_ref="s", iat=1_000_000_000, exp=1_000_000_060, jti="j-1")
    base.update(over)
    return GrantClaims(**base)


def _grant(claims=None, priv=PRIV):
    claims = claims or _claims()
    return encode_grant(claims, sign_ed25519(priv, signing_input(claims)))


def _body(app, grant=None, ctx=None, blob=None):
    if blob is None:
        blob, _ = _wrapped_for(app)
    return {
        "request_id": "req-1",
        "authorization_grant": grant if grant is not None else _grant(),
        "crypto_context": ctx or _ctx_dict(),
        "wrapped_file_key": blob,
    }


def _patch_now(app, monkeypatch, ts=1_000_000_030):
    import key_service.api.unwrap as mod

    class _FixedDT(mod.datetime):  # type: ignore[misc, valid-type]
        @classmethod
        def now(cls, tz=None):
            from datetime import datetime as _dt, timezone as _tz
            return _dt.fromtimestamp(ts, tz=_tz.utc)

    monkeypatch.setattr(mod, "datetime", _FixedDT)


def test_unwrap_happy_path_returns_plaintext(tmp_path, monkeypatch):
    app = _app(tmp_path)
    _patch_now(app, monkeypatch)
    blob, fk = _wrapped_for(app)
    client = TestClient(app)
    resp = client.post("/unwrap", json=_body(app, blob=blob))
    assert resp.status_code == 200, resp.text
    assert base64.b64decode(resp.json()["plaintext_file_key"]) == fk


def test_unwrap_when_locked_is_denied(tmp_path, monkeypatch):
    app = _app(tmp_path)
    app.state.lock_manager.lock(changed_by="test", reason="test")
    _patch_now(app, monkeypatch)
    client = TestClient(app)
    resp = client.post("/unwrap", json=_body(app))
    assert resp.status_code == 409
    assert resp.json()["reason"] == "locked"


def test_unwrap_bad_service_token_is_backend_auth_failed(tmp_path, monkeypatch):
    app = _app(tmp_path, settings=_settings(service_token="secret-token"))
    _patch_now(app, monkeypatch)
    client = TestClient(app)
    resp = client.post("/unwrap", json=_body(app), headers={"x-service-token": "wrong"})
    assert resp.status_code == 403
    assert resp.json()["reason"] == "backend_auth_failed"


def test_unwrap_good_service_token_passes(tmp_path, monkeypatch):
    app = _app(tmp_path, settings=_settings(service_token="secret-token"))
    _patch_now(app, monkeypatch)
    blob, fk = _wrapped_for(app)
    client = TestClient(app)
    resp = client.post("/unwrap", json=_body(app, blob=blob),
                       headers={"x-service-token": "secret-token"})
    assert resp.status_code == 200, resp.text


def test_unwrap_forged_grant_is_grant_invalid(tmp_path, monkeypatch):
    app = _app(tmp_path)
    _patch_now(app, monkeypatch)
    other_priv, _ = generate_keypair()
    client = TestClient(app)
    resp = client.post("/unwrap", json=_body(app, grant=_grant(priv=other_priv)))
    assert resp.status_code == 403
    assert resp.json()["reason"] == "grant_invalid"


def test_unwrap_expired_grant_is_grant_expired(tmp_path, monkeypatch):
    app = _app(tmp_path)
    _patch_now(app, monkeypatch, ts=1_000_999_999)
    client = TestClient(app)
    resp = client.post("/unwrap", json=_body(app))
    assert resp.status_code == 403
    assert resp.json()["reason"] == "grant_expired"


def test_unwrap_replayed_grant_is_denied(tmp_path, monkeypatch):
    app = _app(tmp_path)
    _patch_now(app, monkeypatch)
    blob, _ = _wrapped_for(app)
    client = TestClient(app)
    first = client.post("/unwrap", json=_body(app, blob=blob))
    assert first.status_code == 200, first.text
    second = client.post("/unwrap", json=_body(app, blob=blob))
    assert second.status_code == 403
    assert second.json()["reason"] == "grant_replayed"


def test_unwrap_unknown_purpose_is_denied(tmp_path, monkeypatch):
    app = _app(tmp_path)
    _patch_now(app, monkeypatch)
    client = TestClient(app)
    resp = client.post("/unwrap", json=_body(app, grant=_grant(_claims(purpose="exfiltrate"))))
    assert resp.status_code == 403
    assert resp.json()["reason"] == "unknown_purpose"


def test_unwrap_document_mismatch_is_context_mismatch(tmp_path, monkeypatch):
    app = _app(tmp_path)
    _patch_now(app, monkeypatch)
    client = TestClient(app)
    body = _body(app, grant=_grant(_claims(document_id="doc-1")), ctx=_ctx_dict(doc="doc-2"))
    resp = client.post("/unwrap", json=body)
    assert resp.status_code == 403
    assert resp.json()["reason"] == "context_mismatch"


def test_unwrap_unsupported_key_version_is_denied(tmp_path, monkeypatch):
    # C3: unknown key versions collapse to context_mismatch (not unsupported_key_version)
    # to avoid leaking which versions exist.
    app = _app(tmp_path)
    _patch_now(app, monkeypatch)
    blob, _ = _wrapped_for(app, kv=1)
    client = TestClient(app)
    body = _body(app, grant=_grant(_claims(document_id="doc-1")),
                 ctx=_ctx_dict(kv=2), blob=blob)
    resp = client.post("/unwrap", json=body)
    assert resp.status_code == 403
    assert resp.json()["reason"] == "context_mismatch"


def test_unwrap_tampered_blob_is_context_mismatch(tmp_path, monkeypatch):
    app = _app(tmp_path)
    _patch_now(app, monkeypatch)
    blob, _ = _wrapped_for(app, doc="doc-1")
    blob["ciphertext"] = base64.b64encode(b"\x00" * 32).decode()
    client = TestClient(app)
    resp = client.post("/unwrap", json=_body(app, blob=blob))
    assert resp.status_code == 403
    assert resp.json()["reason"] == "context_mismatch"


def test_unwrap_allow_is_audited(tmp_path, monkeypatch):
    app = _app(tmp_path)
    _patch_now(app, monkeypatch)
    blob, _ = _wrapped_for(app)
    before = app.state.audit_store.count()
    TestClient(app).post("/unwrap", json=_body(app, blob=blob))
    assert app.state.audit_store.count() == before + 1


def test_unwrap_denial_is_audited(tmp_path, monkeypatch):
    app = _app(tmp_path)
    app.state.lock_manager.lock(changed_by="test", reason="test")
    _patch_now(app, monkeypatch)
    before = app.state.audit_store.count()
    TestClient(app).post("/unwrap", json=_body(app))
    assert app.state.audit_store.count() == before + 1


def test_unwrap_fails_closed_on_audit_write_error(tmp_path, monkeypatch):
    from key_service.audit.store import AuditWriteError
    app = _app(tmp_path)
    _patch_now(app, monkeypatch)
    blob, _ = _wrapped_for(app)

    class FailingStore:
        def append(self, event):  # noqa: ANN001
            raise AuditWriteError("disk full")

    app.state.audit_store = FailingStore()
    resp = TestClient(app).post("/unwrap", json=_body(app, blob=blob))
    assert resp.status_code == 503
    assert resp.json()["reason"] == "unavailable"
    assert "plaintext_file_key" not in resp.json()


def test_unwrap_does_not_log_plaintext(tmp_path, monkeypatch, caplog):
    app = _app(tmp_path)
    _patch_now(app, monkeypatch)
    blob, fk = _wrapped_for(app)
    TestClient(app).post("/unwrap", json=_body(app, blob=blob))
    assert base64.b64encode(fk).decode() not in caplog.text


def test_unwrap_unexpected_crypto_error_fails_closed_as_unavailable(tmp_path, monkeypatch):
    app = _app(tmp_path)
    _patch_now(app, monkeypatch)
    blob, _ = _wrapped_for(app)

    def boom(*args, **kwargs):  # noqa: ANN002, ANN003
        raise RuntimeError("unexpected-internal-bug")

    monkeypatch.setattr("key_service.api.unwrap.unwrap_file_key", boom)
    resp = TestClient(app).post("/unwrap", json=_body(app, blob=blob))
    assert resp.status_code == 503
    assert resp.json()["reason"] == "unavailable"
    assert "plaintext_file_key" not in resp.json()
    assert "unexpected-internal-bug" not in resp.text  # no internal detail leaks


def test_unwrap_route_exists_and_unlock_lock_still_absent(tmp_path):
    app = _app(tmp_path)
    client = TestClient(app)
    # /unwrap is a real route (422 on empty body = validation, not 404)
    assert client.post("/unwrap", json={}).status_code == 422
    # admin ops remain CLI-only
    assert client.post("/unlock", json={"passphrase": "pw"}).status_code == 404
    assert client.post("/lock").status_code == 404


def test_unwrap_rate_limited_after_threshold(tmp_path, monkeypatch):
    app = _app(tmp_path, settings=_settings(rate_limit_per_document=2))
    _patch_now(app, monkeypatch)
    blob, _ = _wrapped_for(app, doc="doc-1")
    client = TestClient(app)
    # two distinct grants (distinct jti) for the same document -> both allowed
    for i in range(2):
        g = _grant(_claims(jti=f"j-{i}"))
        r = client.post("/unwrap", json=_body(app, grant=g, blob=blob))
        assert r.status_code == 200, r.text
    # third trips the per-document bucket (limit 2)
    g = _grant(_claims(jti="j-2"))
    r = client.post("/unwrap", json=_body(app, grant=g, blob=blob))
    assert r.status_code == 429
    assert r.json()["reason"] == "rate_limited"


def test_unwrap_rate_limited_denial_is_audited(tmp_path, monkeypatch):
    app = _app(tmp_path, settings=_settings(rate_limit_per_document=1))
    _patch_now(app, monkeypatch)
    blob, _ = _wrapped_for(app, doc="doc-1")
    client = TestClient(app)
    client.post("/unwrap", json=_body(app, grant=_grant(_claims(jti="j-0")), blob=blob))  # allowed
    before = app.state.audit_store.count()
    client.post("/unwrap", json=_body(app, grant=_grant(_claims(jti="j-1")), blob=blob))  # denied
    assert app.state.audit_store.count() == before + 1


def test_unwrap_service_token_from_file_is_enforced(tmp_path, monkeypatch):
    tok = "file-tok-abcdefghijklmnop"
    tf = tmp_path / "svc.tok"
    tf.write_text(tok + "\n")
    settings = Settings(issuer_keys={ISS: base64.b64encode(PUB).decode()},
                        service_token_file=str(tf))
    app = _app(tmp_path, settings=settings)
    _patch_now(app, monkeypatch)
    blob, _ = _wrapped_for(app)
    client = TestClient(app)
    # missing/wrong header -> denied
    bad = client.post("/unwrap", json=_body(app, blob=blob))
    assert bad.status_code == 403
    assert bad.json()["reason"] == "backend_auth_failed"
    # correct header (the file's token, newline stripped) -> allowed
    ok = client.post("/unwrap", json=_body(app, blob=blob),
                     headers={"x-service-token": tok})
    assert ok.status_code == 200, ok.text


def test_level2_inner_blob_roundtrips_through_wrap_and_unwrap(tmp_path, monkeypatch):
    # The key-service handles ONLY the inner blob of a Level-2 document — the
    # passphrase-derived OUTER layer is client-side and never reaches the server
    # (ADR-0012, Product_Boundary). This proves the key-service half round-trips
    # end-to-end at protection_level=2 through /wrap then /unwrap.
    app = _app(tmp_path)
    _patch_now(app, monkeypatch)
    client = TestClient(app)
    fk = os.urandom(32)
    ctx = _ctx_dict(doc="doc-1", pl=2)
    w = client.post("/wrap", json={
        "request_id": "req-w",
        "plaintext_file_key": base64.b64encode(fk).decode(),
        "crypto_context": ctx,
    })
    assert w.status_code == 200, w.text
    blob = w.json()["wrapped_file_key"]
    u = client.post("/unwrap", json=_body(app, ctx=ctx, blob=blob))
    assert u.status_code == 200, u.text
    assert base64.b64decode(u.json()["plaintext_file_key"]) == fk


def test_unwrap_protection_level_mismatch_is_context_mismatch(tmp_path, monkeypatch):
    # protection_level is bound into the AAD: a blob wrapped at level 2 cannot be
    # unwrapped by claiming level 1. Prevents silently treating an L2 inner blob
    # as an L1 document (or vice versa).
    app = _app(tmp_path)
    _patch_now(app, monkeypatch)
    blob, _ = _wrapped_for(app, doc="doc-1", pl=2)
    client = TestClient(app)
    u = client.post("/unwrap", json=_body(app, ctx=_ctx_dict(doc="doc-1", pl=1), blob=blob))
    assert u.status_code == 403
    assert u.json()["reason"] == "context_mismatch"


def test_unwrap_auto_emergency_locks_when_threshold_exceeded(tmp_path, monkeypatch):
    app = _app(tmp_path, settings=_settings(
        rate_limit_global=100000, emergency_global_threshold=2))
    _patch_now(app, monkeypatch)
    blob, _ = _wrapped_for(app, doc="doc-1")
    client = TestClient(app)
    for i in range(2):
        r = client.post("/unwrap", json=_body(app, grant=_grant(_claims(jti=f"j-{i}")), blob=blob))
        assert r.status_code == 200, r.text
    r = client.post("/unwrap", json=_body(app, grant=_grant(_claims(jti="j-2")), blob=blob))
    assert r.status_code in (409, 429)
    assert app.state.lock_manager.state.value == "emergency_locked"
    assert not app.state.master_keys
    r = client.post("/unwrap", json=_body(app, grant=_grant(_claims(jti="j-3")), blob=blob))
    assert r.status_code == 409
    assert r.json()["reason"] == "locked"


def test_unwrap_autolock_disabled_does_not_lock(tmp_path, monkeypatch):
    app = _app(tmp_path, settings=_settings(
        rate_limit_global=100000, emergency_global_threshold=1,
        emergency_autolock_enabled=False))
    _patch_now(app, monkeypatch)
    blob, _ = _wrapped_for(app, doc="doc-1")
    client = TestClient(app)
    for i in range(3):
        client.post("/unwrap", json=_body(app, grant=_grant(_claims(jti=f"j-{i}")), blob=blob))
    assert app.state.lock_manager.state.value == "unlocked"
    assert app.state.master_keys


def test_auto_emergency_lock_emits_sentry_alarm(tmp_path, monkeypatch):
    calls = []
    import key_service.api.unwrap as mod
    monkeypatch.setattr(mod, "alarm", lambda message, **extra: calls.append(message))
    app = _app(tmp_path, settings=_settings(
        rate_limit_global=100000, emergency_global_threshold=1))
    _patch_now(app, monkeypatch)
    blob, _ = _wrapped_for(app, doc="doc-1")
    client = TestClient(app)
    client.post("/unwrap", json=_body(app, grant=_grant(_claims(jti="j-0")), blob=blob))
    client.post("/unwrap", json=_body(app, grant=_grant(_claims(jti="j-1")), blob=blob))
    assert app.state.lock_manager.state.value == "emergency_locked"
    assert len(calls) == 1
    assert "auto_emergency_lock" in calls[0]


def test_unwrap_retained_old_version_succeeds(tmp_path, monkeypatch):
    app = _app(tmp_path)
    old = app.state.master_keys[1]
    app.state.master_keys = {1: old, 2: os.urandom(32)}  # simulate a rotation
    app.state.active_key_version = 2
    _patch_now(app, monkeypatch)
    blob, fk = _wrapped_for(app, doc="doc-1", kv=1)   # wrapped under retained v1
    client = TestClient(app)
    resp = client.post("/unwrap", json=_body(app, ctx=_ctx_dict(doc="doc-1", kv=1), blob=blob))
    assert resp.status_code == 200, resp.text
    assert base64.b64decode(resp.json()["plaintext_file_key"]) == fk


def test_unwrap_unknown_key_version_is_context_mismatch(tmp_path, monkeypatch):
    app = _app(tmp_path)  # only version 1
    _patch_now(app, monkeypatch)
    blob, _ = _wrapped_for(app, doc="doc-1", kv=1)
    client = TestClient(app)
    resp = client.post("/unwrap", json=_body(app, grant=_grant(_claims(document_id="doc-1")),
                                              ctx=_ctx_dict(doc="doc-1", kv=9), blob=blob))
    assert resp.status_code == 403
    assert resp.json()["reason"] == "context_mismatch"
