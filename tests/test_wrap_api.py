import base64
import os
from fastapi.testclient import TestClient

from key_service.api.app import create_app
from key_service.crypto_core import unwrap_file_key, CryptoContext


def _client_unlocked(tmp_path):
    master = os.urandom(32)
    app = create_app()
    app.state.audit_db_path = str(tmp_path / "audit.db")
    from key_service.audit.store import AuditStore
    app.state.audit_store = AuditStore(app.state.audit_db_path)
    app.state.lock_manager.unlock(changed_by="test", reason="test")
    app.state.master_keys = {1: master}
    app.state.active_key_version = 1
    return TestClient(app), master


def _wrap_body(doc="doc-1"):
    return {
        "request_id": "req-7f3a",
        "plaintext_file_key": base64.b64encode(os.urandom(32)).decode(),
        "crypto_context": {
            "environment": "test", "document_id": doc, "key_version": 1,
            "protection_level": 1, "context_schema_version": 2,
        },
    }


def test_wrap_when_locked_is_refused(tmp_path):
    app = create_app()
    from key_service.audit.store import AuditStore
    app.state.audit_store = AuditStore(str(tmp_path / "audit.db"))
    client = TestClient(app)
    resp = client.post("/wrap", json=_wrap_body())
    assert resp.status_code == 409
    assert resp.json()["reason"] == "locked"


def test_wrap_denial_when_locked_is_audited(tmp_path):
    """A denied wrap (locked) writes a deny audit row (forensic history)."""
    app = create_app()
    from key_service.audit.store import AuditStore
    app.state.audit_store = AuditStore(str(tmp_path / "audit.db"))
    client = TestClient(app)
    before = app.state.audit_store.count()
    client.post("/wrap", json=_wrap_body())
    assert app.state.audit_store.count() == before + 1


def test_wrap_malformed_key_is_audited(tmp_path):
    """A malformed-input denial is also recorded."""
    client, _ = _client_unlocked(tmp_path)
    before = client.app.state.audit_store.count()
    bad = _wrap_body()
    bad["plaintext_file_key"] = "not-base64!!!"
    resp = client.post("/wrap", json=bad)
    assert resp.status_code == 400
    assert client.app.state.audit_store.count() == before + 1


def test_wrap_denial_audit_failure_still_denies(tmp_path):
    """If the deny-audit write itself fails, we still deny (no recursion/500)."""
    from key_service.audit.store import AuditWriteError
    app = create_app()

    class FailingStore:
        def append(self, event):  # noqa: ANN001
            raise AuditWriteError("disk full")

    app.state.audit_store = FailingStore()
    client = TestClient(app)
    resp = client.post("/wrap", json=_wrap_body())  # locked → deny path
    # still a clean denial, not a 500
    assert resp.status_code in (409, 503)
    assert "reason" in resp.json()


def test_wrap_roundtrips_and_returns_blob(tmp_path):
    client, master = _client_unlocked(tmp_path)
    body = _wrap_body()
    resp = client.post("/wrap", json=body)
    assert resp.status_code == 200
    blob = resp.json()["wrapped_file_key"]
    assert blob["algorithm"] == "AES-256-GCM-SIV"
    ctx = CryptoContext(environment="test", document_id="doc-1", key_version=1,
                        protection_level=1, context_schema_version=2)
    fk = base64.b64decode(body["plaintext_file_key"])
    assert unwrap_file_key(master, blob, ctx) == fk


def test_wrap_writes_audit(tmp_path):
    client, _ = _client_unlocked(tmp_path)
    before = client.app.state.audit_store.count()
    client.post("/wrap", json=_wrap_body())
    assert client.app.state.audit_store.count() == before + 1


def test_wrap_does_not_log_plaintext(tmp_path, caplog):
    client, _ = _client_unlocked(tmp_path)
    body = _wrap_body()
    client.post("/wrap", json=body)
    assert body["plaintext_file_key"] not in caplog.text


def test_unlock_then_wrap(tmp_path):
    from key_service.crypto_core import create_master_key_file
    from key_service.admin.control import perform_unlock
    mk = str(tmp_path / "mk.json")
    create_master_key_file(mk, passphrase="pw", active_key_version=1)

    app = create_app()
    from key_service.audit.store import AuditStore
    app.state.audit_store = AuditStore(str(tmp_path / "audit.db"))
    app.state.settings.master_key_file = mk
    client = TestClient(app)

    assert client.post("/wrap", json=_wrap_body()).status_code == 409
    perform_unlock(app.state, "pw")
    assert app.state.lock_manager.is_unlocked()
    assert client.post("/wrap", json=_wrap_body()).status_code == 200


def test_wrap_fails_closed_on_audit_write_error(tmp_path):
    """Audit-write failure must fail closed: 503 unavailable, no blob returned."""
    from key_service.audit.store import AuditWriteError
    client, _ = _client_unlocked(tmp_path)

    class FailingStore:
        def append(self, event):  # noqa: ANN001
            raise AuditWriteError("disk full")

    client.app.state.audit_store = FailingStore()
    resp = client.post("/wrap", json=_wrap_body())
    assert resp.status_code == 503
    assert resp.json()["reason"] == "unavailable"
    assert "wrapped_file_key" not in resp.json()


def test_wrap_missing_master_key_is_503_not_500(tmp_path):
    """Unlocked but master_keys is empty -> 503 unavailable, never a 500."""
    client, _ = _client_unlocked(tmp_path)
    client.app.state.master_keys = {}
    resp = client.post("/wrap", json=_wrap_body())
    assert resp.status_code == 503
    assert resp.json()["reason"] == "unavailable"
    assert "wrapped_file_key" not in resp.json()


def test_wrap_rejects_non_active_key_version(tmp_path):
    client, _ = _client_unlocked(tmp_path)
    body = _wrap_body()
    body["crypto_context"]["key_version"] = 2  # active is 1
    resp = client.post("/wrap", json=body)
    assert resp.status_code == 400
    assert resp.json()["reason"] == "malformed_metadata"


def test_wrap_crypto_error_fails_closed_no_leak(tmp_path, monkeypatch):
    """A crypto failure -> 503 unavailable with no traceback/secret in body."""
    client, _ = _client_unlocked(tmp_path)

    def boom(*args, **kwargs):  # noqa: ANN002, ANN003
        raise RuntimeError("secret-internal-detail")

    monkeypatch.setattr("key_service.api.wrap.wrap_file_key", boom)
    resp = client.post("/wrap", json=_wrap_body())
    assert resp.status_code == 503
    body = resp.json()
    assert body["reason"] == "unavailable"
    assert set(body.keys()) == {"request_id", "reason"}
    assert "secret-internal-detail" not in resp.text
    assert "Traceback" not in resp.text


def test_no_public_unlock_or_lock_route(tmp_path):
    """Unlock/lock are CLI-only; there must be no HTTP route for them."""
    app = create_app()
    from key_service.audit.store import AuditStore
    app.state.audit_store = AuditStore(str(tmp_path / "audit.db"))
    client = TestClient(app)
    assert client.post("/unlock", json={"passphrase": "pw"}).status_code == 404
    assert client.post("/lock").status_code == 404
    assert client.post("/admin/unlock", json={"passphrase": "pw"}).status_code == 404


def test_wrap_requires_service_token_when_configured(tmp_path):
    from key_service.audit.store import AuditStore
    from key_service.config import Settings
    master = os.urandom(32)
    app = create_app(Settings(service_token="secret-wrap-token-xyz"))
    app.state.audit_store = AuditStore(str(tmp_path / "audit.db"))
    app.state.lock_manager.unlock(changed_by="t", reason="t")
    app.state.master_keys = {1: master}
    app.state.active_key_version = 1
    client = TestClient(app)
    bad = client.post("/wrap", json=_wrap_body())
    assert bad.status_code == 403
    assert bad.json()["reason"] == "backend_auth_failed"
    ok = client.post("/wrap", json=_wrap_body(),
                     headers={"x-service-token": "secret-wrap-token-xyz"})
    assert ok.status_code == 200


def test_wrap_rate_limited_after_threshold(tmp_path):
    from key_service.audit.store import AuditStore
    from key_service.config import Settings
    master = os.urandom(32)
    app = create_app(Settings(rate_limit_per_document=2))
    app.state.audit_store = AuditStore(str(tmp_path / "audit.db"))
    app.state.lock_manager.unlock(changed_by="t", reason="t")
    app.state.master_keys = {1: master}
    app.state.active_key_version = 1
    client = TestClient(app)
    body = _wrap_body()  # document_id "doc-1"
    assert client.post("/wrap", json=body).status_code == 200
    assert client.post("/wrap", json=body).status_code == 200
    r = client.post("/wrap", json=body)
    assert r.status_code == 429
    assert r.json()["reason"] == "rate_limited"
