"""Integration tests for the honeytoken canary tripwire on /unwrap (ADR-0013)."""
import base64
import os

from fastapi.testclient import TestClient

from key_service.api.app import create_app
from key_service.audit.store import AuditStore
from key_service.canary import CanarySet, canary_digest
from key_service.config import Settings
from key_service.crypto_core import CryptoContext, generate_keypair, sign_ed25519, wrap_file_key
from key_service.grants.token import GrantClaims, encode_grant, signing_input

PRIV, PUB = generate_keypair()
ISS = "backend-1"
HKEY = b"canary-hmac-key"


def _settings(**over):
    base = dict(issuer_keys={ISS: base64.b64encode(PUB).decode()})
    base.update(over)
    return Settings(**base)


def _app(tmp_path, *, canary, settings=None):
    app = create_app(settings or _settings())
    app.state.audit_store = AuditStore(str(tmp_path / "audit.db"))
    app.state.lock_manager.unlock(changed_by="test", reason="test")
    app.state.master_keys = {1: os.urandom(32)}
    app.state.active_key_version = 1
    app.state.canary = canary
    return app


def _ctx(doc="doc-1", kv=1, pl=1):
    return {"environment": "test", "document_id": doc, "key_version": kv,
            "protection_level": pl, "context_schema_version": 2}


def _wrapped(app, doc="doc-1"):
    ctx = CryptoContext(environment="test", document_id=doc, key_version=1,
                        protection_level=1, context_schema_version=2)
    fk = os.urandom(32)
    return wrap_file_key(app.state.master_keys[1], fk, ctx), fk


def _claims(**over):
    base = dict(iss=ISS, user_id="u-1", document_id="doc-1", purpose="download",
                session_ref="s", iat=1_000_000_000, exp=1_000_000_060, jti="j-1")
    base.update(over)
    return GrantClaims(**base)


def _grant(claims=None, priv=PRIV):
    claims = claims or _claims()
    return encode_grant(claims, sign_ed25519(priv, signing_input(claims)))


def _body(grant, ctx, blob):
    return {"request_id": "req-1", "authorization_grant": grant,
            "crypto_context": ctx, "wrapped_file_key": blob}


def _patch_now(monkeypatch, ts=1_000_000_030):
    import key_service.api.unwrap as mod

    class _FixedDT(mod.datetime):  # type: ignore[misc, valid-type]
        @classmethod
        def now(cls, tz=None):
            from datetime import datetime as _dt, timezone as _tz
            return _dt.fromtimestamp(ts, tz=_tz.utc)

    monkeypatch.setattr(mod, "datetime", _FixedDT)


def _canary(*, users=(), docs=()):
    return CanarySet(HKEY, {canary_digest(HKEY, u) for u in users},
                     {canary_digest(HKEY, d) for d in docs})


def test_canary_document_trips_emergency_lock(tmp_path, monkeypatch):
    app = _app(tmp_path, canary=_canary(docs=["doc-canary"]))
    _patch_now(monkeypatch)
    blob, _ = _wrapped(app, doc="doc-canary")
    grant = _grant(_claims(document_id="doc-canary"))
    resp = TestClient(app).post("/unwrap", json=_body(grant, _ctx(doc="doc-canary"), blob))
    assert resp.status_code == 409
    assert resp.json()["reason"] == "locked"          # stealthy: not "canary"
    assert app.state.lock_manager.state.value == "emergency_locked"
    assert not app.state.master_keys


def test_canary_user_trips_emergency_lock(tmp_path, monkeypatch):
    app = _app(tmp_path, canary=_canary(users=["u-canary"]))
    _patch_now(monkeypatch)
    blob, _ = _wrapped(app, doc="doc-1")
    grant = _grant(_claims(user_id="u-canary"))      # canary user, real document
    resp = TestClient(app).post("/unwrap", json=_body(grant, _ctx(doc="doc-1"), blob))
    assert resp.status_code == 409
    assert resp.json()["reason"] == "locked"
    assert app.state.lock_manager.state.value == "emergency_locked"


def test_canary_audits_a_canary_trip_row(tmp_path, monkeypatch):
    app = _app(tmp_path, canary=_canary(docs=["doc-canary"]))
    _patch_now(monkeypatch)
    blob, _ = _wrapped(app, doc="doc-canary")
    grant = _grant(_claims(document_id="doc-canary"))
    TestClient(app).post("/unwrap", json=_body(grant, _ctx(doc="doc-canary"), blob))
    # a dedicated canary_trip event was written
    import sqlite3
    rows = sqlite3.connect(str(tmp_path / "audit.db")).execute(
        "select operation from audit_events where operation='canary_trip'").fetchall()
    assert rows, "expected a canary_trip audit row"


def test_canary_alarm_emitted(tmp_path, monkeypatch):
    calls = []
    import key_service.api.unwrap as mod
    monkeypatch.setattr(mod, "alarm", lambda message, **extra: calls.append((message, extra)))
    app = _app(tmp_path, canary=_canary(docs=["doc-canary"]))
    _patch_now(monkeypatch)
    blob, _ = _wrapped(app, doc="doc-canary")
    grant = _grant(_claims(document_id="doc-canary"))
    TestClient(app).post("/unwrap", json=_body(grant, _ctx(doc="doc-canary"), blob))
    assert any(m == "canary_tripped" and e.get("field") == "document" for m, e in calls)


def test_canary_autolock_disabled_denies_without_locking(tmp_path, monkeypatch):
    app = _app(tmp_path, canary=_canary(docs=["doc-canary"]),
               settings=_settings(canary_autolock_enabled=False))
    _patch_now(monkeypatch)
    blob, _ = _wrapped(app, doc="doc-canary")
    grant = _grant(_claims(document_id="doc-canary"))
    resp = TestClient(app).post("/unwrap", json=_body(grant, _ctx(doc="doc-canary"), blob))
    assert resp.status_code == 403
    assert resp.json()["reason"] == "context_mismatch"   # stealthy, not "canary"
    assert app.state.lock_manager.state.value == "unlocked"
    assert app.state.master_keys


def test_canary_not_tripped_by_unsigned_grant(tmp_path, monkeypatch):
    # anti-DoS: a forged grant with a canary document must die at the signature check,
    # NOT trip the canary / lock the service.
    app = _app(tmp_path, canary=_canary(docs=["doc-canary"]))
    _patch_now(monkeypatch)
    blob, _ = _wrapped(app, doc="doc-canary")
    other_priv, _ = generate_keypair()
    grant = _grant(_claims(document_id="doc-canary"), priv=other_priv)  # bad signature
    resp = TestClient(app).post("/unwrap", json=_body(grant, _ctx(doc="doc-canary"), blob))
    assert resp.status_code == 403
    assert resp.json()["reason"] == "grant_invalid"
    assert app.state.lock_manager.state.value == "unlocked"   # NOT locked


def test_no_canary_config_is_normal_unwrap(tmp_path, monkeypatch):
    app = _app(tmp_path, canary=_canary())   # disabled
    _patch_now(monkeypatch)
    blob, fk = _wrapped(app, doc="doc-1")
    resp = TestClient(app).post("/unwrap", json=_body(_grant(), _ctx(doc="doc-1"), blob))
    assert resp.status_code == 200, resp.text
    assert base64.b64decode(resp.json()["plaintext_file_key"]) == fk
