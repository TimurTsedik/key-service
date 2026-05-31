from fastapi.testclient import TestClient
from key_service.api.app import create_app


def test_health_reports_locked_at_startup():
    client = TestClient(create_app())
    resp = client.get("/health")
    assert resp.status_code == 200
    body = resp.json()
    assert body["status"] == "ok"
    assert body["lock_state"] == "locked"
    assert "active_key_version" in body
    assert "build" in body and "version" in body["build"]


def test_health_exposes_no_secrets():
    client = TestClient(create_app())
    body = client.get("/health").json()
    flat = str(body).lower()
    for forbidden in ("passphrase", "master", "secret", "private"):
        assert forbidden not in flat
