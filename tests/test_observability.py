from key_service.config import Settings
from key_service.observability import alarm, init_sentry, scrub_event


def test_scrub_event_drops_request_headers_cookies_and_body():
    event = {"request": {
        "headers": {"x-service-token": "super-secret", "user-agent": "x"},
        "cookies": {"sid": "abc"},
        "data": {"plaintext_file_key": "AAA="},
        "query_string": "a=b",
        "url": "http://x/unwrap",
    }}
    out = scrub_event(event, {})
    assert "headers" not in out["request"]
    assert "cookies" not in out["request"]
    assert "data" not in out["request"]
    assert "query_string" not in out["request"]
    assert out["request"]["url"] == "http://x/unwrap"


def test_scrub_event_redacts_sensitive_extra_keys():
    event = {"extra": {
        "service_token": "tok", "grant": "g.sig", "master_key": "mk",
        "note": "safe-value", "nested": {"passphrase": "pw", "count": 5},
    }}
    out = scrub_event(event, {})
    ex = out["extra"]
    assert ex["service_token"] == "[redacted]"
    assert ex["grant"] == "[redacted]"
    assert ex["master_key"] == "[redacted]"
    assert ex["note"] == "safe-value"
    assert ex["nested"]["passphrase"] == "[redacted]"
    assert ex["nested"]["count"] == 5


def test_init_sentry_disabled_without_dsn_returns_false():
    assert init_sentry(Settings()) is False


def test_init_sentry_passes_safe_options(monkeypatch):
    captured = {}
    import key_service.observability as obs

    def fake_init(**kwargs):
        captured.update(kwargs)

    monkeypatch.setattr(obs.sentry_sdk, "init", fake_init)
    assert init_sentry(Settings(sentry_dsn="https://k@example.test/1")) is True
    assert captured["send_default_pii"] is False
    assert captured["max_request_body_size"] == "never"
    assert captured["before_send"] is scrub_event


def test_alarm_is_noop_when_uninitialized():
    alarm("auto_emergency_lock: test", reason="threshold")


def test_init_sentry_disables_frame_local_variables(monkeypatch):
    captured = {}
    import key_service.observability as obs
    monkeypatch.setattr(obs.sentry_sdk, "init", lambda **kw: captured.update(kw))
    from key_service.config import Settings
    obs.init_sentry(Settings(sentry_dsn="https://k@example.test/1"))
    assert captured["include_local_variables"] is False


def test_scrub_event_redacts_exception_frame_vars():
    event = {"exception": {"values": [{"stacktrace": {"frames": [
        {"function": "unwrap", "vars": {"master_key": "MK_LEAK", "i": 3}},
    ]}}]}}
    out = scrub_event(event, {})
    frame = out["exception"]["values"][0]["stacktrace"]["frames"][0]
    assert frame["vars"]["master_key"] == "[redacted]"
    assert frame["vars"]["i"] == 3


def test_scrub_event_redacts_breadcrumb_data():
    event = {"breadcrumbs": {"values": [
        {"message": "x", "data": {"file_key": "FK_LEAK", "grant": "G_LEAK", "ok": 1}},
    ]}}
    out = scrub_event(event, {})
    data = out["breadcrumbs"]["values"][0]["data"]
    assert data["file_key"] == "[redacted]"
    assert data["grant"] == "[redacted]"
    assert data["ok"] == 1
