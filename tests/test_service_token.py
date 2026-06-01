import logging

import pytest
from fastapi.testclient import TestClient

from key_service.api.app import create_app, verify_runtime
from key_service.config import Settings


def test_resolved_token_is_none_when_unset():
    assert Settings().resolved_service_token() is None


def test_resolved_token_uses_env_value_when_only_env_set():
    s = Settings(service_token="tok-from-env-1234567890")
    assert s.resolved_service_token() == "tok-from-env-1234567890"


def test_resolved_token_reads_file_and_strips_newline(tmp_path):
    f = tmp_path / "tok"
    f.write_text("tok-from-file-1234567890\n")
    s = Settings(service_token_file=str(f))
    assert s.resolved_service_token() == "tok-from-file-1234567890"


def test_file_wins_over_env_when_both_set(tmp_path):
    f = tmp_path / "tok"
    f.write_text("file-wins-1234567890\n")
    s = Settings(service_token="env-loses", service_token_file=str(f))
    assert s.resolved_service_token() == "file-wins-1234567890"


def test_empty_file_resolves_to_none(tmp_path):
    f = tmp_path / "tok"
    f.write_text("   \n")
    s = Settings(service_token_file=str(f))
    assert s.resolved_service_token() is None


def test_missing_token_file_raises(tmp_path):
    s = Settings(service_token_file=str(tmp_path / "does-not-exist"))
    with pytest.raises(OSError):
        s.resolved_service_token()


def test_verify_runtime_warns_but_allows_when_disabled_in_dev(caplog):
    with caplog.at_level(logging.WARNING):
        verify_runtime(Settings(environment="dev"))  # no token -> warn, no raise
    assert any("transport auth DISABLED" in r.message for r in caplog.records)


def test_verify_runtime_refuses_boot_in_prod_without_token():
    with pytest.raises(RuntimeError, match="transport auth required"):
        verify_runtime(Settings(environment="prod"))


def test_verify_runtime_refuses_boot_in_staging_without_token():
    with pytest.raises(RuntimeError, match="transport auth required"):
        verify_runtime(Settings(environment="staging"))


def test_verify_runtime_allows_prod_with_strong_token():
    verify_runtime(Settings(environment="prod", service_token="a" * 16))  # no raise


def test_verify_runtime_rejects_too_short_token():
    with pytest.raises(RuntimeError, match="too short"):
        verify_runtime(Settings(environment="dev", service_token="short"))


def test_serving_app_runs_guard_and_refuses_prod_without_token():
    app = create_app(Settings(environment="prod"))  # no token
    with pytest.raises(RuntimeError, match="transport auth required"):
        with TestClient(app):  # entering triggers lifespan startup -> guard runs
            pass


def test_serving_app_starts_in_prod_with_strong_token():
    app = create_app(Settings(environment="prod", service_token="a" * 16))
    with TestClient(app):  # should start cleanly (guard passes)
        pass


def test_serving_app_starts_in_dev_without_token():
    app = create_app(Settings(environment="dev"))  # warns, does not raise
    with TestClient(app):
        pass
