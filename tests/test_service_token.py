import pytest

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
