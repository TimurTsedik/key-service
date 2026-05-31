import pytest
from key_service.config import Settings, gcm_siv_available


def test_settings_defaults(tmp_path):
    s = Settings(master_key_file=str(tmp_path / "mk.json"),
                 audit_db=str(tmp_path / "audit.db"),
                 environment="test")
    assert s.environment == "test"
    assert s.bind_host == "127.0.0.1"  # private by default


def test_environment_must_be_known(tmp_path):
    with pytest.raises(ValueError):
        Settings(master_key_file=str(tmp_path / "mk.json"),
                 audit_db=str(tmp_path / "audit.db"),
                 environment="banana")


def test_gcm_siv_available_returns_bool():
    # On a correct OpenSSL 3.2+ build this is True; the function must not raise.
    assert isinstance(gcm_siv_available(), bool)


def test_settings_has_control_socket_default(tmp_path):
    s = Settings(master_key_file=str(tmp_path / "mk.json"),
                 audit_db=str(tmp_path / "audit.db"),
                 environment="test")
    assert s.control_socket == "key-service.sock"


def test_main_module_imports_without_side_effects():
    import key_service.__main__ as m
    assert callable(m.main)
