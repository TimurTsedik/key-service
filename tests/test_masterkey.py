import json

import pytest
from typer.testing import CliRunner

from key_service.cli import cli
from key_service.crypto_core.masterkey import (
    create_master_key_file,
    UnlockedMasterKey,
    unlock_master_key,
    InvalidPassphrase,
)


def test_create_then_unlock_roundtrip(tmp_path):
    path = str(tmp_path / "mk.json")
    create_master_key_file(path, passphrase="s3cret", active_key_version=1)
    mk = unlock_master_key(path, passphrase="s3cret")
    assert isinstance(mk, UnlockedMasterKey)
    assert len(mk.key_material) == 32
    assert mk.active_key_version == 1


def test_wrong_passphrase_raises(tmp_path):
    path = str(tmp_path / "mk.json")
    create_master_key_file(path, passphrase="right", active_key_version=1)
    with pytest.raises(InvalidPassphrase):
        unlock_master_key(path, passphrase="wrong")


def test_plaintext_key_not_on_disk(tmp_path):
    path = str(tmp_path / "mk.json")
    create_master_key_file(path, passphrase="pw", active_key_version=1)
    mk = unlock_master_key(path, passphrase="pw")
    raw = open(path, "rb").read()
    assert mk.key_material not in raw  # plaintext master key never written


def test_clear_zeroes_reference(tmp_path):
    path = str(tmp_path / "mk.json")
    create_master_key_file(path, passphrase="pw", active_key_version=1)
    mk = unlock_master_key(path, passphrase="pw")
    mk.clear()
    assert mk.key_material == b""  # best-effort: reference dropped


def _tamper(path, field, value):
    with open(path, encoding="utf-8") as f:
        env = json.load(f)
    env[field] = value
    with open(path, "w", encoding="utf-8") as f:
        json.dump(env, f)


def test_tampering_active_key_version_fails_unlock(tmp_path):
    path = str(tmp_path / "mk.json")
    create_master_key_file(path, passphrase="pw", active_key_version=1)
    _tamper(path, "active_key_version", 99)
    with pytest.raises(InvalidPassphrase):
        unlock_master_key(path, passphrase="pw")


def test_tampering_format_version_fails_unlock(tmp_path):
    path = str(tmp_path / "mk.json")
    create_master_key_file(path, passphrase="pw", active_key_version=1)
    _tamper(path, "format_version", 2)
    with pytest.raises(InvalidPassphrase):
        unlock_master_key(path, passphrase="pw")


def test_cli_init_creates_file(tmp_path):
    path = str(tmp_path / "mk.json")
    runner = CliRunner()
    result = runner.invoke(cli, ["init", "--master-key-file", path],
                           input="mypassphrase\nmypassphrase\n")
    assert result.exit_code == 0
    assert "mypassphrase" not in result.output  # passphrase not logged
    mk = unlock_master_key(path, passphrase="mypassphrase")
    assert len(mk.key_material) == 32
