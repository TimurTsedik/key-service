from typer.testing import CliRunner

from key_service.cli import cli
from key_service.crypto_core import create_master_key_file, unlock_master_key


def test_cli_rotate_bumps_active_version(tmp_path):
    p = str(tmp_path / "mk.json")
    create_master_key_file(p, passphrase="pw", active_key_version=1)
    result = CliRunner().invoke(cli, ["rotate", "--master-key-file", p], input="pw\n")
    assert result.exit_code == 0, result.output
    u = unlock_master_key(p, passphrase="pw")
    assert u.active_key_version == 2
    assert set(u.keys) == {1, 2}


def test_cli_rotate_wrong_passphrase_fails(tmp_path):
    p = str(tmp_path / "mk.json")
    create_master_key_file(p, passphrase="pw", active_key_version=1)
    result = CliRunner().invoke(cli, ["rotate", "--master-key-file", p], input="wrong\n")
    assert result.exit_code == 1
    assert "rotate failed: wrong passphrase" in result.output
