import json
import os

import pytest
from typer.testing import CliRunner

from key_service.cli import cli
from key_service.crypto_core import (
    CryptoContext,
    create_master_key_file,
    rewrap_file_key,
    rotate_master_key_file,
    unlock_master_key,
    unwrap_file_key,
    wrap_file_key,
)
from key_service.crypto_core.masterkey import (
    InvalidPassphrase,
    UnlockedMasterKey,
)


def test_create_then_unlock_roundtrip(tmp_path):
    path = str(tmp_path / "mk.json")
    create_master_key_file(path, passphrase="s3cret", active_key_version=1)
    mk = unlock_master_key(path, passphrase="s3cret")
    assert isinstance(mk, UnlockedMasterKey)
    assert mk.active_key_version == 1
    assert len(mk.active_key) == 32
    assert set(mk.keys) == {1}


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
    assert mk.active_key not in raw  # plaintext master key never written


def test_clear_zeroes_reference(tmp_path):
    path = str(tmp_path / "mk.json")
    create_master_key_file(path, passphrase="pw", active_key_version=1)
    mk = unlock_master_key(path, passphrase="pw")
    mk.clear()
    assert mk.keys == {}  # best-effort: reference dropped


def _tamper(path, field, value):
    with open(path, encoding="utf-8") as f:
        env = json.load(f)
    env[field] = value
    with open(path, "w", encoding="utf-8") as f:
        json.dump(env, f)


def test_tampering_active_key_version_fails_unlock(tmp_path):
    """Tampering active_key_version on a v2 file fails closed at unlock: the field
    is bound into every entry's AAD (SR-0002 F3, preserved), so flipping it makes
    all entries fail to decrypt → InvalidPassphrase (not a deferred KeyError)."""
    path = str(tmp_path / "mk.json")
    create_master_key_file(path, passphrase="pw", active_key_version=1)
    _tamper(path, "active_key_version", 99)
    with pytest.raises(InvalidPassphrase):
        unlock_master_key(path, passphrase="pw")


def test_tampering_format_version_fails_unlock(tmp_path):
    path = str(tmp_path / "mk.json")
    create_master_key_file(path, passphrase="pw", active_key_version=1)
    _tamper(path, "format_version", 99)
    # format_version 99 is not 1 or 2; _decrypt_keys iterates env["keys"] which
    # does exist in v2 format — but none match the expected AAD for fv=99 vs fv=2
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
    assert len(mk.active_key) == 32


def test_v1_file_unlocks_as_single_version_map(tmp_path):
    p = str(tmp_path / "mk.json")
    create_master_key_file(p, passphrase="pw", active_key_version=1)
    u = unlock_master_key(p, passphrase="pw")
    assert u.active_key_version == 1
    assert set(u.keys) == {1}
    assert u.active_key == u.keys[1]
    assert len(u.active_key) == 32


def test_rotate_adds_new_active_version_keeps_old(tmp_path):
    p = str(tmp_path / "mk.json")
    create_master_key_file(p, passphrase="pw", active_key_version=1)
    before = unlock_master_key(p, passphrase="pw")
    rotate_master_key_file(p, passphrase="pw")
    after = unlock_master_key(p, passphrase="pw")
    assert after.active_key_version == 2
    assert set(after.keys) == {1, 2}
    assert after.keys[1] == before.keys[1]
    assert after.keys[2] != after.keys[1]


def test_rotate_wrong_passphrase_raises(tmp_path):
    p = str(tmp_path / "mk.json")
    create_master_key_file(p, passphrase="pw", active_key_version=1)
    try:
        rotate_master_key_file(p, passphrase="wrong")
        raised = False
    except InvalidPassphrase:
        raised = True
    assert raised


def test_old_blob_still_unwraps_after_rotation(tmp_path):
    p = str(tmp_path / "mk.json")
    create_master_key_file(p, passphrase="pw", active_key_version=1)
    u1 = unlock_master_key(p, passphrase="pw")
    ctx1 = CryptoContext(environment="test", document_id="d", key_version=1,
                         protection_level=1, context_schema_version=2)
    fk = os.urandom(32)
    blob = wrap_file_key(u1.keys[1], fk, ctx1)
    rotate_master_key_file(p, passphrase="pw")
    u2 = unlock_master_key(p, passphrase="pw")
    assert unwrap_file_key(u2.keys[1], blob, ctx1) == fk


def test_rewrap_migrates_file_key_to_active_version(tmp_path):
    p = str(tmp_path / "mk.json")
    create_master_key_file(p, passphrase="pw", active_key_version=1)
    u1 = unlock_master_key(p, passphrase="pw")
    ctx1 = CryptoContext(environment="test", document_id="d", key_version=1,
                         protection_level=1, context_schema_version=2)
    fk = os.urandom(32)
    blob_v1 = wrap_file_key(u1.keys[1], fk, ctx1)
    rotate_master_key_file(p, passphrase="pw")
    u2 = unlock_master_key(p, passphrase="pw")
    blob_v2 = rewrap_file_key(u2, blob_v1, ctx1)
    ctx2 = CryptoContext(environment="test", document_id="d", key_version=2,
                         protection_level=1, context_schema_version=2)
    assert blob_v2["key_version"] == 2
    assert unwrap_file_key(u2.keys[2], blob_v2, ctx2) == fk


def test_tampering_active_key_version_after_rotation_fails(tmp_path):
    import json

    from key_service.crypto_core import InvalidPassphrase
    p = str(tmp_path / "mk.json")
    create_master_key_file(p, passphrase="pw", active_key_version=1)
    rotate_master_key_file(p, passphrase="pw")  # now active=2, keys {1,2}
    with open(p, encoding="utf-8") as f:
        env = json.load(f)
    env["active_key_version"] = 1  # tamper: redirect active to the old version
    with open(p, "w", encoding="utf-8") as f:
        json.dump(env, f)
    try:
        unlock_master_key(p, passphrase="pw")
        raised = False
    except InvalidPassphrase:
        raised = True
    assert raised
