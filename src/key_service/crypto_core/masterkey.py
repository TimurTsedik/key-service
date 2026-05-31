from __future__ import annotations

import base64
import json
import os
from dataclasses import dataclass

from cryptography.hazmat.primitives.ciphers.aead import AESGCMSIV

from key_service.crypto_core.kdf import DEFAULT_KDF_PARAMS, KdfParams, derive_kek

FORMAT_VERSION = 1
MASTER_KEY_LEN = 32
KEK_NONCE_LEN = 12
SALT_LEN = 16


def _master_aad(format_version: int, active_key_version: int) -> bytes:
    """AAD binding the envelope's format_version and active_key_version, so that
    tampering with either field on disk makes decrypt fail (SR-0002 F3)."""
    return b"key-service-master-key-v1|fv=%d|akv=%d" % (
        format_version, active_key_version)


class InvalidPassphrase(Exception):
    """Raised when the passphrase does not decrypt the master-key file."""


def _b64e(b: bytes) -> str:
    return base64.b64encode(b).decode("ascii")


def _b64d(s: str) -> bytes:
    return base64.b64decode(s.encode("ascii"))


@dataclass
class UnlockedMasterKey:
    key_material: bytes
    active_key_version: int

    def clear(self) -> None:
        """Best-effort clear (ADR-0002: not guaranteed in managed runtimes)."""
        self.key_material = b""


def create_master_key_file(
    path: str, *, passphrase: str, active_key_version: int,
    params: KdfParams = DEFAULT_KDF_PARAMS,
) -> None:
    master_key = os.urandom(MASTER_KEY_LEN)
    salt = os.urandom(SALT_LEN)
    kek = derive_kek(passphrase, salt, params)
    nonce = os.urandom(KEK_NONCE_LEN)
    aad = _master_aad(FORMAT_VERSION, active_key_version)
    encrypted = AESGCMSIV(kek).encrypt(nonce, master_key, aad)
    envelope = {
        "format_version": FORMAT_VERSION,
        "kdf": "argon2id",
        "kdf_salt": _b64e(salt),
        "kdf_params": {
            "time_cost": params.time_cost,
            "memory_cost": params.memory_cost,
            "parallelism": params.parallelism,
        },
        "wrap_alg": "AES-256-GCM-SIV",
        "kek_nonce": _b64e(nonce),
        "encrypted_master_key": _b64e(encrypted),
        "active_key_version": active_key_version,
    }
    tmp = path + ".tmp"
    # create the temp file 0600 *before* writing, so the encrypted envelope is
    # never briefly world-readable (review H1)
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(envelope, f)
    os.chmod(tmp, 0o600)  # belt-and-suspenders vs. umask
    os.replace(tmp, path)


def unlock_master_key(path: str, *, passphrase: str) -> UnlockedMasterKey:
    with open(path, encoding="utf-8") as f:
        env = json.load(f)
    params = KdfParams(**env["kdf_params"])
    kek = derive_kek(passphrase, _b64d(env["kdf_salt"]), params)
    aad = _master_aad(int(env["format_version"]), int(env["active_key_version"]))
    try:
        master_key = AESGCMSIV(kek).decrypt(
            _b64d(env["kek_nonce"]), _b64d(env["encrypted_master_key"]), aad
        )
    except Exception as exc:
        raise InvalidPassphrase("passphrase did not decrypt master key") from exc
    return UnlockedMasterKey(key_material=master_key,
                             active_key_version=int(env["active_key_version"]))
