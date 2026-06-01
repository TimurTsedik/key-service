from __future__ import annotations

import base64
import json
import os
from dataclasses import dataclass

from cryptography.hazmat.primitives.ciphers.aead import AESGCMSIV

from key_service.crypto_core.aead import CryptoContext, WrappedBlob, unwrap_file_key, wrap_file_key
from key_service.crypto_core.kdf import DEFAULT_KDF_PARAMS, KdfParams, derive_kek

FORMAT_VERSION = 2
MASTER_KEY_LEN = 32
KEK_NONCE_LEN = 12
SALT_LEN = 16


def _master_aad(format_version: int, key_version: int, active_key_version: int) -> bytes:
    """AAD binding the envelope format_version, THIS key's version, AND the file's
    active_key_version. Tampering with any of the three on disk makes the entry's
    decrypt fail (SR-0002 F3 — preserved per-version, incl. active_key_version which
    v1 also authenticated)."""
    return b"key-service-master-key-v1|fv=%d|kv=%d|akv=%d" % (
        format_version, key_version, active_key_version)


class InvalidPassphrase(Exception):
    """Raised when the passphrase does not decrypt the master-key file."""


def _b64e(b: bytes) -> str:
    return base64.b64encode(b).decode("ascii")


def _b64d(s: str) -> bytes:
    return base64.b64decode(s.encode("ascii"))


@dataclass
class UnlockedMasterKey:
    keys: dict[int, bytes]          # version -> 32-byte master key
    active_key_version: int

    @property
    def active_key(self) -> bytes:
        return self.keys[self.active_key_version]

    def key_for(self, version: int) -> bytes | None:
        return self.keys.get(version)

    def clear(self) -> None:
        """Best-effort clear (ADR-0002: not guaranteed in managed runtimes)."""
        self.keys = {}


def _atomic_write_0600(path: str, envelope: dict[str, object]) -> None:
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(envelope, f)
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)


def _build_envelope(
    kek: bytes, salt: bytes, params: KdfParams, keys: dict[int, bytes],
    active_key_version: int,
) -> dict[str, object]:
    entries: dict[str, dict[str, str]] = {}
    for version, key in keys.items():
        nonce = os.urandom(KEK_NONCE_LEN)
        aad = _master_aad(FORMAT_VERSION, version, active_key_version)
        entries[str(version)] = {
            "kek_nonce": _b64e(nonce),
            "encrypted_master_key": _b64e(AESGCMSIV(kek).encrypt(nonce, key, aad)),
        }
    return {
        "format_version": FORMAT_VERSION,
        "kdf": "argon2id",
        "kdf_salt": _b64e(salt),
        "kdf_params": {
            "time_cost": params.time_cost,
            "memory_cost": params.memory_cost,
            "parallelism": params.parallelism,
        },
        "wrap_alg": "AES-256-GCM-SIV",
        "active_key_version": active_key_version,
        "keys": entries,
    }


def create_master_key_file(
    path: str, *, passphrase: str, active_key_version: int,
    params: KdfParams = DEFAULT_KDF_PARAMS,
) -> None:
    salt = os.urandom(SALT_LEN)
    kek = derive_kek(passphrase, salt, params)
    keys = {active_key_version: os.urandom(MASTER_KEY_LEN)}
    _atomic_write_0600(path, _build_envelope(kek, salt, params, keys, active_key_version))


def _decrypt_keys(env: dict[str, object], kek: bytes) -> dict[int, bytes]:
    """Decrypt all key entries from a v1 or v2 envelope into {version: key}."""
    fv = int(str(env["format_version"]))
    if fv == 1:
        akv = int(str(env["active_key_version"]))
        aad = b"key-service-master-key-v1|fv=%d|akv=%d" % (1, akv)
        key = AESGCMSIV(kek).decrypt(
            _b64d(str(env["kek_nonce"])), _b64d(str(env["encrypted_master_key"])), aad)
        return {akv: key}
    akv = int(str(env["active_key_version"]))
    out: dict[int, bytes] = {}
    keys_map = env["keys"]
    assert isinstance(keys_map, dict)
    for version_str, entry in keys_map.items():
        version = int(version_str)
        aad = _master_aad(fv, version, akv)
        assert isinstance(entry, dict)
        out[version] = AESGCMSIV(kek).decrypt(
            _b64d(str(entry["kek_nonce"])), _b64d(str(entry["encrypted_master_key"])), aad)
    return out


def unlock_master_key(path: str, *, passphrase: str) -> UnlockedMasterKey:
    with open(path, encoding="utf-8") as f:
        env: dict[str, object] = json.load(f)
    params = KdfParams(**env["kdf_params"])  # type: ignore[arg-type]
    kek = derive_kek(passphrase, _b64d(str(env["kdf_salt"])), params)
    try:
        keys = _decrypt_keys(env, kek)
    except Exception as exc:
        raise InvalidPassphrase("passphrase did not decrypt master key") from exc
    active = int(str(env["active_key_version"]))
    if active not in keys:
        # fail closed at unlock rather than deferring to a lazy `active_key` access
        raise InvalidPassphrase("active key version not present in key set")
    return UnlockedMasterKey(keys=keys, active_key_version=active)


def rotate_master_key_file(path: str, *, passphrase: str) -> int:
    """Add a fresh master key as a new active version; retain all old versions.
    Returns the new active version. Offline op; re-unlock the service afterwards.
    Rotation rewraps FILE KEYS, not document bytes (ADR-0006); see rewrap_file_key."""
    with open(path, encoding="utf-8") as f:
        env: dict[str, object] = json.load(f)
    params = KdfParams(**env["kdf_params"])  # type: ignore[arg-type]
    salt = _b64d(str(env["kdf_salt"]))
    kek = derive_kek(passphrase, salt, params)
    try:
        keys = _decrypt_keys(env, kek)
    except Exception as exc:
        raise InvalidPassphrase("passphrase did not decrypt master key") from exc
    new_version = max(keys) + 1
    keys[new_version] = os.urandom(MASTER_KEY_LEN)
    _atomic_write_0600(path, _build_envelope(kek, salt, params, keys, new_version))
    return new_version


def rewrap_file_key(
    unlocked: UnlockedMasterKey, blob: WrappedBlob, ctx: CryptoContext,
) -> WrappedBlob:
    """Rotation primitive: decrypt a file key under its current version
    (ctx.key_version) and re-encrypt under the active version. The plaintext file
    key never leaves this function. ctx describes the EXISTING blob; the returned
    blob is at the active version with matching AAD."""
    old_key = unlocked.key_for(ctx.key_version)
    if old_key is None:
        raise InvalidPassphrase(f"no retained key for version {ctx.key_version}")
    file_key = unwrap_file_key(old_key, dict(blob), ctx)
    new_ctx = CryptoContext(
        environment=ctx.environment, document_id=ctx.document_id,
        key_version=unlocked.active_key_version, protection_level=ctx.protection_level,
        context_schema_version=ctx.context_schema_version,
    )
    return wrap_file_key(unlocked.active_key, file_key, new_ctx)
