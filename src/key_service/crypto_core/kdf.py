from __future__ import annotations

from dataclasses import dataclass

from argon2.low_level import Type, hash_secret_raw


@dataclass(frozen=True)
class KdfParams:
    time_cost: int
    memory_cost: int  # KiB
    parallelism: int


DEFAULT_KDF_PARAMS = KdfParams(time_cost=3, memory_cost=65536, parallelism=4)

KEK_LEN = 32


def derive_kek(passphrase: str, salt: bytes, params: KdfParams) -> bytes:
    """Argon2id KEK derivation (ADR-0002 manual UnlockProvider)."""
    return hash_secret_raw(
        secret=passphrase.encode("utf-8"),
        salt=salt,
        time_cost=params.time_cost,
        memory_cost=params.memory_cost,
        parallelism=params.parallelism,
        hash_len=KEK_LEN,
        type=Type.ID,
    )
