from __future__ import annotations

from pydantic import field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

KNOWN_ENVIRONMENTS = {"dev", "test", "staging", "prod"}


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="KEYSVC_", extra="forbid")

    environment: str = "dev"
    master_key_file: str = "master_key.json"
    audit_db: str = "audit.db"
    bind_host: str = "127.0.0.1"  # never default to 0.0.0.0 (no public access)
    bind_port: int = 8081

    @field_validator("environment")
    @classmethod
    def _known_env(cls, v: str) -> str:
        if v not in KNOWN_ENVIRONMENTS:
            raise ValueError(f"environment must be one of {sorted(KNOWN_ENVIRONMENTS)}")
        return v


def gcm_siv_available() -> bool:
    """True if the runtime's OpenSSL provides AES-256-GCM-SIV (ADR-0011)."""
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCMSIV

        AESGCMSIV(b"\x00" * 32)  # construct; raises if unsupported
        return True
    except Exception:
        return False
