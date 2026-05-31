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
    control_socket: str = "key-service.sock"

    @field_validator("environment")
    @classmethod
    def _known_env(cls, v: str) -> str:
        if v not in KNOWN_ENVIRONMENTS:
            raise ValueError(f"environment must be one of {sorted(KNOWN_ENVIRONMENTS)}")
        return v


# Re-exported from crypto_core so config (and tests importing it here) keep working,
# while the actual crypto import stays isolated in crypto_core (ADR-0011, review M4).
from key_service.crypto_core import gcm_siv_available  # noqa: E402

__all__ = ["Settings", "gcm_siv_available"]
