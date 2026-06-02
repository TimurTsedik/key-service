from __future__ import annotations

from pydantic import Field, field_validator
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

    # --- M2 grant verification (unwrap) ---
    issuer_keys: dict[str, str] = {}            # iss -> base64 Ed25519 PUBLIC key
    service_token: str | None = None            # transport-auth service token
                                                 # (ADR-0005 v1). Prefer
                                                 # service_token_file in prod.
    service_token_file: str | None = None        # path to a file holding the token
                                                 # (preferred: keeps it out of env/
                                                 # argv). Takes precedence over
                                                 # service_token when set.
    allowed_purposes: set[str] = {"download", "analysis"}
    clock_skew_seconds: int = Field(default=5, ge=0)
    max_grant_ttl_seconds: int = Field(default=120, ge=1)

    # --- rate limits (per-unwrap; Rate_Limiting_Model) ---
    rate_limit_window_seconds: int = Field(default=60, ge=1)
    rate_limit_global: int = Field(default=600, ge=1)
    rate_limit_per_iss: int = Field(default=600, ge=1)
    rate_limit_per_user: int = Field(default=120, ge=1)
    rate_limit_per_document: int = Field(default=60, ge=1)
    rate_limit_per_purpose: int = Field(default=600, ge=1)
    emergency_global_threshold: int = Field(default=5000, ge=1)
    emergency_autolock_enabled: bool = True

    # --- honeytoken canary tripwire (ADR-0013) ---
    # Secret set held by key-service (NOT supplied by the backend). Stored as keyed
    # HMAC-SHA256 hex digests so a leaked list can't be brute-forced from low-entropy
    # ids. Empty/keyless => tripwire disabled.
    canary_hmac_key: str | None = None           # HMAC key; prefer the file form in prod
    canary_hmac_key_file: str | None = None       # path to a file holding the HMAC key
    canary_user_hashes: set[str] = set()          # HMAC hex digests of canary user_ids
    canary_document_hashes: set[str] = set()      # HMAC hex digests of canary document_ids
    canary_autolock_enabled: bool = True          # trip => emergency-lock (else alarm only)

    # --- observability ---
    sentry_dsn: str | None = None                # KEYSVC_SENTRY_DSN; None = disabled

    def resolved_canary_hmac_key(self) -> bytes | None:
        """The HMAC key for the canary tripwire: contents of `canary_hmac_key_file`
        (preferred) if set, else `canary_hmac_key`, stripped, as UTF-8 bytes. Returns
        None when neither is set (tripwire disabled). Raises OSError if the file is set
        but unreadable (fail-loud)."""
        if self.canary_hmac_key_file is not None:
            with open(self.canary_hmac_key_file, encoding="utf-8") as fh:
                return (fh.read().strip() or "").encode("utf-8") or None
        return self.canary_hmac_key.encode("utf-8") if self.canary_hmac_key else None

    def resolved_service_token(self) -> str | None:
        """The active transport service token: the contents of `service_token_file`
        (preferred) if set, else `service_token`. Trailing whitespace/newline is
        stripped; an all-whitespace file resolves to None. Returns None when neither
        is set (transport auth not enforced). Raises OSError if the file is set but
        unreadable (fail-loud — never silently fall back)."""
        if self.service_token_file is not None:
            with open(self.service_token_file, encoding="utf-8") as fh:
                return fh.read().strip() or None
        return self.service_token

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
