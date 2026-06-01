from enum import Enum


class ReasonCode(str, Enum):
    """Safe, non-revealing reason codes (see Error_Model)."""

    LOCKED = "locked"
    UNAVAILABLE = "unavailable"
    DENIED = "denied"
    RATE_LIMITED = "rate_limited"
    UNSUPPORTED_KEY_VERSION = "unsupported_key_version"  # reserved; /unwrap uses context_mismatch (C3)
    MALFORMED_METADATA = "malformed_metadata"
    UNKNOWN_PURPOSE = "unknown_purpose"
    BACKEND_AUTH_FAILED = "backend_auth_failed"
    GRANT_INVALID = "grant_invalid"
    GRANT_EXPIRED = "grant_expired"
    GRANT_REPLAYED = "grant_replayed"
    FRESH_AUTH_REQUIRED = "fresh_auth_required"
    POLICY_CHECK_FAILED = "policy_check_failed"
    CONTEXT_MISMATCH = "context_mismatch"
