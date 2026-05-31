from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class AuditEvent:
    timestamp: str
    operation: str          # wrap | unwrap | lock | unlock
    decision: str           # allow | deny | error
    reason_code: str | None
    request_id: str | None
    document_id: str | None
    key_version: int | None
    grant_jti: str | None
    grant_issuer: str | None
    backend_identity: str | None
