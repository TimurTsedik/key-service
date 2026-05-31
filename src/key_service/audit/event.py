from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass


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

    def canonical_bytes(self, prev_hash: str) -> bytes:
        payload = asdict(self)
        payload["prev_hash"] = prev_hash
        return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")

    def event_hash(self, prev_hash: str) -> str:
        return hashlib.sha256(self.canonical_bytes(prev_hash)).hexdigest()
