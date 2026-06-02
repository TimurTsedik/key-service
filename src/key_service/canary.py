"""Honeytoken canary tripwire (ADR-0013).

key-service holds a SECRET set of canary identifiers (NOT supplied by the backend), so
a compromised backend can't tell which `user_id`/`document_id` are decoys and can't
avoid them. Identifiers are stored as keyed HMAC-SHA256 digests so a leaked list can't
be brute-forced from low-entropy ids. The actual decoy records/blobs live where the
data lives (storage/backend); here we only recognise them.
"""
from __future__ import annotations

import hashlib
import hmac
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from key_service.config import Settings


def canary_digest(key: bytes, value: str) -> str:
    """Keyed HMAC-SHA256 hex digest of an identifier."""
    return hmac.new(key, value.encode("utf-8"), hashlib.sha256).hexdigest()


class CanarySet:
    """Secret honeytoken set. `hits()` reports which kind of canary a request touched
    ('user' / 'document'), or None. Empty or keyless => disabled (always None)."""

    def __init__(
        self,
        hmac_key: bytes | None,
        user_hashes: set[str],
        document_hashes: set[str],
    ) -> None:
        self._key = hmac_key
        self._users = {h.strip().lower() for h in user_hashes if h.strip()}
        self._docs = {h.strip().lower() for h in document_hashes if h.strip()}

    @property
    def enabled(self) -> bool:
        return self._key is not None and bool(self._users or self._docs)

    def hits(self, *, user_id: str, document_id: str) -> str | None:
        """Return 'user' / 'document' if the request touched a canary, else None."""
        if self._key is None:
            return None
        if self._users and canary_digest(self._key, user_id) in self._users:
            return "user"
        if self._docs and canary_digest(self._key, document_id) in self._docs:
            return "document"
        return None

    @classmethod
    def from_settings(cls, settings: Settings) -> CanarySet:
        return cls(
            settings.resolved_canary_hmac_key(),
            set(settings.canary_user_hashes),
            set(settings.canary_document_hashes),
        )
