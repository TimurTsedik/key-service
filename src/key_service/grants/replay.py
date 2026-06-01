from __future__ import annotations

import threading


class ReplayCache:
    """Process-local single-use `jti` cache, bounded by grant expiry.

    HONEST LIMITS: this is in-memory and per-process. A restart clears it, and a
    multi-process/multi-host deployment would need a shared store (Redis/DB). The
    current model is a single-owner, single-process service, so process-local is
    sufficient. Replay protection is only meaningful within a grant's short TTL
    (30-120 s, ADR-0007); `prune()` keeps the cache bounded to that horizon.
    """

    def __init__(self) -> None:
        self._seen: dict[str, int] = {}  # jti -> exp (epoch seconds)
        self._lock = threading.Lock()

    def seen(self, jti: str) -> bool:
        """Non-mutating membership test (early-out path only)."""
        with self._lock:
            return jti in self._seen

    def claim(self, jti: str, exp: int) -> bool:
        """Atomically accept a jti: if unseen, remember it and return True;
        if already seen, return False (replay). This is the authoritative
        single-use gate — use it at the commit point, not `seen()`."""
        with self._lock:
            if jti in self._seen:
                return False
            self._seen[jti] = exp
            return True

    def prune(self, now: int) -> None:
        with self._lock:
            for jti in [j for j, exp in self._seen.items() if exp <= now]:
                del self._seen[jti]
