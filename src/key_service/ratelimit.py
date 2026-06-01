from __future__ import annotations

import threading


class RateLimitBucket:
    """Fixed-window counter: at most `limit` hits per `window_seconds`, per key.

    HONEST LIMITS: process-local and in-memory (like the replay cache) — a restart
    clears it and a multi-process deployment needs a shared store (SR-0003 C2).
    Fixed windows allow a worst-case ~2x burst across a window boundary; acceptable
    for a coarse safety throttle, not a precise quota.
    """

    def __init__(self, limit: int, window_seconds: int) -> None:
        self._limit = limit
        self._window = window_seconds
        self._counts: dict[str, tuple[int, int]] = {}  # key -> (window_start, count)
        self._lock = threading.Lock()

    def check_and_hit(self, key: str, now: int) -> bool:
        """Record one hit for `key` at time `now` (epoch seconds). Return True if
        the hit is within the limit, False if it exceeds it. Atomic under a lock."""
        with self._lock:
            start, count = self._counts.get(key, (now, 0))
            if now - start >= self._window:
                start, count = now, 0  # window elapsed -> reset
            count += 1
            self._counts[key] = (start, count)
            return count <= self._limit

    def prune(self, now: int) -> None:
        """Drop keys whose window has fully elapsed (bounds memory)."""
        with self._lock:
            stale = [k for k, (start, _) in self._counts.items() if now - start >= self._window]
            for k in stale:
                del self._counts[k]
