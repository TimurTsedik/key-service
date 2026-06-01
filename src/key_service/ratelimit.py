from __future__ import annotations

import threading


class RateLimitBucket:
    """Fixed-window counter: at most `limit` hits per `window_seconds`, per key.

    HONEST LIMITS: process-local and in-memory (like the replay cache) — a restart
    clears it and a multi-process deployment needs a shared store (SR-0003 C2).
    Fixed windows allow a worst-case ~2x burst across a window boundary; acceptable
    for a coarse safety throttle, not a precise quota.

    Memory: distinct-key cardinality per window is bounded by the requests admitted
    upstream — i.e. by the `per_iss`/`global` caps in `RateLimiter` — so raising
    those caps proportionally raises peak memory. `prune` drops elapsed windows.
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


class RateLimiter:
    """Holds one fixed-window bucket per scope (Rate_Limiting_Model). A request
    must pass EVERY bucket. Every bucket is hit (no short-circuit), so the request
    counts against all scopes even when one scope is the one that denies it."""

    def __init__(
        self,
        *,
        window_seconds: int,
        global_limit: int,
        per_iss: int,
        per_user: int,
        per_document: int,
        per_purpose: int,
        emergency_threshold: int,
    ) -> None:
        self._buckets: dict[str, RateLimitBucket] = {
            "global": RateLimitBucket(global_limit, window_seconds),
            "iss": RateLimitBucket(per_iss, window_seconds),
            "user": RateLimitBucket(per_user, window_seconds),
            "document": RateLimitBucket(per_document, window_seconds),
            "purpose": RateLimitBucket(per_purpose, window_seconds),
        }
        self._emergency = RateLimitBucket(emergency_threshold, window_seconds)

    def check(
        self, *, now: int, iss: str, user_id: str, document_id: str, purpose: str
    ) -> bool:
        """Hit all five buckets; return True only if ALL are within limit. The list
        is fully evaluated (not short-circuited) so each bucket records the hit."""
        results = [
            self._buckets["global"].check_and_hit("*", now),
            self._buckets["iss"].check_and_hit(iss, now),
            self._buckets["user"].check_and_hit(user_id, now),
            self._buckets["document"].check_and_hit(document_id, now),
            self._buckets["purpose"].check_and_hit(purpose, now),
        ]
        return all(results)

    def check_wrap(self, *, now: int, document_id: str) -> bool:
        """Rate-limit a /wrap call. Wrap carries no grant (no iss/user/purpose), so
        only the global and per-document buckets apply. Hits both (no short-circuit)."""
        results = [
            self._buckets["global"].check_and_hit("*", now),
            self._buckets["document"].check_and_hit(document_id, now),
        ]
        return all(results)

    def emergency_tripped(self, now: int) -> bool:
        """Hit the global emergency counter; return True once the emergency
        threshold is exceeded (far above the soft per-scope caps). Counted on
        EVERY unwrap attempt reaching this point, so a sustained flood trips it
        even while individual requests are being soft-throttled (429)."""
        return not self._emergency.check_and_hit("*", now)

    def prune(self, now: int) -> None:
        for bucket in self._buckets.values():
            bucket.prune(now)
        self._emergency.prune(now)
