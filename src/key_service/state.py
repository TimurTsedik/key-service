from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum


class LockState(str, Enum):
    LOCKED = "locked"
    UNLOCKED = "unlocked"
    DEGRADED = "degraded"
    EMERGENCY_LOCKED = "emergency_locked"


class LockManager:
    """In-memory lock state. Always starts LOCKED (State_Machine rule)."""

    def __init__(self) -> None:
        self._state = LockState.LOCKED
        self.changed_at: datetime | None = None
        self.changed_by: str | None = None
        self.reason: str | None = None

    @property
    def state(self) -> LockState:
        return self._state

    def is_unlocked(self) -> bool:
        return self._state is LockState.UNLOCKED

    def _record(self, new: LockState, changed_by: str, reason: str) -> None:
        self._state = new
        self.changed_at = datetime.now(timezone.utc)
        self.changed_by = changed_by
        self.reason = reason

    def unlock(self, *, changed_by: str, reason: str) -> None:
        self._record(LockState.UNLOCKED, changed_by, reason)

    def lock(self, *, changed_by: str, reason: str, emergency: bool = False) -> None:
        target = LockState.EMERGENCY_LOCKED if emergency else LockState.LOCKED
        self._record(target, changed_by, reason)
