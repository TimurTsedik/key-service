from key_service.state import LockState, LockManager


def test_starts_locked():
    mgr = LockManager()
    assert mgr.state is LockState.LOCKED


def test_unlock_then_lock():
    mgr = LockManager()
    mgr.unlock(changed_by="operator", reason="startup")
    assert mgr.state is LockState.UNLOCKED
    assert mgr.is_unlocked()
    mgr.lock(changed_by="operator", reason="emergency", emergency=True)
    assert mgr.state is LockState.EMERGENCY_LOCKED
    assert not mgr.is_unlocked()


def test_lock_non_emergency_returns_to_locked():
    mgr = LockManager()
    mgr.unlock(changed_by="op", reason="startup")
    mgr.lock(changed_by="op", reason="manual")
    assert mgr.state is LockState.LOCKED


def test_metadata_recorded():
    mgr = LockManager()
    mgr.unlock(changed_by="alice", reason="startup")
    assert mgr.changed_by == "alice"
    assert mgr.reason == "startup"
    assert mgr.changed_at is not None
