import json
import os
import socket
import threading
import time

import pytest

from key_service.admin.control import (
    ControlError,
    _handle_command,
    perform_lock,
    perform_unlock,
    serve_control_socket,
)
from key_service.crypto_core import create_master_key_file
from key_service.state import LockManager, LockState


class FakeState:
    """Stands in for app.state (attribute bag)."""
    def __init__(self, mk_path, audit_store):
        self.lock_manager = LockManager()
        self.master_keys: dict[int, bytes] = {}
        self.active_key_version = None

        class _S:
            master_key_file = mk_path
        self.settings = _S()
        self.audit_store = audit_store


def _audit(tmp_path):
    from key_service.audit.store import AuditStore
    return AuditStore(str(tmp_path / "audit.db"))


def test_perform_unlock_loads_key(tmp_path):
    mk = str(tmp_path / "mk.json")
    create_master_key_file(mk, passphrase="pw", active_key_version=1)
    st = FakeState(mk, _audit(tmp_path))
    perform_unlock(st, "pw")
    assert st.lock_manager.state is LockState.UNLOCKED
    assert st.master_keys != {}
    assert st.active_key_version == 1


def test_perform_unlock_wrong_passphrase(tmp_path):
    mk = str(tmp_path / "mk.json")
    create_master_key_file(mk, passphrase="right", active_key_version=1)
    st = FakeState(mk, _audit(tmp_path))
    with pytest.raises(ControlError):
        perform_unlock(st, "wrong")
    assert st.lock_manager.state is LockState.LOCKED
    assert st.master_keys == {}


def test_perform_lock_drops_key(tmp_path):
    mk = str(tmp_path / "mk.json")
    create_master_key_file(mk, passphrase="pw", active_key_version=1)
    st = FakeState(mk, _audit(tmp_path))
    perform_unlock(st, "pw")
    perform_lock(st)
    assert st.master_keys == {}
    assert st.lock_manager.state is LockState.LOCKED


def test_unlock_audited(tmp_path):
    mk = str(tmp_path / "mk.json")
    create_master_key_file(mk, passphrase="pw", active_key_version=1)
    st = FakeState(mk, _audit(tmp_path))
    perform_unlock(st, "pw")
    assert st.audit_store.count() == 1  # the unlock was recorded


def test_socket_unlock_roundtrip(tmp_path):
    mk = str(tmp_path / "mk.json")
    create_master_key_file(mk, passphrase="pw", active_key_version=1)
    st = FakeState(mk, _audit(tmp_path))
    sock_path = str(tmp_path / "ctl.sock")
    stop = threading.Event()
    t = threading.Thread(target=serve_control_socket, args=(st, sock_path, stop))
    t.start()
    try:
        while not os.path.exists(sock_path):
            time.sleep(0.01)
        assert (os.stat(sock_path).st_mode & 0o777) == 0o600
        c = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        c.connect(sock_path)
        c.sendall((json.dumps({"cmd": "unlock", "passphrase": "pw"}) + "\n").encode())
        resp = json.loads(c.recv(65536).decode())
        c.close()
        assert resp["ok"] is True
        assert resp["lock_state"] == "unlocked"
        assert st.master_keys != {}
    finally:
        stop.set()
        t.join(timeout=2)


def test_unlock_fails_closed_on_audit_error(tmp_path):
    """SR-0002 Finding 1: a failing audit store must NOT leave the service unlocked."""
    from key_service.audit.store import AuditWriteError
    mk = str(tmp_path / "mk.json")
    create_master_key_file(mk, passphrase="pw", active_key_version=1)
    st = FakeState(mk, _audit(tmp_path))

    class FailingStore:
        def append(self, event):  # noqa: ANN001
            raise AuditWriteError("disk full")

    st.audit_store = FailingStore()
    with pytest.raises(ControlError):
        perform_unlock(st, "pw")
    # the unlock must NOT have taken effect
    assert st.lock_manager.state is LockState.LOCKED
    assert st.master_keys == {}
    assert st.active_key_version is None


def test_lock_stays_locked_even_if_audit_fails(tmp_path):
    """Lock must end locked + key dropped even when the audit write fails."""
    from key_service.audit.store import AuditWriteError
    mk = str(tmp_path / "mk.json")
    create_master_key_file(mk, passphrase="pw", active_key_version=1)
    st = FakeState(mk, _audit(tmp_path))
    perform_unlock(st, "pw")
    assert st.lock_manager.state is LockState.UNLOCKED

    class FailingStore:
        def append(self, event):  # noqa: ANN001
            raise AuditWriteError("disk full")

    st.audit_store = FailingStore()
    with pytest.raises(ControlError):
        perform_lock(st)
    assert st.master_keys == {}
    assert st.lock_manager.state is LockState.LOCKED


def test_socket_survives_malformed_payload(tmp_path):
    """SR-0002 Finding 4: a malformed request must not kill the accept loop."""
    mk = str(tmp_path / "mk.json")
    create_master_key_file(mk, passphrase="pw", active_key_version=1)
    st = FakeState(mk, _audit(tmp_path))
    sock_path = str(tmp_path / "ctl.sock")
    stop = threading.Event()
    t = threading.Thread(target=serve_control_socket, args=(st, sock_path, stop))
    t.start()
    try:
        while not os.path.exists(sock_path):
            time.sleep(0.01)
        # send garbage first
        c = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        c.connect(sock_path)
        c.sendall(b"not json at all\n")
        bad = json.loads(c.recv(65536).decode())
        c.close()
        assert bad["ok"] is False
        assert bad["reason"] == "malformed_metadata"
        # loop must still be alive: a valid unlock now succeeds
        c2 = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        c2.connect(sock_path)
        c2.sendall((json.dumps({"cmd": "unlock", "passphrase": "pw"}) + "\n").encode())
        ok = json.loads(c2.recv(65536).decode())
        c2.close()
        assert ok["ok"] is True
    finally:
        stop.set()
        t.join(timeout=2)


def test_socket_wrong_passphrase_returns_safe_reason(tmp_path):
    mk = str(tmp_path / "mk.json")
    create_master_key_file(mk, passphrase="right", active_key_version=1)
    st = FakeState(mk, _audit(tmp_path))
    sock_path = str(tmp_path / "ctl.sock")
    stop = threading.Event()
    t = threading.Thread(target=serve_control_socket, args=(st, sock_path, stop))
    t.start()
    try:
        while not os.path.exists(sock_path):
            time.sleep(0.01)
        c = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        c.connect(sock_path)
        c.sendall((json.dumps({"cmd": "unlock", "passphrase": "wrong"}) + "\n").encode())
        resp = json.loads(c.recv(65536).decode())
        c.close()
        assert resp["ok"] is False
        assert resp["reason"] == "backend_auth_failed"
        # state must remain locked, no key loaded
        assert st.master_keys == {}
        assert st.lock_manager.state is LockState.LOCKED
    finally:
        stop.set()
        t.join(timeout=2)


def test_perform_emergency_lock_sets_emergency_state(tmp_path):
    mk = str(tmp_path / "mk.json")
    create_master_key_file(mk, passphrase="pw", active_key_version=1)
    st = FakeState(mk, _audit(tmp_path))
    perform_unlock(st, "pw")
    perform_lock(st, emergency=True)
    assert st.master_keys == {}
    assert st.lock_manager.state is LockState.EMERGENCY_LOCKED


def test_graceful_lock_sets_locked_state(tmp_path):
    mk = str(tmp_path / "mk.json")
    create_master_key_file(mk, passphrase="pw", active_key_version=1)
    st = FakeState(mk, _audit(tmp_path))
    perform_unlock(st, "pw")
    perform_lock(st)  # graceful (default)
    assert st.master_keys == {}
    assert st.lock_manager.state is LockState.LOCKED


def test_socket_emergency_lock_command(tmp_path):
    mk = str(tmp_path / "mk.json")
    create_master_key_file(mk, passphrase="pw", active_key_version=1)
    st = FakeState(mk, _audit(tmp_path))
    perform_unlock(st, "pw")
    resp = _handle_command(st, '{"cmd": "emergency-lock"}')
    assert resp["ok"] is True
    assert st.lock_manager.state is LockState.EMERGENCY_LOCKED
    assert st.master_keys == {}
