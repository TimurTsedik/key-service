import json
import os
import socket
import threading
import time

import pytest

from key_service.admin.control import (
    ControlError,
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
        self.master_key = None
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
    assert len(st.master_key) == 32
    assert st.active_key_version == 1


def test_perform_unlock_wrong_passphrase(tmp_path):
    mk = str(tmp_path / "mk.json")
    create_master_key_file(mk, passphrase="right", active_key_version=1)
    st = FakeState(mk, _audit(tmp_path))
    with pytest.raises(ControlError):
        perform_unlock(st, "wrong")
    assert st.lock_manager.state is LockState.LOCKED
    assert st.master_key is None


def test_perform_lock_drops_key(tmp_path):
    mk = str(tmp_path / "mk.json")
    create_master_key_file(mk, passphrase="pw", active_key_version=1)
    st = FakeState(mk, _audit(tmp_path))
    perform_unlock(st, "pw")
    perform_lock(st)
    assert st.master_key is None
    assert st.lock_manager.state is LockState.EMERGENCY_LOCKED


def test_unlock_audited(tmp_path):
    mk = str(tmp_path / "mk.json")
    create_master_key_file(mk, passphrase="pw", active_key_version=1)
    st = FakeState(mk, _audit(tmp_path))
    perform_unlock(st, "pw")
    assert st.audit_store.verify_chain() is True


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
        assert st.master_key is not None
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
        assert st.master_key is None
        assert st.lock_manager.state is LockState.LOCKED
    finally:
        stop.set()
        t.join(timeout=2)
