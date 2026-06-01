from __future__ import annotations

import json
import os
import socket
import threading
from datetime import datetime, timezone
from typing import Any

from key_service.audit.event import AuditEvent
from key_service.audit.store import AuditWriteError
from key_service.crypto_core import InvalidPassphrase, unlock_master_key


class ControlError(Exception):
    """Admin control operation failed (e.g. wrong passphrase)."""


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def perform_unlock(app_state: Any, passphrase: str) -> None:
    """Load the master key into memory.

    Audit-first and fail-closed (SR-0002 Finding 1): the unlock is recorded
    BEFORE any state is mutated, so an unauditable unlock never takes effect.
    Raises ControlError on bad passphrase or if the unlock cannot be audited.
    """
    try:
        mk = unlock_master_key(app_state.settings.master_key_file,
                               passphrase=passphrase)
    except (InvalidPassphrase, FileNotFoundError) as exc:
        raise ControlError("unlock failed") from exc
    # record the decision first; if it cannot be recorded, the unlock does not happen
    try:
        app_state.audit_store.append(AuditEvent(
            timestamp=_now(), operation="unlock", decision="allow", reason_code=None,
            request_id=None, document_id=None, key_version=mk.active_key_version,
            grant_jti=None, grant_issuer=None, backend_identity="admin",
        ))
    except AuditWriteError as exc:
        raise ControlError("unlock not auditable") from exc
    app_state.master_key = mk.key_material
    app_state.active_key_version = mk.active_key_version
    app_state.lock_manager.unlock(changed_by="admin", reason="manual unlock")


def perform_lock(app_state: Any, *, emergency: bool = False) -> None:
    """Drop the master key (best-effort) and lock the service.

    `emergency=False` is a graceful lock (`locked`); `emergency=True` is a panic
    lock (`emergency_locked`, "denied until operator intervention"). Both drop the
    key. Lock mutates first (fail-safe: dropping the key can never be harmful even
    if the audit write then fails), then audits. An audit failure is surfaced as
    ControlError but the service is already safely locked.
    """
    app_state.master_key = None
    app_state.active_key_version = None  # don't keep reporting a version after lock
    app_state.lock_manager.lock(
        changed_by="admin",
        reason="emergency lock" if emergency else "manual lock",
        emergency=emergency,
    )
    try:
        app_state.audit_store.append(AuditEvent(
            timestamp=_now(), operation="lock", decision="allow",
            reason_code="emergency" if emergency else None,
            request_id=None, document_id=None, key_version=None,
            grant_jti=None, grant_issuer=None, backend_identity="admin",
        ))
    except AuditWriteError as exc:
        raise ControlError("lock not auditable") from exc


def serve_control_socket(app_state: Any, socket_path: str,
                         stop: threading.Event | None = None) -> None:
    """Listen on a 0600 Unix-domain socket for unlock/lock commands.

    Wire format: one JSON line in, one JSON line out.
    in:  {"cmd": "unlock", "passphrase": "..."} | {"cmd": "lock"}
    out: {"ok": true, "lock_state": "..."} | {"ok": false, "reason": "..."}
    The passphrase is never logged.
    """
    if os.path.exists(socket_path):
        os.unlink(socket_path)
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(socket_path)
    os.chmod(socket_path, 0o600)
    srv.listen(1)
    srv.settimeout(0.5)
    try:
        while stop is None or not stop.is_set():
            try:
                conn, _ = srv.accept()
            except socket.timeout:
                continue
            # one bad/oversized/erroring request must never kill the accept loop
            try:
                with conn:
                    buf = b""
                    while b"\n" not in buf and len(buf) < 65536:
                        chunk = conn.recv(4096)
                        if not chunk:
                            break
                        buf += chunk
                    data = buf.decode("utf-8", "replace").split("\n", 1)[0].strip()
                    resp = _handle_command(app_state, data)
                    conn.sendall((json.dumps(resp) + "\n").encode("utf-8"))
            except OSError:
                continue
    finally:
        srv.close()
        if os.path.exists(socket_path):
            os.unlink(socket_path)


def _handle_command(app_state: Any, line: str) -> dict[str, object]:
    try:
        msg = json.loads(line)
        cmd = msg["cmd"]
    except Exception:
        return {"ok": False, "reason": "malformed_metadata"}
    if cmd == "unlock":
        try:
            perform_unlock(app_state, msg.get("passphrase", ""))
        except ControlError as exc:
            # distinguish bad passphrase from audit-unavailable without leaking detail
            reason = "unavailable" if "auditable" in str(exc) else "backend_auth_failed"
            return {"ok": False, "reason": reason}
        return {"ok": True, "lock_state": app_state.lock_manager.state.value}
    if cmd == "lock":
        try:
            perform_lock(app_state)
        except ControlError:
            # service is already locked; report the audit problem
            return {"ok": False, "reason": "unavailable",
                    "lock_state": app_state.lock_manager.state.value}
        return {"ok": True, "lock_state": app_state.lock_manager.state.value}
    if cmd == "emergency-lock":
        try:
            perform_lock(app_state, emergency=True)
        except ControlError:
            return {"ok": False, "reason": "unavailable",
                    "lock_state": app_state.lock_manager.state.value}
        return {"ok": True, "lock_state": app_state.lock_manager.state.value}
    return {"ok": False, "reason": "denied"}
