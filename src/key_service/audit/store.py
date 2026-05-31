from __future__ import annotations

import sqlite3
from dataclasses import dataclass

from key_service.audit.event import AuditEvent

# Fields that must never be persisted to the audit record (Logging_Scrubbing).
FORBIDDEN = {
    "plaintext_file_key", "master_key", "file_key", "passphrase",
    "unlock_secret", "passkey", "grant_signature", "document_plaintext",
}


class AuditWriteError(Exception):
    """Raised when an audit event cannot be persisted (caller must fail closed)."""


@dataclass(frozen=True)
class AuditRecord:
    id: int


class AuditStore:
    """Local append-only audit store.

    SCOPE / HONEST LIMITS (see Audit_Model): this is an operational and forensic
    record for the NORMAL world — debugging, accountability ("who unlocked the
    service at 3am"), and surviving loss of the local machine when events are
    forwarded to a log service. It is **not** a defence against an attacker who
    has taken over this host: such an attacker can edit/delete the SQLite file
    and never log their own actions. Tamper-resistance against host compromise is
    explicitly OUT of the product threat model (handled by a server security
    audit), so this store deliberately has no hash chain / "tamper-evident"
    machinery — that would be security theatre against the only attacker it would
    matter for. Append-only is enforced at the application layer (no update/delete
    paths); the real durability/forensics story is forwarding to an external log
    service (see Audit_Model).
    """

    def __init__(self, db_path: str) -> None:
        self._db_path = db_path
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        return sqlite3.connect(self._db_path)

    def _init_schema(self) -> None:
        con = self._connect()
        try:
            con.execute(
                """CREATE TABLE IF NOT EXISTS audit_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT, operation TEXT, decision TEXT, reason_code TEXT,
                    request_id TEXT, document_id TEXT, key_version INTEGER,
                    grant_jti TEXT, grant_issuer TEXT, backend_identity TEXT
                )"""
            )
            con.commit()
        finally:
            con.close()

    def append(self, event: AuditEvent, extra: dict[str, object] | None = None) -> AuditRecord:
        if extra:
            bad = set(extra) & FORBIDDEN
            if bad:
                raise ValueError(f"forbidden audit fields: {sorted(bad)}")
        try:
            con = self._connect()
            try:
                cur = con.execute(
                    """INSERT INTO audit_events
                       (timestamp, operation, decision, reason_code, request_id,
                        document_id, key_version, grant_jti, grant_issuer,
                        backend_identity)
                       VALUES (?,?,?,?,?,?,?,?,?,?)""",
                    (event.timestamp, event.operation, event.decision,
                     event.reason_code, event.request_id, event.document_id,
                     event.key_version, event.grant_jti, event.grant_issuer,
                     event.backend_identity),
                )
                con.commit()
                assert cur.lastrowid is not None
                return AuditRecord(id=cur.lastrowid)
            finally:
                con.close()
        except sqlite3.Error as exc:
            raise AuditWriteError(str(exc)) from exc

    def count(self) -> int:
        con = self._connect()
        try:
            row = con.execute("SELECT COUNT(*) FROM audit_events").fetchone()
            return int(row[0])
        finally:
            con.close()
