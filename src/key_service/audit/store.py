from __future__ import annotations

import sqlite3
from dataclasses import dataclass

from key_service.audit.event import AuditEvent

GENESIS = "0" * 64

FORBIDDEN = {
    "plaintext_file_key", "master_key", "file_key", "passphrase",
    "unlock_secret", "passkey", "grant_signature", "document_plaintext",
}


class AuditWriteError(Exception):
    """Raised when an audit event cannot be persisted (caller must fail closed)."""


@dataclass(frozen=True)
class AuditRecord:
    id: int
    prev_hash: str
    event_hash: str


class AuditStore:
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
                    grant_jti TEXT, grant_issuer TEXT, backend_identity TEXT,
                    prev_hash TEXT NOT NULL, event_hash TEXT NOT NULL
                )"""
            )
            con.commit()
        finally:
            con.close()

    def _last_hash(self, con: sqlite3.Connection) -> str:
        row = con.execute(
            "SELECT event_hash FROM audit_events ORDER BY id DESC LIMIT 1"
        ).fetchone()
        return row[0] if row else GENESIS

    def append(self, event: AuditEvent, extra: dict[str, object] | None = None) -> AuditRecord:
        if extra:
            bad = set(extra) & FORBIDDEN
            if bad:
                raise ValueError(f"forbidden audit fields: {sorted(bad)}")
        try:
            con = self._connect()
            try:
                prev = self._last_hash(con)
                ehash = event.event_hash(prev)
                cur = con.execute(
                    """INSERT INTO audit_events
                       (timestamp, operation, decision, reason_code, request_id,
                        document_id, key_version, grant_jti, grant_issuer,
                        backend_identity, prev_hash, event_hash)
                       VALUES (?,?,?,?,?,?,?,?,?,?,?,?)""",
                    (event.timestamp, event.operation, event.decision,
                     event.reason_code, event.request_id, event.document_id,
                     event.key_version, event.grant_jti, event.grant_issuer,
                     event.backend_identity, prev, ehash),
                )
                con.commit()
                assert cur.lastrowid is not None
                return AuditRecord(id=cur.lastrowid, prev_hash=prev, event_hash=ehash)
            finally:
                con.close()
        except sqlite3.Error as exc:
            raise AuditWriteError(str(exc)) from exc

    def verify_chain(self) -> bool:
        con = self._connect()
        try:
            rows = con.execute(
                """SELECT timestamp, operation, decision, reason_code, request_id,
                          document_id, key_version, grant_jti, grant_issuer,
                          backend_identity, prev_hash, event_hash
                   FROM audit_events ORDER BY id ASC"""
            ).fetchall()
        finally:
            con.close()
        prev = GENESIS
        for r in rows:
            ev = AuditEvent(
                timestamp=r[0], operation=r[1], decision=r[2], reason_code=r[3],
                request_id=r[4], document_id=r[5], key_version=r[6], grant_jti=r[7],
                grant_issuer=r[8], backend_identity=r[9],
            )
            stored_prev, stored_hash = r[10], r[11]
            if stored_prev != prev:
                return False
            if ev.event_hash(prev) != stored_hash:
                return False
            prev = stored_hash
        return True
