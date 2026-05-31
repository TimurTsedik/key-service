import pytest
from key_service.audit.store import AuditStore
from key_service.audit.event import AuditEvent


def make_event(op="wrap", decision="allow", reason=None, doc="doc-1"):
    return AuditEvent(
        timestamp="2026-05-31T00:00:00Z",
        operation=op,
        decision=decision,
        reason_code=reason,
        request_id="req-1",
        document_id=doc,
        key_version=1,
        grant_jti=None,
        grant_issuer=None,
        backend_identity=None,
    )


def test_first_event_has_genesis_prev_hash(tmp_path):
    store = AuditStore(str(tmp_path / "audit.db"))
    rec = store.append(make_event())
    assert rec.prev_hash == "0" * 64
    assert len(rec.event_hash) == 64


def test_chain_links(tmp_path):
    store = AuditStore(str(tmp_path / "audit.db"))
    a = store.append(make_event(doc="doc-1"))
    b = store.append(make_event(doc="doc-2"))
    assert b.prev_hash == a.event_hash


def test_verify_chain_detects_tamper(tmp_path):
    db = str(tmp_path / "audit.db")
    store = AuditStore(db)
    store.append(make_event(doc="doc-1"))
    store.append(make_event(doc="doc-2"))
    assert store.verify_chain() is True
    import sqlite3
    con = sqlite3.connect(db)
    con.execute("UPDATE audit_events SET document_id='hacked' WHERE id=1")
    con.commit()
    con.close()
    assert store.verify_chain() is False


def test_forbidden_field_rejected(tmp_path):
    store = AuditStore(str(tmp_path / "audit.db"))
    with pytest.raises(ValueError):
        store.append(make_event(doc="doc-1"), extra={"plaintext_file_key": "x"})


def test_verify_chain_detects_tail_truncation(tmp_path):
    """SR-0002 Finding 2: deleting the most-recent event must be detected."""
    import sqlite3
    db = str(tmp_path / "audit.db")
    store = AuditStore(db)
    store.append(make_event(doc="doc-1"))
    store.append(make_event(doc="doc-2"))
    store.append(make_event(doc="doc-3"))
    assert store.verify_chain() is True
    con = sqlite3.connect(db)
    con.execute("DELETE FROM audit_events WHERE id=3")  # truncate the tail
    con.commit()
    con.close()
    assert store.verify_chain() is False


def test_verify_chain_detects_full_wipe(tmp_path):
    """Deleting all events but leaving a non-zero head must be detected."""
    import sqlite3
    db = str(tmp_path / "audit.db")
    store = AuditStore(db)
    store.append(make_event(doc="doc-1"))
    con = sqlite3.connect(db)
    con.execute("DELETE FROM audit_events")
    con.commit()
    con.close()
    assert store.verify_chain() is False
