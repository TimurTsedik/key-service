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


def test_append_returns_row_id(tmp_path):
    store = AuditStore(str(tmp_path / "audit.db"))
    rec = store.append(make_event())
    assert rec.id == 1


def test_append_is_sequential_and_counts(tmp_path):
    store = AuditStore(str(tmp_path / "audit.db"))
    store.append(make_event(doc="doc-1"))
    store.append(make_event(doc="doc-2"))
    assert store.count() == 2


def test_forbidden_field_rejected(tmp_path):
    store = AuditStore(str(tmp_path / "audit.db"))
    with pytest.raises(ValueError):
        store.append(make_event(doc="doc-1"), extra={"plaintext_file_key": "x"})


def test_count_persists_across_instances(tmp_path):
    db = str(tmp_path / "audit.db")
    AuditStore(db).append(make_event())
    # a fresh instance over the same file sees the existing rows (append-only)
    assert AuditStore(db).count() == 1
