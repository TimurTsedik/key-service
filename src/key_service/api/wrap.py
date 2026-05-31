from __future__ import annotations

import base64
import logging
from datetime import datetime, timezone

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse

from key_service.api.schemas import WrappedFileKeyModel, WrapRequest, WrapResponse
from key_service.audit.event import AuditEvent
from key_service.audit.store import AuditWriteError
from key_service.crypto_core import CryptoContext, wrap_file_key
from key_service.errors import ReasonCode

logger = logging.getLogger(__name__)

router = APIRouter()


def _deny(reason: ReasonCode, request_id: str, status: int) -> JSONResponse:
    return JSONResponse(status_code=status,
                        content={"request_id": request_id, "reason": reason.value})


@router.post("/wrap")
def wrap(req: WrapRequest, request: Request) -> object:
    app = request.app
    now = datetime.now(timezone.utc).isoformat()

    if not app.state.lock_manager.is_unlocked():
        return _deny(ReasonCode.LOCKED, req.request_id, status=409)

    if app.state.master_key is None:
        return _deny(ReasonCode.UNAVAILABLE, req.request_id, status=503)

    cc = req.crypto_context
    ctx = CryptoContext(
        environment=cc.environment, document_id=cc.document_id,
        key_version=cc.key_version, protection_level=cc.protection_level,
        context_schema_version=cc.context_schema_version,
    )
    try:
        file_key = base64.b64decode(req.plaintext_file_key.encode("ascii"))
    except Exception:
        return _deny(ReasonCode.MALFORMED_METADATA, req.request_id, status=400)
    if len(file_key) != 32:
        return _deny(ReasonCode.MALFORMED_METADATA, req.request_id, status=400)

    try:
        blob = wrap_file_key(app.state.master_key, file_key, ctx)
    except Exception:
        logger.exception("wrap_file_key failed")
        return _deny(ReasonCode.UNAVAILABLE, req.request_id, status=503)

    event = AuditEvent(
        timestamp=now, operation="wrap", decision="allow", reason_code=None,
        request_id=req.request_id, document_id=cc.document_id,
        key_version=cc.key_version, grant_jti=None, grant_issuer=None,
        backend_identity=None,
    )
    try:
        app.state.audit_store.append(event)
    except AuditWriteError:
        return _deny(ReasonCode.UNAVAILABLE, req.request_id, status=503)

    return WrapResponse(
        request_id=req.request_id,
        wrapped_file_key=WrappedFileKeyModel(**blob),
    )
