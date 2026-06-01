from __future__ import annotations

import base64
import hmac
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


def _deny(app: object, reason: ReasonCode, request_id: str, status: int,
          *, document_id: str | None = None) -> JSONResponse:
    """Record a deny audit row (best-effort), then return the safe denial.

    The audit write here is best-effort: if it fails we still deny. We must NOT
    recurse or 500 on an audit failure during a denial — the request is already
    being refused.
    """
    event = AuditEvent(
        timestamp=datetime.now(timezone.utc).isoformat(),
        operation="wrap", decision="deny", reason_code=reason.value,
        request_id=request_id, document_id=document_id, key_version=None,
        grant_jti=None, grant_issuer=None, backend_identity=None,
    )
    try:
        app.state.audit_store.append(event)  # type: ignore[attr-defined]
    except AuditWriteError:
        pass  # already denying; do not escalate
    return JSONResponse(status_code=status,
                        content={"request_id": request_id, "reason": reason.value})


@router.post("/wrap")
def wrap(req: WrapRequest, request: Request) -> object:
    app = request.app
    now = datetime.now(timezone.utc).isoformat()

    if not app.state.lock_manager.is_unlocked():
        return _deny(app, ReasonCode.LOCKED, req.request_id, status=409)

    # transport auth (ADR-0005 v1) — must precede any wrap policy check, same as
    # /unwrap. Not enforced when no token is configured (verify_runtime requires it
    # in staging/prod). Constant-time compare.
    token = app.state.service_token
    if token is not None:
        presented = request.headers.get("x-service-token", "")
        if not hmac.compare_digest(presented, token):
            return _deny(app, ReasonCode.BACKEND_AUTH_FAILED, req.request_id, status=403)

    active = app.state.active_key_version
    if active is None or active not in app.state.master_keys:
        return _deny(app, ReasonCode.UNAVAILABLE, req.request_id, status=503)

    cc = req.crypto_context
    # rate limits — wrap carries no grant, so only global + per-document buckets
    # apply (Rate_Limiting_Model). Throttles a runaway/compromised backend's wrap
    # flood and its chosen-plaintext encryption-oracle volume. Process-local (C2).
    now_ts = int(datetime.now(timezone.utc).timestamp())
    app.state.rate_limiter.prune(now_ts)
    if not app.state.rate_limiter.check_wrap(now=now_ts, document_id=cc.document_id):
        return _deny(app, ReasonCode.RATE_LIMITED, req.request_id, status=429,
                     document_id=cc.document_id)

    if cc.key_version != active:
        return _deny(app, ReasonCode.MALFORMED_METADATA, req.request_id, status=400,
                     document_id=cc.document_id)

    ctx = CryptoContext(
        environment=cc.environment, document_id=cc.document_id,
        key_version=cc.key_version, protection_level=cc.protection_level,
        context_schema_version=cc.context_schema_version,
    )
    try:
        file_key = base64.b64decode(req.plaintext_file_key.encode("ascii"))
    except Exception:
        return _deny(app, ReasonCode.MALFORMED_METADATA, req.request_id, status=400,
                     document_id=cc.document_id)
    if len(file_key) != 32:
        return _deny(app, ReasonCode.MALFORMED_METADATA, req.request_id, status=400,
                     document_id=cc.document_id)

    try:
        blob = wrap_file_key(app.state.master_keys[active], file_key, ctx)
    except Exception:
        logger.exception("wrap_file_key failed")
        return _deny(app, ReasonCode.UNAVAILABLE, req.request_id, status=503,
                     document_id=cc.document_id)

    event = AuditEvent(
        timestamp=now, operation="wrap", decision="allow", reason_code=None,
        request_id=req.request_id, document_id=cc.document_id,
        key_version=cc.key_version, grant_jti=None, grant_issuer=None,
        backend_identity=None,
    )
    try:
        app.state.audit_store.append(event)
    except AuditWriteError:
        # the allow-audit failed: fail closed, no wrap returned. Do NOT use _deny
        # here (it would try to write again); just return the safe code.
        return JSONResponse(
            status_code=503,
            content={"request_id": req.request_id, "reason": ReasonCode.UNAVAILABLE.value},
        )

    return WrapResponse(
        request_id=req.request_id,
        wrapped_file_key=WrappedFileKeyModel(**blob),
    )
