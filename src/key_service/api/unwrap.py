from __future__ import annotations

import base64
import hmac
import logging
from datetime import datetime, timezone

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse

from key_service.api.schemas import UnwrapRequest, UnwrapResponse
from key_service.audit.event import AuditEvent
from key_service.audit.store import AuditWriteError
from key_service.crypto_core import CryptoContext, CryptoVerificationError, unwrap_file_key
from key_service.errors import ReasonCode
from key_service.grants.verifier import GrantRejected, verify_grant
from key_service.observability import alarm

logger = logging.getLogger(__name__)

router = APIRouter()

_STATUS = {
    ReasonCode.LOCKED: 409,
    ReasonCode.UNAVAILABLE: 503,
    ReasonCode.MALFORMED_METADATA: 400,
    ReasonCode.UNSUPPORTED_KEY_VERSION: 409,
    ReasonCode.BACKEND_AUTH_FAILED: 403,
    ReasonCode.UNKNOWN_PURPOSE: 403,
    ReasonCode.GRANT_INVALID: 403,
    ReasonCode.GRANT_EXPIRED: 403,
    ReasonCode.GRANT_REPLAYED: 403,
    ReasonCode.CONTEXT_MISMATCH: 403,
    ReasonCode.RATE_LIMITED: 429,
}

_GRANT_REASON = {
    "grant_invalid": ReasonCode.GRANT_INVALID,
    "grant_expired": ReasonCode.GRANT_EXPIRED,
}


def _auto_emergency_lock(app: object, request_id: str) -> None:
    """Drop the master key and transition to emergency_locked, best-effort audit.
    Called when the global emergency threshold is crossed — a self-defense
    fail-safe (Rate_Limiting_Model / State_Machine). Never raises: the lock is the
    safe action even if the audit write fails."""
    app.state.master_keys = {}                   # type: ignore[attr-defined]
    app.state.active_key_version = None          # type: ignore[attr-defined]
    app.state.lock_manager.lock(                 # type: ignore[attr-defined]
        changed_by="auto-emergency",
        reason="global emergency threshold exceeded",
        emergency=True,
    )
    event = AuditEvent(
        timestamp=datetime.now(timezone.utc).isoformat(),
        operation="emergency_lock", decision="allow", reason_code="auto_threshold",
        request_id=request_id, document_id=None, key_version=None,
        grant_jti=None, grant_issuer=None, backend_identity="auto",
    )
    try:
        app.state.audit_store.append(event)      # type: ignore[attr-defined]
    except AuditWriteError:
        pass
    # Off-box alarm (forensic, not protection): tells the owner the service defended
    # itself. No-op if Sentry is not configured; carries no secrets.
    alarm("auto_emergency_lock: global emergency threshold exceeded")


def _deny(
    app: object,
    reason: ReasonCode,
    request_id: str,
    *,
    document_id: str | None = None,
    grant_jti: str | None = None,
    grant_issuer: str | None = None,
    backend_identity: str | None = None,
) -> JSONResponse:
    """Record a deny audit row (best-effort) then return the safe denial. An audit
    failure here is swallowed — we are already refusing and must not recurse/500."""
    event = AuditEvent(
        timestamp=datetime.now(timezone.utc).isoformat(),
        operation="unwrap", decision="deny", reason_code=reason.value,
        request_id=request_id, document_id=document_id, key_version=None,
        grant_jti=grant_jti, grant_issuer=grant_issuer, backend_identity=backend_identity,
    )
    try:
        app.state.audit_store.append(event)  # type: ignore[attr-defined]
    except AuditWriteError:
        pass
    return JSONResponse(status_code=_STATUS[reason],
                        content={"request_id": request_id, "reason": reason.value})


@router.post("/unwrap")
def unwrap(req: UnwrapRequest, request: Request) -> object:
    app = request.app
    s = app.state.settings

    # check 1: service unlocked
    if not app.state.lock_manager.is_unlocked():
        return _deny(app, ReasonCode.LOCKED, req.request_id)

    # check 2: transport auth (ADR-0005 v1 — static service token over the
    # loopback/private-network binding; mTLS is the documented cross-host upgrade).
    # When no token is configured, transport auth is not enforced — `verify_runtime`
    # refuses this in staging/prod (SR-0003 C1), so it can only happen in dev/test.
    token = app.state.service_token
    if token is not None:
        presented = request.headers.get("x-service-token", "")
        if not hmac.compare_digest(presented, token):
            return _deny(app, ReasonCode.BACKEND_AUTH_FAILED, req.request_id)
    backend_identity = "service-token" if token is not None else "anonymous"

    if not app.state.master_keys:
        return _deny(app, ReasonCode.UNAVAILABLE, req.request_id,
                     backend_identity=backend_identity)

    # checks 3,4: grant signature + validity window
    now = int(datetime.now(timezone.utc).timestamp())
    try:
        claims = verify_grant(
            req.authorization_grant, app.state.issuer_registry,
            now=now, skew=s.clock_skew_seconds, max_ttl=s.max_grant_ttl_seconds,
        )
    except GrantRejected as exc:
        return _deny(app, _GRANT_REASON.get(exc.reason, ReasonCode.GRANT_INVALID),
                     req.request_id, backend_identity=backend_identity)

    audit_ids = dict(grant_jti=claims.jti, grant_issuer=claims.iss,
                     backend_identity=backend_identity)

    # check 5: replay (early non-mutating read; authoritative claim() at commit)
    app.state.replay_cache.prune(now)
    if app.state.replay_cache.seen(claims.jti):
        return _deny(app, ReasonCode.GRANT_REPLAYED, req.request_id, **audit_ids)

    # check 6: purpose allowlisted
    if claims.purpose not in s.allowed_purposes:
        return _deny(app, ReasonCode.UNKNOWN_PURPOSE, req.request_id, **audit_ids)

    cc = req.crypto_context
    # check 7: grant document matches request document
    if claims.document_id != cc.document_id:
        return _deny(app, ReasonCode.CONTEXT_MISMATCH, req.request_id,
                     document_id=cc.document_id, **audit_ids)

    # check 7.5: honeytoken canary tripwire (ADR-0013). Runs only for a validly
    # signed, fresh, purpose-OK, document-consistent grant — so a trip is a genuine
    # alarm (compromised/buggy backend or replay of a canary grant), never attacker
    # noise, and can't force a lock from unauthenticated input. The canary set is a
    # SECRET held here (keyed-hash), not a flag in the grant. Response is STEALTHY:
    # the caller gets an ordinary deny, never a "canary" reason.
    canary_hit = app.state.canary.hits(user_id=claims.user_id, document_id=cc.document_id)
    if canary_hit:
        alarm("canary_tripped", field=canary_hit, iss=claims.iss, key_version=cc.key_version)
        try:
            app.state.audit_store.append(AuditEvent(
                timestamp=datetime.now(timezone.utc).isoformat(),
                operation="canary_trip", decision="deny", reason_code="canary",
                request_id=req.request_id, document_id=cc.document_id,
                key_version=cc.key_version, grant_jti=claims.jti,
                grant_issuer=claims.iss, backend_identity=backend_identity))
        except AuditWriteError:
            pass
        if s.canary_autolock_enabled:
            _auto_emergency_lock(app, req.request_id)
            return _deny(app, ReasonCode.LOCKED, req.request_id, **audit_ids)
        return _deny(app, ReasonCode.CONTEXT_MISMATCH, req.request_id,
                     document_id=cc.document_id, **audit_ids)

    # check 8: rate limits — counted off the VERIFIED grant claims. Process-local
    # fixed-window buckets; under backend compromise only global/per-iss bite
    # (Rate_Limiting_Model, SR-0001 Finding 8). Multi-process needs a shared store
    # (SR-0003 C2). Runs before the AEAD decrypt so hammering can't force crypto.
    app.state.rate_limiter.prune(now)
    # 8a: global emergency threshold — far above the soft caps. Crossing it means a
    # sustained flood; fail safe by dropping the key and emergency-locking. Opt-out
    # via emergency_autolock_enabled (self-DoS guard). See Rate_Limiting_Model.
    if s.emergency_autolock_enabled and app.state.rate_limiter.emergency_tripped(now):
        _auto_emergency_lock(app, req.request_id)
        return _deny(app, ReasonCode.LOCKED, req.request_id, **audit_ids)
    # 8b: soft per-scope limits
    if not app.state.rate_limiter.check(
        now=now, iss=claims.iss, user_id=claims.user_id,
        document_id=cc.document_id, purpose=claims.purpose,
    ):
        return _deny(app, ReasonCode.RATE_LIMITED, req.request_id,
                     document_id=cc.document_id, **audit_ids)

    # check 9: look up the key version in the retained map. Unknown versions collapse
    # to context_mismatch (C3: do not reveal which versions exist).
    master_key = app.state.master_keys.get(cc.key_version)
    if master_key is None:
        # C3: do not reveal which versions exist; same code as an AAD mismatch.
        return _deny(app, ReasonCode.CONTEXT_MISMATCH, req.request_id,
                     document_id=cc.document_id, **audit_ids)
    if cc.protection_level not in (1, 2):
        return _deny(app, ReasonCode.MALFORMED_METADATA, req.request_id,
                     document_id=cc.document_id, **audit_ids)

    # check 10: CryptoContext (AAD) matches the presented blob — enforced by the
    # AEAD decrypt under the master key. Any mismatch/tamper => InvalidTag.
    ctx = CryptoContext(
        environment=cc.environment, document_id=cc.document_id,
        key_version=cc.key_version, protection_level=cc.protection_level,
        context_schema_version=cc.context_schema_version,
    )
    try:
        file_key = unwrap_file_key(master_key, req.wrapped_file_key.model_dump(), ctx)
    except CryptoVerificationError:
        # blob does not verify under this key+context (mismatch or tampering)
        return _deny(app, ReasonCode.CONTEXT_MISMATCH, req.request_id,
                     document_id=cc.document_id, **audit_ids)
    except Exception:
        # unexpected failure (e.g. a bug): observable + fail closed, never disguised
        logger.exception("unwrap_file_key unexpected failure")
        return _deny(app, ReasonCode.UNAVAILABLE, req.request_id,
                     document_id=cc.document_id, **audit_ids)

    # commit: atomically single-use the grant (closes the seen()/claim() race)
    if not app.state.replay_cache.claim(claims.jti, claims.exp):
        return _deny(app, ReasonCode.GRANT_REPLAYED, req.request_id,
                     document_id=cc.document_id, **audit_ids)

    event = AuditEvent(
        timestamp=datetime.now(timezone.utc).isoformat(), operation="unwrap",
        decision="allow", reason_code=None, request_id=req.request_id,
        document_id=cc.document_id, key_version=cc.key_version,
        grant_jti=claims.jti, grant_issuer=claims.iss, backend_identity=backend_identity,
    )
    try:
        app.state.audit_store.append(event)
    except AuditWriteError:
        return JSONResponse(
            status_code=503,
            content={"request_id": req.request_id, "reason": ReasonCode.UNAVAILABLE.value},
        )

    return UnwrapResponse(
        request_id=req.request_id,
        plaintext_file_key=base64.b64encode(file_key).decode("ascii"),
    )
