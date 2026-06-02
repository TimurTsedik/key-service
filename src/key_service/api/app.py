from __future__ import annotations

import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI

from key_service.api import health, unwrap, wrap
from key_service.audit.store import AuditStore
from key_service.canary import CanarySet
from key_service.config import Settings
from key_service.crypto_core import gcm_siv_available
from key_service.grants.registry import IssuerRegistry
from key_service.grants.replay import ReplayCache
from key_service.ratelimit import RateLimiter
from key_service.state import LockManager

logger = logging.getLogger(__name__)

TRANSPORT_AUTH_MIN_LEN = 16
_TRANSPORT_REQUIRED_ENVS = {"staging", "prod"}


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or Settings()

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        # Runs on every real serving path (uvicorn, `uvicorn app:app`, any ASGI
        # server) — NOT on a plain TestClient(app) without `with`. Ensures the
        # transport-auth / runtime guard cannot be bypassed by importing the
        # module-level `app` directly (SR-0003 C1).
        verify_runtime(settings)
        yield

    app = FastAPI(title="key-service", docs_url=None, redoc_url=None, lifespan=lifespan)
    app.state.settings = settings
    app.state.lock_manager = LockManager()
    app.state.active_key_version = None
    app.state.master_keys = {}  # version -> key; empty when locked
    app.state.audit_db_path = settings.audit_db
    app.state.audit_store = AuditStore(settings.audit_db)
    app.state.gcm_siv = gcm_siv_available()
    app.state.issuer_registry = IssuerRegistry(settings.issuer_keys)
    app.state.replay_cache = ReplayCache()
    app.state.service_token = settings.resolved_service_token()
    app.state.rate_limiter = RateLimiter(
        window_seconds=settings.rate_limit_window_seconds,
        global_limit=settings.rate_limit_global,
        per_iss=settings.rate_limit_per_iss,
        per_user=settings.rate_limit_per_user,
        per_document=settings.rate_limit_per_document,
        per_purpose=settings.rate_limit_per_purpose,
        emergency_threshold=settings.emergency_global_threshold,
    )
    app.state.canary = CanarySet.from_settings(settings)
    app.include_router(health.router)
    app.include_router(wrap.router)
    app.include_router(unwrap.router)
    return app


def verify_runtime(settings: Settings) -> None:
    """Hard pre-flight checks for the REAL entrypoint (not create_app, so tests can
    still build the app on any platform). Raises RuntimeError to refuse boot.

    Closes SR-0003 C1: transport auth must never be *silently* absent in a
    deployed environment. mTLS is the documented upgrade (ADR-0005); this enforces
    the v1 service-token contract."""
    if not gcm_siv_available():
        raise RuntimeError("AES-256-GCM-SIV unavailable: needs OpenSSL 3.2+")

    token = settings.resolved_service_token()
    if token is None:
        if settings.environment in _TRANSPORT_REQUIRED_ENVS:
            raise RuntimeError(
                f"transport auth required in '{settings.environment}': set "
                "KEYSVC_SERVICE_TOKEN or KEYSVC_SERVICE_TOKEN_FILE (ADR-0005). "
                "Refusing to start /unwrap with no caller authentication."
            )
        logger.warning(
            "transport auth DISABLED (no service token) — acceptable only in "
            "'%s'; /unwrap will accept any caller presenting a valid grant.",
            settings.environment,
        )
    elif len(token) < TRANSPORT_AUTH_MIN_LEN:
        raise RuntimeError(
            f"service token too short ({len(token)} chars); "
            f"need >= {TRANSPORT_AUTH_MIN_LEN}."
        )


app = create_app()
