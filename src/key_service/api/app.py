from __future__ import annotations

from fastapi import FastAPI

from key_service.api import health, unwrap, wrap
from key_service.audit.store import AuditStore
from key_service.config import Settings
from key_service.crypto_core import gcm_siv_available
from key_service.grants.registry import IssuerRegistry
from key_service.grants.replay import ReplayCache
from key_service.state import LockManager


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or Settings()
    app = FastAPI(title="key-service", docs_url=None, redoc_url=None)
    app.state.settings = settings
    app.state.lock_manager = LockManager()
    app.state.active_key_version = None
    app.state.master_key = None
    app.state.audit_db_path = settings.audit_db
    app.state.audit_store = AuditStore(settings.audit_db)
    app.state.gcm_siv = gcm_siv_available()
    app.state.issuer_registry = IssuerRegistry(settings.issuer_keys)
    app.state.replay_cache = ReplayCache()
    app.include_router(health.router)
    app.include_router(wrap.router)
    app.include_router(unwrap.router)
    return app


def verify_runtime() -> None:
    """Hard runtime check for the real entrypoint (not create_app, so tests can
    still build the app on any platform). Raises if AEAD is unavailable."""
    if not gcm_siv_available():
        raise RuntimeError("AES-256-GCM-SIV unavailable: needs OpenSSL 3.2+")


app = create_app()
