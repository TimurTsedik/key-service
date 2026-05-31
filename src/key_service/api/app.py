from __future__ import annotations

from fastapi import FastAPI

from key_service.api import health
from key_service.state import LockManager


def create_app() -> FastAPI:
    app = FastAPI(title="key-service", docs_url=None, redoc_url=None)
    app.state.lock_manager = LockManager()
    app.state.active_key_version = None  # set after unlock (later tasks)
    app.include_router(health.router)
    return app


app = create_app()
