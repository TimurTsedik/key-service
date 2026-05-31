from __future__ import annotations

from fastapi import APIRouter, Request

from key_service import __version__
from key_service.api.schemas import BuildInfo, HealthResponse

router = APIRouter()


@router.get("/health", response_model=HealthResponse)
def health(request: Request) -> HealthResponse:
    mgr = request.app.state.lock_manager
    active_version = request.app.state.active_key_version
    return HealthResponse(
        status="ok",
        lock_state=mgr.state.value,
        active_key_version=active_version,
        audit_store="ok",
        aead_ok=request.app.state.gcm_siv,
        build=BuildInfo(version=__version__, commit="dev"),
    )
