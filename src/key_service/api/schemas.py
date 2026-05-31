from pydantic import BaseModel


class BuildInfo(BaseModel):
    version: str
    commit: str


class HealthResponse(BaseModel):
    status: str
    lock_state: str
    active_key_version: int | None
    audit_store: str
    build: BuildInfo
