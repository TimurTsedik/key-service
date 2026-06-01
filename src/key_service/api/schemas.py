from pydantic import BaseModel


class BuildInfo(BaseModel):
    version: str
    commit: str


class HealthResponse(BaseModel):
    status: str
    lock_state: str
    active_key_version: int | None
    audit_store: str
    aead_ok: bool
    build: BuildInfo


class CryptoContextModel(BaseModel):
    environment: str
    document_id: str
    key_version: int
    protection_level: int
    context_schema_version: int


class WrapRequest(BaseModel):
    request_id: str
    plaintext_file_key: str  # base64, 32 bytes
    crypto_context: CryptoContextModel


class WrappedFileKeyModel(BaseModel):
    context_schema_version: int
    key_version: int
    algorithm: str
    nonce: str
    ciphertext: str
    auth_tag: str


class WrapResponse(BaseModel):
    request_id: str
    wrapped_file_key: WrappedFileKeyModel


class UnwrapRequest(BaseModel):
    request_id: str
    authorization_grant: str
    crypto_context: CryptoContextModel
    wrapped_file_key: WrappedFileKeyModel


class UnwrapResponse(BaseModel):
    request_id: str
    plaintext_file_key: str  # base64, 32 bytes
