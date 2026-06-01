"""Reference backend client for key-service — copy into your backend and adapt.

This is the *consumer* side: your backend generates per-document file keys, encrypts
documents with them, asks key-service to WRAP the file keys for storage, and later
mints a signed grant and asks key-service to UNWRAP a file key to open a document.

Dependencies: only `cryptography` (for Ed25519 grant signing). HTTP here uses the
stdlib `urllib` so the file runs anywhere — swap `_post`/`active_key_version` for
your HTTP client (requests/httpx) if you prefer.

Division of labor (key-service never sees documents):
  - YOU generate the 32-byte file key and encrypt the document with it.
  - YOU store the returned wrapped blob + the exact crypto_context next to the doc.
  - YOU hold the Ed25519 PRIVATE key and sign grants; key-service holds only the
    matching PUBLIC key (configured as KEYSVC_ISSUER_KEYS[iss]).
  - YOU decide authorization (ownership/session/purpose) before minting a grant.
"""

from __future__ import annotations

import base64
import json
import time
import urllib.error
import urllib.request
import uuid
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


def _b64url(raw: bytes) -> str:
    """URL-safe base64 without padding (matches key-service's grant codec)."""
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


# --------------------------------------------------------------------------- #
# Grant minting — MUST match key-service's verifier exactly.
# --------------------------------------------------------------------------- #
def mint_grant(
    private_key: Ed25519PrivateKey,
    *,
    iss: str,
    user_id: str,
    document_id: str,
    purpose: str,
    session_ref: str,
    ttl_seconds: int = 60,
) -> str:
    """Build a compact, single-use, signed authorization grant.

    Token format: ``<b64url(canonical-claims-json)>.<b64url(ed25519-signature)>``.
    The signature is over the FIRST segment's ASCII bytes. `ttl_seconds` must be
    1..120 (key-service rejects longer). A fresh `jti` makes the grant single-use.
    """
    now = int(time.time())
    claims = {
        "iss": iss,
        "user_id": user_id,
        "document_id": document_id,   # MUST equal crypto_context["document_id"]
        "purpose": purpose,           # MUST be allowlisted (e.g. "download"/"analysis")
        "session_ref": session_ref,   # opaque; recorded for audit, not verified
        "iat": now,
        "exp": now + ttl_seconds,
        "jti": uuid.uuid4().hex,      # unique per request; reuse => grant_replayed
    }
    # canonical JSON: sorted keys + compact separators (the verifier re-checks the
    # signature over these exact bytes, so this MUST be deterministic).
    payload = json.dumps(claims, sort_keys=True, separators=(",", ":")).encode("utf-8")
    segment = _b64url(payload).encode("ascii")
    signature = private_key.sign(segment)         # sign the SEGMENT bytes, not payload
    return segment.decode("ascii") + "." + _b64url(signature)


# --------------------------------------------------------------------------- #
# HTTP helpers (swap for your client if you like)
# --------------------------------------------------------------------------- #
def _post(base_url: str, path: str, body: dict[str, Any],
          service_token: str | None) -> tuple[int, dict[str, Any]]:
    req = urllib.request.Request(
        base_url + path, data=json.dumps(body).encode("utf-8"),
        method="POST", headers={"content-type": "application/json"},
    )
    if service_token is not None:
        req.add_header("x-service-token", service_token)
    try:
        with urllib.request.urlopen(req) as resp:           # noqa: S310 (trusted URL)
            return resp.status, json.loads(resp.read())
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read())


def active_key_version(base_url: str) -> int:
    with urllib.request.urlopen(base_url + "/health") as resp:   # noqa: S310
        return int(json.loads(resp.read())["active_key_version"])


# --------------------------------------------------------------------------- #
# The two operations
# --------------------------------------------------------------------------- #
def wrap_key(
    base_url: str,
    *,
    file_key: bytes,
    document_id: str,
    key_version: int,
    environment: str = "prod",
    protection_level: int = 1,
    service_token: str | None = None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Wrap a 32-byte file key. Returns ``(wrapped_file_key, crypto_context)`` —
    STORE BOTH next to the document, then discard the plaintext file key.

    `key_version` must be the service's *active* version (see `active_key_version`),
    else /wrap returns malformed_metadata.
    """
    crypto_context = {
        "environment": environment,
        "document_id": document_id,
        "key_version": key_version,
        "protection_level": protection_level,
        "context_schema_version": 2,
    }
    status, resp = _post(base_url, "/wrap", {
        "request_id": uuid.uuid4().hex,
        "plaintext_file_key": base64.b64encode(file_key).decode("ascii"),
        "crypto_context": crypto_context,
    }, service_token)
    if status != 200:
        raise RuntimeError(f"wrap failed: {status} {resp.get('reason')}")
    return resp["wrapped_file_key"], crypto_context


def unwrap_key(
    base_url: str,
    *,
    wrapped_file_key: dict[str, Any],
    crypto_context: dict[str, Any],
    grant: str,
    service_token: str | None = None,
) -> bytes:
    """Unwrap to the plaintext file key. Pass back the SAME `crypto_context` and the
    `wrapped_file_key` you stored at wrap time, plus a freshly minted grant whose
    document_id matches. On any denial raises with the safe reason code.
    """
    status, resp = _post(base_url, "/unwrap", {
        "request_id": uuid.uuid4().hex,
        "authorization_grant": grant,
        "crypto_context": crypto_context,
        "wrapped_file_key": wrapped_file_key,
    }, service_token)
    if status != 200:
        raise RuntimeError(f"unwrap denied: {status} {resp.get('reason')}")
    return base64.b64decode(resp["plaintext_file_key"])


# --------------------------------------------------------------------------- #
# End-to-end sketch (pseudo-flow; needs a running, unlocked key-service)
# --------------------------------------------------------------------------- #
if __name__ == "__main__":
    import os

    BASE = "http://127.0.0.1:8081"
    SERVICE_TOKEN = os.environ["BACKEND_KEYSVC_TOKEN"]      # shared with key-service
    ISSUER_PRIV = Ed25519PrivateKey.from_private_bytes(     # keep this secret!
        bytes.fromhex(os.environ["BACKEND_ISSUER_PRIVKEY_HEX"]))

    # --- save a document ---
    file_key = os.urandom(32)
    # ... encrypt your document bytes with file_key and store the ciphertext ...
    kv = active_key_version(BASE)
    blob, ctx = wrap_key(BASE, file_key=file_key, document_id="doc-42",
                         key_version=kv, service_token=SERVICE_TOKEN)
    # ... persist (blob, ctx) next to the document; drop file_key ...

    # --- open it later (after your own authz check) ---
    grant = mint_grant(ISSUER_PRIV, iss="backend-1", user_id="u-7",
                       document_id="doc-42", purpose="download", session_ref="sess-abc")
    recovered = unwrap_key(BASE, wrapped_file_key=blob, crypto_context=ctx,
                           grant=grant, service_token=SERVICE_TOKEN)
    assert recovered == file_key
    print("round-trip OK")
