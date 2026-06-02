"""Reference canary (honeytoken) seeder for key-service — ADR-0013.

Plants decoy "documents" so any unwrap of one trips the key-service tripwire. This is
the OPERATOR side; run it for an initial batch and periodically to refresh. Copy and
adapt the marked step to insert the decoys into YOUR data service.

Per canary it:
  1. invents a plausible-looking decoy document_id (adapt to your real naming!),
  2. wraps a random file key for it via POST /wrap, so a REAL, indistinguishable
     wrapped blob exists,
  3. computes the keyed-hash fingerprint of the id (HMAC-SHA256, the canary key).

It prints:
  - the JSON array to add to KEYSVC_CANARY_DOCUMENT_HASHES in the key-service config
    (the ONLY thing the key-service learns about canaries), and
  - the (document_id, wrapped_blob) pairs YOU must store as NORMAL-looking decoy
    records in your DB/storage (no visible marker — that is the whole point).

Secrets come from env; nothing is embedded:
  KEYSVC_URL              default http://127.0.0.1:8081
  BACKEND_KEYSVC_TOKEN    x-service-token for /wrap
  KEYSVC_CANARY_HMAC_KEY  the SAME secret the key-service uses (keep it OFF the backend)

Usage:  python canary_seeder.py [COUNT]      # default 5
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import sys
import urllib.error
import urllib.request
import uuid
from typing import Any


def fingerprint(key: bytes, value: str) -> str:
    """Keyed HMAC-SHA256 hex digest — must match key_service.canary.canary_digest."""
    return hmac.new(key, value.encode("utf-8"), hashlib.sha256).hexdigest()


def _get_json(url: str) -> dict[str, Any]:
    with urllib.request.urlopen(url, timeout=30) as resp:  # noqa: S310 (trusted URL)
        return json.loads(resp.read())


def _wrap(base_url: str, token: str, document_id: str, key_version: int) -> dict[str, Any]:
    body = {
        "request_id": uuid.uuid4().hex,
        "plaintext_file_key": base64.b64encode(os.urandom(32)).decode("ascii"),
        "crypto_context": {
            "environment": "prod", "document_id": document_id,
            "key_version": key_version, "protection_level": 1,
            "context_schema_version": 2,
        },
    }
    req = urllib.request.Request(
        base_url + "/wrap", data=json.dumps(body).encode("utf-8"), method="POST",
        headers={"content-type": "application/json", "x-service-token": token},
    )
    with urllib.request.urlopen(req, timeout=30) as resp:  # noqa: S310
        return json.loads(resp.read())["wrapped_file_key"]


def _decoy_id(index: int) -> str:
    """A plausible-looking decoy id. ADAPT to your real naming scheme so canaries are
    indistinguishable from genuine documents."""
    return f"doc-{uuid.uuid4().hex[:8]}-archive-{2020 + (index % 6)}"


def main() -> None:
    base_url = os.environ.get("KEYSVC_URL", "http://127.0.0.1:8081").rstrip("/")
    token = os.environ.get("BACKEND_KEYSVC_TOKEN")
    raw_key = os.environ.get("KEYSVC_CANARY_HMAC_KEY")
    if not token or not raw_key:
        sys.exit("set BACKEND_KEYSVC_TOKEN and KEYSVC_CANARY_HMAC_KEY")
    key = raw_key.encode("utf-8")
    count = int(sys.argv[1]) if len(sys.argv) > 1 else 5

    active_kv = int(_get_json(base_url + "/health")["active_key_version"])

    hashes: list[str] = []
    records: list[dict[str, Any]] = []
    for i in range(count):
        doc_id = _decoy_id(i)
        blob = _wrap(base_url, token, doc_id, active_kv)
        hashes.append(fingerprint(key, doc_id))
        records.append({"document_id": doc_id, "wrapped_file_key": blob})

    print("# 1) add these fingerprints to the key-service config (recognizer only):")
    print(f"KEYSVC_CANARY_DOCUMENT_HASHES={json.dumps(hashes)}")
    print()
    print("# 2) store these as NORMAL-looking decoy records in YOUR data service")
    print("#    (no visible marker; realistic names/dates). Wire your DB insert here:")
    print(json.dumps(records, indent=2))


if __name__ == "__main__":
    main()
