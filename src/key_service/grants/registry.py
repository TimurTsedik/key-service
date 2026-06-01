from __future__ import annotations

import base64


class IssuerRegistry:
    """Maps an issuer id (`iss`) to its Ed25519 PUBLIC verification key.

    The key-service holds public keys only — it verifies grants, never mints them
    (ADR-0007). Keys are supplied base64-encoded (e.g. from settings/env).
    """

    def __init__(self, keys_b64: dict[str, str]) -> None:
        self._keys: dict[str, bytes] = {
            iss: base64.b64decode(value) for iss, value in keys_b64.items()
        }

    def public_key(self, iss: str) -> bytes | None:
        return self._keys.get(iss)
