# Integrating with key-service (backend / consumer guide)

This guide is for the **service-user**: a backend that encrypts its per-document file
keys with key-service. A runnable reference client is in
[`examples/backend_client.py`](examples/backend_client.py) (`mint_grant`, `wrap_key`,
`unwrap_key`) — copy it into your codebase and adapt.

key-service never sees your documents. It only **wraps** a file key (for storage) and
**unwraps** it (after a signed grant passes policy). Everything else — generating file
keys, encrypting documents, storing the wrapped blobs, deciding who may access what,
and minting/signing grants — is **your** responsibility.

---

## 0. Division of labor

| You (backend) | key-service |
| --- | --- |
| Generate a random 32-byte file key per document | Wrap/unwrap file keys under the master key |
| Encrypt the **document** with that file key | Never sees or stores documents |
| Store the returned **wrapped blob + crypto_context** with the document | Stores no document data (stateless) |
| Decide authorization from **your** DB (ownership/session/purpose) | Derives no policy — trusts the signed grant |
| Hold the Ed25519 **private** key; sign grants | Holds only the **public** key; verifies grants |

---

## 1. One-time setup

1. **Network.** key-service binds to `127.0.0.1:8081` by default — call it from the
   same host / private network. (Single-process only for now: do not horizontally
   scale behind multiple workers.)
2. **Service token.** A shared secret sent as the `x-service-token` header on **every**
   `/wrap` and `/unwrap`. (key-service reads it from `KEYSVC_SERVICE_TOKEN` /
   `KEYSVC_SERVICE_TOKEN_FILE`; required in staging/prod.)
3. **Issuer keypair (Ed25519).** Generate one:
   - keep the **private** key on your backend — it signs grants (guard it like a
     master secret; whoever holds it can authorize any unwrap);
   - give the **public** key to the key-service operator, who configures
     `KEYSVC_ISSUER_KEYS = { "<your-iss>": "<base64 public key>" }`. `<your-iss>` is
     the `iss` you put in every grant (e.g. `"backend-1"`).
   ```python
   from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
   import base64
   priv = Ed25519PrivateKey.generate()
   print("PRIVATE (keep secret, hex):", priv.private_bytes_raw().hex())
   print("PUBLIC  (give to operator, base64):",
         base64.b64encode(priv.public_key().public_bytes_raw()).decode())
   ```
4. The service must be **unlocked** by its owner (out-of-band; not your concern).

---

## 2. Save a document → `POST /wrap`

```
1. file_key = 32 random bytes
2. encrypt the document with file_key (your job) → store the ciphertext
3. key_version = GET /health → active_key_version
4. POST /wrap  (header: x-service-token)
```
Request:
```jsonc
{ "request_id": "<your trace id>",
  "plaintext_file_key": "<base64 of the 32-byte file key>",
  "crypto_context": {
    "environment": "prod",
    "document_id": "<your stable document id>",
    "key_version": <active_key_version>,
    "protection_level": 1,
    "context_schema_version": 2
  } }
```
Response `200`:
```jsonc
{ "request_id": "...", "wrapped_file_key": { "algorithm": "AES-256-GCM-SIV", ... } }
```
Then:
- **Store `wrapped_file_key`** (the blob) with the document — without it the document
  is unrecoverable.
- **Store the exact `crypto_context`** you sent (all 5 fields, same values). You must
  resend it byte-for-byte at unwrap — it is the fingerprint the blob is bound to.
- **Discard the plaintext file key.**

> `key_version` must equal the service's **active** version (step 3), or `/wrap`
> returns `malformed_metadata` (400).

---

## 3. Open a document → `POST /unwrap`

```
1. Check access in YOUR DB (user owns the doc, session valid, purpose allowed).
2. Mint + sign a grant (section 4).
3. POST /unwrap  (header: x-service-token)
```
Request:
```jsonc
{ "request_id": "...",
  "authorization_grant": "<signed token, section 4>",
  "crypto_context": { ...the SAME object you stored at wrap... },
  "wrapped_file_key": { ...the stored blob... } }
```
Response `200`:
```json
{ "request_id": "...", "plaintext_file_key": "<base64 32 bytes>" }
```
→ decrypt the document with this file key, return it to the user, **discard the key**.

On denial you get `{ "request_id": "...", "reason": "<code>" }` (section 5).

---

## 4. Mint a grant (exact recipe)

key-service accepts a grant only if it is built **exactly** this way. Format:
`<b64url(canonical-claims-json)>.<b64url(ed25519-signature)>`.

Claims (8 fields, strict types):

| field | type | notes |
| --- | --- | --- |
| `iss` | str | your issuer id (matches `KEYSVC_ISSUER_KEYS`) |
| `user_id` | str | who the access is for |
| `document_id` | str | **must equal** `crypto_context.document_id` |
| `purpose` | str | allowlisted: `download` / `analysis` |
| `session_ref` | str | opaque, recorded for audit (not verified) |
| `iat` | int | unix seconds, issued-at |
| `exp` | int | unix seconds; `exp − iat` in **1..120 s** (keep it short) |
| `jti` | str | unique, single-use (e.g. UUID); reuse ⇒ `grant_replayed` |

Algorithm (see `examples/backend_client.py::mint_grant`):
```python
payload = json.dumps(claims, sort_keys=True, separators=(",", ":")).encode("utf-8")
segment = base64.urlsafe_b64encode(payload).rstrip(b"=")          # = signing input
signature = ed25519_private_key.sign(segment)                     # sign the SEGMENT
grant = segment.decode() + "." + base64.urlsafe_b64encode(signature).rstrip(b"=").decode()
```
Pitfalls: sign the **segment bytes** (not the raw JSON); `sort_keys=True` +
`separators=(",", ":")` are mandatory; fresh `jti` per request; short TTL.

---

## 5. Denial reasons → what to do

| reason (HTTP) | meaning | your reaction |
| --- | --- | --- |
| `locked` (409) | service is locked | wait / ask the operator to unlock |
| `unavailable` (503) | master key not loaded / audit unwritable | retry with backoff; alert |
| `backend_auth_failed` (403) | missing/wrong `x-service-token` | fix token config |
| `grant_invalid` (403) | bad signature/format/unknown iss/bad TTL | fix grant minting (section 4) |
| `grant_expired` (403) | grant past `exp` | mint a fresh one |
| `grant_replayed` (403) | `jti` already used | new `jti`, new grant |
| `unknown_purpose` (403) | `purpose` not allowlisted | use `download`/`analysis` |
| `context_mismatch` (403) | crypto_context/blob/version don't match what was wrapped | resend the **stored** context + correct blob |
| `rate_limited` (429) | too many requests | back off |
| `malformed_metadata` (400) | bad request shape / non-active version at `/wrap` | fix the request |

Denials are intentionally terse — they never reveal whether another user / document /
key version exists. Don't parse meaning beyond the code (a non-retained key version
deliberately returns `context_mismatch`, not a distinct code).

---

## 6. Gotchas & rules

- **crypto_context is a fingerprint.** Store it at wrap, resend it identically at
  unwrap. Any difference ⇒ `context_mismatch`.
- **Key versions.** Use the active version at wrap; send the stored version at unwrap.
  After the operator rotates the master key, old documents keep unwrapping under their
  retained version automatically — you change nothing.
- **Level 2** (passphrase double-wrap) is a **client/browser** concern (the outer
  `passKey` layer never reaches the server). For backend-only integration use
  `protection_level: 1`.
- **The issuer private key is the real authority.** Protect it accordingly. To rotate
  it, the operator updates the public key in `KEYSVC_ISSUER_KEYS`.
- **`request_id`** is your trace id; key-service echoes it back.
