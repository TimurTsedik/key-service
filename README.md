# key-service

A standalone, policy-aware **envelope-encryption key service**. It wraps and unwraps
per-document file keys under a master key, and releases a plaintext file key only
after a signed authorization grant passes an ordered set of policy checks. It does
**not** store documents, read the product database, or expose a browser UI.

> **What this project is (honest framing).** It is built to *learn by building a real,
> full key service* and to be **genuinely good = honest**, not "good = feature-rich".
> The real-world use case is a **single-owner personal vault**; the multi-tenant
> grant/policy machinery is a deliberate learning target. Every mechanism below
> carries a plain statement of what it protects against and what it does not — a
> guard that defends only an out-of-model threat is theatre, and is cut or labelled.

---

## Threat model & honest boundaries

In scope (defended):

- **Cold theft** of the DB / backups / disk while the service is **locked** — the
  master key is encrypted at rest under an Argon2id-derived KEK.
- **Outsiders** — no valid signed grant ⇒ no key release.
- **A buggy or compromised _backend_** — bounded by rate limits, an emergency
  auto-lock, and a per-request, replay-protected, auditable grant.
- **Replay** of a grant — single-use `jti`.
- **Tampering with the master-key file at rest** — every field is bound into the
  AEAD AAD; any edit ⇒ unlock fails closed.

Explicitly **out of model** (NOT defended here — do not pretend otherwise):

- **Active compromise of the running host.** A host attacker controls the process.
  The only in-product defence is **Level 2** (a passphrase-derived key that is never
  on the server) — and that outer layer lives in the **client/browser**, not in this
  repo. Host hardening is a separate server security audit.
- **Multi-process deployment.** The replay cache and rate-limit counters are
  process-local. Run a **single worker** until a shared store (e.g. Redis) is added.
- **The audit log is never a protection.** It is a local, append-only operational/
  forensic record. Documents are protected by crypto + Level 2, never by audit.

The service has passed five security gates: `SR-0001` (design), `SR-0002` (M0-M1),
`SR-0003` (unwrap engine), `SR-0004` (full-system), `SR-0005` (deployment/ops). See
`../key-service-obsidian/09_Reviews/Security_Reviews/`.

---

## How it works

Envelope encryption — the key-service only ever touches keys, never document bytes:

```
document bytes ──encrypted by the backend with──▶ a random per-document FileKey
FileKey ──wrapped by key-service under the active MasterKey──▶ WrappedFileKey
MasterKey ──encrypted at rest under an Argon2id KEK (passphrase)──▶ master-key file
```

- **Wrap:** the backend sends a fresh FileKey + a `CryptoContext`; the service returns
  `wrap(FileKey, MasterKey)` (a self-describing blob).
- **Unwrap:** the backend sends the blob + a signed grant + the matching context; the
  service verifies the grant and returns the plaintext FileKey.
- **Level 1** (default): single wrap under the master key. **Level 2** (opt-in): the
  blob is additionally wrapped on the device under a passphrase-derived `passKey` that
  never reaches the server — so the server alone cannot decrypt a Level-2 file. The
  key-service handles only the **inner** blob; the outer layer is client-side.

**Crypto:** AES-256-GCM-SIV (nonce-misuse-resistant AEAD) for wrapping; Argon2id for
the KEK; Ed25519 for grant signatures. All cryptography is isolated in the
`crypto_core` package (no other module imports the `cryptography` library).

---

## Quick start

```bash
python -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"

# create an encrypted master-key file (prompts for a passphrase)
python -m key_service.cli init --master-key-file ./master_key.json --active-key-version 1

# run the service (also serves the admin control socket)
KEYSVC_MASTER_KEY_FILE=./master_key.json python -m key_service
```

The service starts **locked**. Unlock it over the private control socket:

```bash
python -m key_service.cli unlock --control-socket ./key-service.sock   # prompts passphrase
```

Requires **OpenSSL 3.2+** (for AES-256-GCM-SIV); the entrypoint refuses to start
otherwise.

---

## Configuration

All settings are environment variables with the `KEYSVC_` prefix (unknown vars are
rejected). Secrets should come from a file or the environment, never source.

| Variable | Default | Meaning |
| --- | --- | --- |
| `KEYSVC_ENVIRONMENT` | `dev` | `dev` / `test` / `staging` / `prod`. Transport auth is **required** in staging/prod. |
| `KEYSVC_MASTER_KEY_FILE` | `master_key.json` | Path to the encrypted master-key file. |
| `KEYSVC_AUDIT_DB` | `audit.db` | Path to the local append-only audit SQLite DB. |
| `KEYSVC_BIND_HOST` | `127.0.0.1` | Bind host. Never defaults to `0.0.0.0`. |
| `KEYSVC_BIND_PORT` | `8081` | Bind port. |
| `KEYSVC_CONTROL_SOCKET` | `key-service.sock` | Path to the 0600 admin control socket. |
| `KEYSVC_ISSUER_KEYS` | `{}` | JSON map `iss → base64 Ed25519 public key` (grant verification). |
| `KEYSVC_SERVICE_TOKEN` | _unset_ | Transport-auth service token. Prefer the file form. |
| `KEYSVC_SERVICE_TOKEN_FILE` | _unset_ | Path to a file holding the service token (wins over the env var). |
| `KEYSVC_ALLOWED_PURPOSES` | `download,analysis` | Allowlisted grant purposes. |
| `KEYSVC_CLOCK_SKEW_SECONDS` | `5` | Allowed clock skew for grant `iat`. |
| `KEYSVC_MAX_GRANT_TTL_SECONDS` | `120` | Max accepted grant lifetime (`exp − iat`). |
| `KEYSVC_RATE_LIMIT_WINDOW_SECONDS` | `60` | Fixed-window length for all rate buckets. |
| `KEYSVC_RATE_LIMIT_GLOBAL` | `600` | Per-window cap across the whole service. |
| `KEYSVC_RATE_LIMIT_PER_ISS` | `600` | Per-window cap per backend (`iss`). |
| `KEYSVC_RATE_LIMIT_PER_USER` | `120` | Per-window cap per `user_id`. |
| `KEYSVC_RATE_LIMIT_PER_DOCUMENT` | `60` | Per-window cap per `document_id`. |
| `KEYSVC_RATE_LIMIT_PER_PURPOSE` | `600` | Per-window cap per purpose. |
| `KEYSVC_EMERGENCY_GLOBAL_THRESHOLD` | `5000` | Per-window volume that auto-emergency-locks the service. |
| `KEYSVC_EMERGENCY_AUTOLOCK_ENABLED` | `true` | Toggle the auto-lock fail-safe. |
| `KEYSVC_SENTRY_DSN` | _unset_ | Enables Sentry (scrubbed). Off when unset. |
| `KEYSVC_CANARY_HMAC_KEY_FILE` | _unset_ | Path to the secret HMAC key for the honeytoken tripwire (ADR-0013). Prefer the file form. |
| `KEYSVC_CANARY_HMAC_KEY` | _unset_ | HMAC key inline (env). The file form wins when both are set. |
| `KEYSVC_CANARY_USER_HASHES` | `[]` | JSON array of HMAC digests of canary `user_id`s. |
| `KEYSVC_CANARY_DOCUMENT_HASHES` | `[]` | JSON array of HMAC digests of canary `document_id`s. |
| `KEYSVC_CANARY_AUTOLOCK_ENABLED` | `true` | On a canary hit, emergency-lock (else alarm only). |

---

## HTTP API

Backend-only (loopback / private network + service token). Three routes; `unlock` /
`lock` are **not** HTTP — they are CLI-only over the control socket.

> **Integrating a backend?** See [`INTEGRATION.md`](INTEGRATION.md) for the full
> consumer guide (what to send, the grant recipe, error handling) and
> [`examples/backend_client.py`](examples/backend_client.py) for a runnable reference
> client (`mint_grant` / `wrap_key` / `unwrap_key`).

### `GET /health`
Returns lock state, active key version, audit-store health, AEAD availability, and
safe build metadata. Never returns secrets.

### `POST /wrap`
Produces the inner blob `wrap(FileKey, MasterKey)` under the **active** key version.
Requires the service token (when configured); rate-limited (global + per-document).

```jsonc
// request
{ "request_id": "req-1",
  "plaintext_file_key": "<base64 32 bytes>",
  "crypto_context": { "environment": "prod", "document_id": "doc-1",
                      "key_version": 1, "protection_level": 1,
                      "context_schema_version": 2 } }
// 200
{ "request_id": "req-1", "wrapped_file_key": { "algorithm": "AES-256-GCM-SIV", ... } }
```

### `POST /unwrap`
Returns the plaintext FileKey only after the **10 ordered checks** pass:

1. service unlocked · 2. transport auth (service token) · 3. grant signature (Ed25519)
· 4. grant validity window (`exp`/`iat` + skew, sane TTL) · 5. `jti` not replayed
· 6. purpose allowlisted · 7. `grant.document_id == request.document_id`
· 8. rate limits (+ emergency auto-lock) · 9. key version retained
· 10. CryptoContext AAD matches the blob (AEAD decrypt).

When the honeytoken tripwire is enabled (ADR-0013), a check runs between 7 and 8: a
hit on a decoy `user_id`/`document_id` denies stealthily (same codes as below) and
emergency-locks. It deliberately surfaces **no** distinct reason code.

Deny-by-default; every denial returns only `{ request_id, reason }` with a safe,
non-revealing reason code — never leaking whether another user/document/version
exists. For Level 2, the device strips the outer `passKey` layer first; the service
only sees the inner blob.

**Reason codes** (HTTP): `locked` 409 · `unavailable` 503 · `malformed_metadata` 400
· `backend_auth_failed` 403 · `grant_invalid` 403 · `grant_expired` 403
· `grant_replayed` 403 · `unknown_purpose` 403 · `context_mismatch` 403
· `rate_limited` 429. (A non-retained key version returns `context_mismatch`, not a
distinct code, so versions can't be enumerated.)

---

## Admin CLI

Admin operations are CLI-only over a 0600 Unix-domain control socket (no public HTTP
unlock route). Passphrases are prompted with hidden input and never logged.

```bash
python -m key_service.cli init           --master-key-file PATH [--active-key-version N]
python -m key_service.cli unlock         --control-socket PATH      # bring master key into memory
python -m key_service.cli lock           --control-socket PATH      # graceful lock (→ locked)
python -m key_service.cli emergency-lock --control-socket PATH      # panic lock (→ emergency_locked)
python -m key_service.cli rotate         --master-key-file PATH     # add a fresh active key version
```

**Lock states:** `locked` (graceful) · `emergency_locked` (panic, or auto-tripped when
the global emergency threshold is crossed) · `unlocked`. Both lock paths drop the
master key from memory; the service refuses wrap/unwrap until a deliberate re-unlock.

**Rotation:** `rotate` adds a new active key version and retains old ones (offline op;
re-unlock to load them). New wraps use the active version; old blobs keep unwrapping
under their retained version. `rotate` rewraps *file keys*, never document bytes.

---

## Security model at a glance

- **Two gates** (ADR-0005): transport auth (is it a trusted backend?) is separate
  from per-request authorization (the signed grant). A stolen grant can't connect;
  a compromised service token can't mint grants (the service holds only public keys).
- **Rate limits + emergency auto-lock** are the mechanical first line against a
  flood; the alarm to a human (Sentry) is secondary and forensic, not protection.
- **Honeytoken tripwire** (ADR-0013, opt-in): a secret keyed-hash set of decoy
  `user_id`/`document_id` held only by the service. Any validly-signed unwrap touching
  a decoy → stealthy deny + alarm + (default) emergency-lock. Recognized independently
  of the backend; the grant carries no canary flag. See `examples/canary_seeder.py`.
- **Audit** is local, append-only, fail-closed on unlock (no unlock without a record),
  and never holds secrets.
- **Sentry** (optional) sends scrubbed events only: PII off, request bodies never
  captured, frame-locals off, and a `before_send` hook drops headers/cookies/bodies
  and redacts sensitive keys across the whole event.

---

## Deployment & CI/CD

Ships as a **code-only** container image on GHCR
(`ghcr.io/timurtsedik/key-service`). State (encrypted master key, audit DB, socket)
lives only in a server-side `/data` volume; no secret or key material is ever in the
image or CI. Full runbook: [`DEPLOY.md`](DEPLOY.md).

- **CI** (`.github/workflows/ci.yml`) — ruff + mypy + pytest on Python 3.12 & 3.13,
  plus an assert that AES-256-GCM-SIV is available.
- **Security** (`security.yml`) — gitleaks, pip-audit, CodeQL; on PR/push and weekly.
- **Release** (`release.yml`) — on a `v*` tag: gate → build → push to GHCR, then
  **cosign keyless sign** + **build-provenance attestation**. All Actions are pinned to
  commit SHAs (Dependabot maintains them); no repo secrets are needed.
- **Runtime hardening** (compose): pin the image to an immutable **digest** (verify the
  cosign signature first), run `read_only` + `cap_drop: [ALL]` + `no-new-privileges` as
  a **non-root** user, and keep the port **unpublished** (internal Docker network only).
- **A deploy never auto-unlocks.** The process starts **locked**; the operator unlocks
  it over the control socket. Run a **single instance** (SR-0003 C2).

## Status

Built and security-gated (single-owner, single-process model). Current release: **0.1.4**.

- ✅ M0 skeleton · M1 master-key file + wrap + audit + CLI unlock/lock
- ✅ M2 unwrap engine (10 checks) · backend transport auth (service-token v1)
- ✅ rate limits · emergency-lock + auto-lock · key versioning & rotation
- ✅ Level-2 inner half (server side) · optional scrubbed Sentry
- ✅ CI/CD + Docker deploy: signed GHCR image, hardened compose, gated `SR-0005`
  (see [Deployment & CI/CD](#deployment--cicd) and [`DEPLOY.md`](DEPLOY.md))
- ✅ validated live against a deployed instance (full smoke + abuse run, incl.
  rate-limit + emergency auto-lock + rotation)
- ✅ honeytoken canary tripwire (ADR-0013) — live-verified end-to-end (trip →
  emergency-lock → audit → Sentry alarm)

Deferred / out of this repo:

- Real **mTLS** transport auth (service-token v1 is the current cross-host upgrade path).
- **Shared store** (Redis) for replay + rate limits under multi-process (run single-worker until then).
- **Client-side Level 2** (passphrase generation, on-device `passKey`, L1→L2 migration,
  rotation, recovery) — a separate frontend/backend project; this repo + `ADR-0012`
  are its contract.
- Stream-anomaly Sentry alarms, restore-drill automation, an abuse-test suite.

---

## Development

```bash
pytest                 # full test suite
ruff check .           # lint
mypy src               # strict type check
```

## Canonical design

The authoritative design — ADRs, threat model, domain model, policy/crypto/rate-limit
models, acceptance + security-test matrices, and the SR-0001…SR-0005 security
reviews — lives in the Obsidian knowledge base at `../key-service-obsidian/`. Start at
`00_System/00_Home.md`.
