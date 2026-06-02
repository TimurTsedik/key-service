# Deploying key-service

key-service ships as a **code-only** container image on GHCR
(`ghcr.io/timurtsedik/key-service`). All state (the encrypted master key, the audit
DB, the control socket) lives in a server-side `/data` volume; no secret or key
material is ever baked into the image or held in CI.

> **A deploy does not make the service available by itself.** A (re)started process
> comes up **LOCKED**: `/health` reports `locked` and every wrap/unwrap denies until
> the operator unlocks it manually over the control socket (step 3). CD never handles
> the master key and never auto-unlocks.

## Prerequisites (on the server, one-time)

- Docker + Compose v2.
- A deploy directory (e.g. `/opt/key-service/`) containing your `docker-compose.yml`
  (start from [`deploy/docker-compose.example.yml`](deploy/docker-compose.example.yml)).
- The **service token** file referenced by the compose `secrets:` block, created on
  the server and never committed:
  ```bash
  mkdir -p secrets && openssl rand -hex 32 > secrets/keysvc_service_token
  chmod 600 secrets/keysvc_service_token
  # the container runs as non-root uid 10001; Compose bind-mounts the secret preserving
  # the host file's owner/mode, so it MUST be readable by that uid or the service
  # crash-loops with PermissionError on /run/secrets/keysvc_service_token:
  chown 10001:10001 secrets/keysvc_service_token
  ```
- `KEYSVC_ISSUER_KEYS` filled with the backend's `iss → base64 Ed25519 public key`.
- A **single instance only** (SR-0003 C2): the replay cache and rate-limit counters
  are process-local. Do not scale to multiple workers/replicas.
- The port is **not published** to the host — the backend reaches key-service only on
  the private Docker network (`expose:`, never `ports:`).

## Runbook

0. **Pin & verify the image (SR-0005 #3/#4).** Don't deploy a floating `:latest` —
   pin `docker-compose.yml` to an immutable digest, and verify it was built by this
   repo's signed release workflow before trusting it:
   ```bash
   # resolve the digest for the release tag
   docker buildx imagetools inspect ghcr.io/timurtsedik/key-service:0.1.0
   # verify the cosign signature (keyless) — identity must be this repo's workflow
   cosign verify ghcr.io/timurtsedik/key-service@sha256:<digest> \
     --certificate-identity-regexp 'https://github.com/TimurTsedik/key-service/.*' \
     --certificate-oidc-issuer https://token.actions.githubusercontent.com
   # NOTE: the image path is lowercase (GHCR requirement) but the certificate identity
   # keeps the repo's original case (TimurTsedik) — cosign matches it case-sensitively.
   ```
   Then set `image: ghcr.io/timurtsedik/key-service@sha256:<digest>` in the compose.

1. **Pull & start** (or upgrade to a new image):
   ```bash
   docker compose pull && docker compose up -d
   ```
   The container starts LOCKED. State in the `keysvc-data` volume is preserved across
   upgrades — the image change never touches it. The compose runs the container
   `read_only` with `cap_drop: [ALL]` and `no-new-privileges` (SR-0005 #5); only the
   `/data` volume and a `/tmp` tmpfs are writable.

2. **One-time per server — create the master-key file** inside the volume (prompts for
   a passphrase; the encrypted file lands in `keysvc-data`):
   ```bash
   docker compose run --rm key-service \
     python -m key_service.cli init --master-key-file /data/master_key.json
   ```
   Skip this on upgrades — the master-key file already exists in the volume.

3. **After every (re)start — unlock** over the control socket (prompts the passphrase):
   ```bash
   docker compose exec key-service \
     python -m key_service.cli unlock --control-socket /data/key-service.sock
   ```
   Until this runs, `/health` shows `locked` and wrap/unwrap deny.

4. **Rotate the master key** (adds a fresh active version; old versions are retained so
   old blobs keep unwrapping). Offline op — re-unlock afterwards:
   ```bash
   docker compose exec key-service \
     python -m key_service.cli rotate --master-key-file /data/master_key.json
   docker compose exec key-service \
     python -m key_service.cli unlock --control-socket /data/key-service.sock
   ```

5. **Backups.** Snapshot the `keysvc-data` volume — it holds the encrypted master key
   plus the audit DB. The passphrase is **not** stored anywhere: lose it and the vault
   is unrecoverable.

## Reading the service token (for the backend)

The backend sends this as the `x-service-token` header on every `/wrap` and `/unwrap`:
```bash
cat /opt/key-service/secrets/keysvc_service_token
```

## CI/CD

- **CI** (`.github/workflows/ci.yml`) — ruff + mypy + pytest on Python 3.12 & 3.13,
  plus an assert that AES-256-GCM-SIV is actually available.
- **Security** (`.github/workflows/security.yml`) — gitleaks secret scan, pip-audit,
  CodeQL; on PR/push and weekly.
- **Release** (`.github/workflows/release.yml`) — on a `v*` tag: re-run the gate, then
  build and push the image to GHCR using the built-in `GITHUB_TOKEN` (no repo secrets).

Cut a release:
```bash
git tag v0.1.0 && git push origin v0.1.0
```
After the first image is published, mark the GHCR package **public** (one-time, in the
GitHub package settings) so the server can pull without a token.
