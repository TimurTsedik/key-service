from __future__ import annotations

from typing import Any

import sentry_sdk

from key_service.config import Settings

_SENSITIVE = (
    "token", "passphrase", "passkey", "secret", "master_key", "file_key",
    "grant", "signature", "plaintext", "private",
)
_DROP_REQUEST_KEYS = ("headers", "cookies", "data", "query_string")


def _redact(obj: Any) -> None:
    if isinstance(obj, dict):
        for key in list(obj):
            if any(s in key.lower() for s in _SENSITIVE):
                obj[key] = "[redacted]"
            else:
                _redact(obj[key])
    elif isinstance(obj, list):
        for item in obj:
            _redact(item)


def scrub_event(event: dict[str, Any], hint: dict[str, Any]) -> dict[str, Any]:
    """Sentry `before_send`: drop request headers/cookies/bodies wholesale, then
    recursively redact any sensitive-looking key ANYWHERE in the event — including
    exception traceback frame `vars` and breadcrumbs, not just `extra`/`contexts`.
    Frame-local capture is also disabled at init (`include_local_variables=False`);
    this whole-event redaction is the backstop (07_Security/Logging_Scrubbing.md)."""
    req = event.get("request")
    if isinstance(req, dict):
        for key in _DROP_REQUEST_KEYS:
            req.pop(key, None)
    _redact(event)
    return event


def init_sentry(settings: Settings) -> bool:
    """Initialize Sentry iff a DSN is configured. Returns True when enabled. PII is
    OFF and request bodies are NEVER captured; `scrub_event` is the backstop."""
    if not settings.sentry_dsn:
        return False
    sentry_sdk.init(
        dsn=settings.sentry_dsn,
        environment=settings.environment,
        send_default_pii=False,
        include_local_variables=False,
        max_request_body_size="never",
        before_send=scrub_event,  # type: ignore[arg-type]
    )
    return True


def alarm(message: str, **extra: object) -> None:
    """Send a scrubbed alarm event to Sentry. A no-op when Sentry is not initialized.
    `extra` still passes through `scrub_event`; pass only non-secret values."""
    with sentry_sdk.new_scope() as scope:
        for key, value in extra.items():
            scope.set_extra(key, value)
        sentry_sdk.capture_message(message, level="error")
