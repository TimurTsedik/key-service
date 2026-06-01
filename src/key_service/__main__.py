from __future__ import annotations

import sys
import threading

import uvicorn

from key_service.admin.control import serve_control_socket
from key_service.api.app import create_app, verify_runtime
from key_service.config import Settings
from key_service.observability import init_sentry


def main() -> None:
    """Combined entrypoint: AES-GCM-SIV check, control socket, and uvicorn API,
    all sharing one app.state so socket-driven unlock affects served requests."""
    settings = Settings()
    app = create_app(settings)

    try:
        verify_runtime(settings)
    except RuntimeError as exc:
        print(f"fatal: {exc}", file=sys.stderr)
        raise SystemExit(1) from exc

    if init_sentry(settings):
        print("sentry: enabled", file=sys.stderr)

    stop_event = threading.Event()
    socket_thread = threading.Thread(
        target=serve_control_socket,
        args=(app.state, settings.control_socket, stop_event),
        name="control-socket",
        daemon=True,
    )
    socket_thread.start()
    try:
        uvicorn.run(app, host=settings.bind_host, port=settings.bind_port)
    finally:
        stop_event.set()
        socket_thread.join(timeout=5)


if __name__ == "__main__":
    main()
