from __future__ import annotations

import json as _json
import socket as _socket
from typing import cast

import typer

from key_service.crypto_core import InvalidPassphrase, rotate_master_key_file
from key_service.crypto_core.masterkey import create_master_key_file

cli = typer.Typer(help="key-service admin CLI")


@cli.callback()
def _root() -> None:
    """key-service admin CLI."""


@cli.command()
def init(
    master_key_file: str = typer.Option(..., help="Path to write the master-key file"),
    active_key_version: int = typer.Option(1, help="Initial active key version"),
) -> None:
    """Create a new encrypted master-key file. Prompts for the passphrase."""
    passphrase = typer.prompt("Unlock passphrase", hide_input=True,
                              confirmation_prompt=True)
    create_master_key_file(master_key_file, passphrase=passphrase,
                           active_key_version=active_key_version)
    typer.echo(f"Master-key file written to {master_key_file}")


def _send_control(socket_path: str, payload: dict[str, object]) -> dict[str, object]:
    c = _socket.socket(_socket.AF_UNIX, _socket.SOCK_STREAM)
    c.connect(socket_path)
    try:
        c.sendall((_json.dumps(payload) + "\n").encode("utf-8"))
        return cast("dict[str, object]", _json.loads(c.recv(65536).decode("utf-8")))
    finally:
        c.close()


@cli.command()
def unlock(control_socket: str = typer.Option(..., help="Path to the control socket")) -> None:
    """Unlock a running key-service over its private control socket."""
    passphrase = typer.prompt("Unlock passphrase", hide_input=True)
    resp = _send_control(control_socket, {"cmd": "unlock", "passphrase": passphrase})
    if not resp.get("ok"):
        typer.echo(f"unlock failed: {resp.get('reason')}")
        raise typer.Exit(code=1)
    typer.echo(f"lock_state: {resp['lock_state']}")


@cli.command()
def lock(control_socket: str = typer.Option(..., help="Path to the control socket")) -> None:
    """Gracefully lock a running key-service (drops the master key → locked)."""
    resp = _send_control(control_socket, {"cmd": "lock"})
    typer.echo(f"lock_state: {resp['lock_state']}")


@cli.command()
def rotate(
    master_key_file: str = typer.Option(..., help="Path to the master-key file"),
) -> None:
    """Rotate the master key offline: add a fresh active version, retain old ones.
    Re-unlock the running service afterwards to load the new keys. Rewrapping
    existing file keys to the new version is a separate, backend-driven migration."""
    passphrase = typer.prompt("Unlock passphrase", hide_input=True)
    try:
        new_version = rotate_master_key_file(master_key_file, passphrase=passphrase)
    except InvalidPassphrase:
        typer.echo("rotate failed: wrong passphrase")
        raise typer.Exit(code=1) from None
    typer.echo(f"rotated: active key version is now {new_version}")


@cli.command(name="emergency-lock")
def emergency_lock(control_socket: str = typer.Option(..., help="Path to the control socket")) -> None:
    """Emergency-lock immediately (drops the master key → emergency_locked)."""
    resp = _send_control(control_socket, {"cmd": "emergency-lock"})
    typer.echo(f"lock_state: {resp['lock_state']}")


@cli.command(name="canary-hash")
def canary_hash(
    user: str = typer.Option("", help="Canary user_id to hash"),
    document: str = typer.Option("", help="Canary document_id to hash"),
) -> None:
    """Print the keyed-hash digest of a canary id (ADR-0013), to paste into
    KEYSVC_CANARY_USER_HASHES / KEYSVC_CANARY_DOCUMENT_HASHES. Uses the same
    KEYSVC_CANARY_HMAC_KEY[_FILE] the service uses, so digests match."""
    from key_service.canary import canary_digest
    from key_service.config import Settings

    key = Settings().resolved_canary_hmac_key()
    if key is None:
        typer.echo("set KEYSVC_CANARY_HMAC_KEY or KEYSVC_CANARY_HMAC_KEY_FILE first")
        raise typer.Exit(code=1)
    if not user and not document:
        typer.echo("provide --user and/or --document")
        raise typer.Exit(code=1)
    if user:
        typer.echo(f"user     {user} -> {canary_digest(key, user)}")
    if document:
        typer.echo(f"document {document} -> {canary_digest(key, document)}")


if __name__ == "__main__":
    cli()
