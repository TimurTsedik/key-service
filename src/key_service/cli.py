from __future__ import annotations

import typer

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


if __name__ == "__main__":
    cli()
