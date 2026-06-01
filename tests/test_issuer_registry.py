import base64

from key_service.crypto_core import generate_keypair
from key_service.grants.registry import IssuerRegistry


def test_known_issuer_returns_public_key_bytes():
    _, pub = generate_keypair()
    reg = IssuerRegistry({"backend-1": base64.b64encode(pub).decode()})
    assert reg.public_key("backend-1") == pub


def test_unknown_issuer_returns_none():
    reg = IssuerRegistry({})
    assert reg.public_key("nope") is None


def test_empty_registry_is_valid():
    assert IssuerRegistry({}).public_key("x") is None
