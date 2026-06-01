from key_service.crypto_core import generate_keypair, sign_ed25519, verify_ed25519


def test_sign_then_verify_roundtrips():
    priv, pub = generate_keypair()
    msg = b"grant-payload-bytes"
    sig = sign_ed25519(priv, msg)
    assert verify_ed25519(pub, msg, sig) is True


def test_tampered_message_fails():
    priv, pub = generate_keypair()
    sig = sign_ed25519(priv, b"original")
    assert verify_ed25519(pub, b"tampered", sig) is False


def test_wrong_key_fails():
    priv1, _ = generate_keypair()
    _, pub2 = generate_keypair()
    sig = sign_ed25519(priv1, b"msg")
    assert verify_ed25519(pub2, b"msg", sig) is False


def test_garbage_signature_returns_false_not_raise():
    _, pub = generate_keypair()
    assert verify_ed25519(pub, b"msg", b"not-a-signature") is False


def test_garbage_public_key_returns_false_not_raise():
    sig = b"x" * 64
    assert verify_ed25519(b"not-a-32-byte-key", b"msg", sig) is False
