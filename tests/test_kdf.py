from key_service.crypto_core.kdf import derive_kek, DEFAULT_KDF_PARAMS


def test_kek_is_32_bytes():
    salt = b"\x01" * 16
    kek = derive_kek("correct horse battery staple", salt, DEFAULT_KDF_PARAMS)
    assert isinstance(kek, bytes) and len(kek) == 32


def test_kek_is_deterministic():
    salt = b"\x02" * 16
    a = derive_kek("pw", salt, DEFAULT_KDF_PARAMS)
    b = derive_kek("pw", salt, DEFAULT_KDF_PARAMS)
    assert a == b


def test_kek_differs_with_salt_and_password():
    p = DEFAULT_KDF_PARAMS
    assert derive_kek("pw", b"\x01" * 16, p) != derive_kek("pw", b"\x03" * 16, p)
    assert derive_kek("pw", b"\x01" * 16, p) != derive_kek("other", b"\x01" * 16, p)
