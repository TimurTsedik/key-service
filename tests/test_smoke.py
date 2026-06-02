import key_service


def test_version_present():
    assert key_service.__version__ == "0.1.3"
