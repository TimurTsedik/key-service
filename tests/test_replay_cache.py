from key_service.grants.replay import ReplayCache


def test_unseen_then_claim_then_seen():
    cache = ReplayCache()
    assert cache.seen("jti-1") is False
    assert cache.claim("jti-1", exp=1000) is True
    assert cache.seen("jti-1") is True


def test_second_claim_of_same_jti_is_rejected():
    cache = ReplayCache()
    assert cache.claim("jti-1", exp=1000) is True
    assert cache.claim("jti-1", exp=1000) is False


def test_prune_drops_expired_jtis():
    cache = ReplayCache()
    cache.claim("old", exp=100)
    cache.claim("fresh", exp=5000)
    cache.prune(now=1000)
    assert cache.seen("old") is False
    assert cache.seen("fresh") is True


def test_pruned_jti_can_be_claimed_again():
    # After expiry the jti is gone; a *new* grant could reuse the id. Acceptable:
    # the validity-window check rejects the expired grant before replay anyway.
    cache = ReplayCache()
    cache.claim("j", exp=100)
    cache.prune(now=1000)
    assert cache.claim("j", exp=5000) is True
