from key_service.ratelimit import RateLimitBucket


def test_allows_up_to_limit_then_denies():
    b = RateLimitBucket(limit=2, window_seconds=60)
    assert b.check_and_hit("k", now=1000) is True   # 1
    assert b.check_and_hit("k", now=1000) is True   # 2
    assert b.check_and_hit("k", now=1000) is False  # 3 -> over


def test_separate_keys_have_separate_counts():
    b = RateLimitBucket(limit=1, window_seconds=60)
    assert b.check_and_hit("a", now=1000) is True
    assert b.check_and_hit("b", now=1000) is True   # different key, own count
    assert b.check_and_hit("a", now=1000) is False


def test_window_resets_after_window_elapses():
    b = RateLimitBucket(limit=1, window_seconds=60)
    assert b.check_and_hit("k", now=1000) is True
    assert b.check_and_hit("k", now=1059) is False  # same window
    assert b.check_and_hit("k", now=1060) is True   # new window (>= window elapsed)


def test_prune_drops_stale_windows():
    b = RateLimitBucket(limit=5, window_seconds=60)
    b.check_and_hit("old", now=1000)
    b.check_and_hit("fresh", now=1050)
    b.prune(now=1061)            # 'old' window (start 1000) is stale; 'fresh' (1050) not
    # after pruning 'old', a fresh hit starts a new window -> True
    assert b.check_and_hit("old", now=1061) is True
