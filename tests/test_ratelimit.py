from key_service.ratelimit import RateLimitBucket, RateLimiter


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


def _limiter(**over):
    cfg = dict(window_seconds=60, global_limit=100, per_iss=100,
               per_user=100, per_document=100, per_purpose=100,
               emergency_threshold=100000)
    cfg.update(over)
    return RateLimiter(**cfg)


def test_limiter_allows_when_all_buckets_under_limit():
    rl = _limiter()
    assert rl.check(now=1000, iss="b", user_id="u", document_id="d", purpose="download") is True


def test_limiter_denies_when_one_bucket_exceeded():
    rl = _limiter(per_document=1)
    assert rl.check(now=1000, iss="b", user_id="u", document_id="d", purpose="download") is True
    assert rl.check(now=1000, iss="b", user_id="u", document_id="d", purpose="download") is False


def test_limiter_hits_every_bucket_even_when_one_fails():
    rl = _limiter(global_limit=1)
    assert rl.check(now=1000, iss="b", user_id="u", document_id="d1", purpose="p") is True
    assert rl.check(now=1000, iss="b", user_id="u", document_id="d2", purpose="p") is False
    assert rl.check(now=1000, iss="b", user_id="u", document_id="d3", purpose="p") is False


def test_limiter_global_uses_single_shared_key():
    rl = _limiter(global_limit=2)
    assert rl.check(now=1000, iss="a", user_id="u1", document_id="d1", purpose="p1") is True
    assert rl.check(now=1000, iss="b", user_id="u2", document_id="d2", purpose="p2") is True
    assert rl.check(now=1000, iss="c", user_id="u3", document_id="d3", purpose="p3") is False


def test_settings_expose_rate_limit_defaults():
    from key_service.config import Settings
    s = Settings()
    assert s.rate_limit_window_seconds == 60
    assert s.rate_limit_global >= 1
    assert s.rate_limit_per_document >= 1


def test_denied_request_still_increments_later_buckets_no_short_circuit():
    # Regression guard: check() must NOT short-circuit. Bucket order is
    # global, iss, user, document, purpose. With per_user=1 and per_document=1:
    rl = _limiter(per_user=1, per_document=1)
    # A: (u, d1) -> all fresh -> allowed; user 'u' and doc 'd1' now at 1
    assert rl.check(now=1000, iss="b", user_id="u", document_id="d1", purpose="p") is True
    # B: (u, d2) -> denied by per_user ('u' exhausted, checked before document).
    # If check() short-circuited it would NOT hit the 'd2' document bucket.
    assert rl.check(now=1000, iss="b", user_id="u", document_id="d2", purpose="p") is False
    # C: (u2 fresh, d2) -> only denied if 'd2' was ALREADY hit during B.
    # True here would mean B short-circuited (d2 never counted) -> regression.
    assert rl.check(now=1000, iss="b", user_id="u2", document_id="d2", purpose="p") is False


def test_all_six_rate_limit_defaults():
    from key_service.config import Settings
    s = Settings()
    assert s.rate_limit_window_seconds == 60
    assert s.rate_limit_global == 600
    assert s.rate_limit_per_iss == 600
    assert s.rate_limit_per_user == 120
    assert s.rate_limit_per_document == 60
    assert s.rate_limit_per_purpose == 600


def test_emergency_tripped_only_above_emergency_threshold():
    rl = _limiter(global_limit=1, emergency_threshold=3)
    assert rl.emergency_tripped(now=1000) is False  # 1
    assert rl.emergency_tripped(now=1000) is False  # 2
    assert rl.emergency_tripped(now=1000) is False  # 3
    assert rl.emergency_tripped(now=1000) is True   # 4 -> over emergency threshold
