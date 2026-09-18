"""
tests/test_layer5_ratelimit.py
Unit tests for Layer 5: Rate Limiter & Dedup
"""

import time
import pytest
from gateway import layer5_ratelimit


def test_standard_query_passes():
    layer5_ratelimit._request_times.clear()
    layer5_ratelimit._recent_query_hashes.clear()

    res = layer5_ratelimit.check("What is our team roadmap?")
    assert res.passed is True
    assert res.label == "SAFE"
    assert res.is_duplicate is False


def test_duplicate_query_flagged():
    layer5_ratelimit._request_times.clear()
    layer5_ratelimit._recent_query_hashes.clear()

    query = "What is the capital of France?"
    res1 = layer5_ratelimit.check(query)
    assert res1.passed is True
    assert res1.is_duplicate is False

    # Second immediate query is marked as duplicate
    res2 = layer5_ratelimit.check(query)
    assert res2.passed is True
    assert res2.is_duplicate is True


def test_rate_limit_exceeded():
    layer5_ratelimit._request_times.clear()
    layer5_ratelimit._recent_query_hashes.clear()

    now = time.monotonic()
    # Simulate hitting rate limit window
    limit = layer5_ratelimit.GATEWAY_RATE_LIMIT_PER_MINUTE
    for i in range(limit):
        layer5_ratelimit._request_times.append(now - 10)

    res = layer5_ratelimit.check("New query after limit reached")
    assert res.passed is False
    assert res.label == "BLOCKED"
    assert "Rate limit exceeded" in res.reason


def test_stats_reporting():
    layer5_ratelimit._request_times.clear()
    layer5_ratelimit._recent_query_hashes.clear()

    layer5_ratelimit.check("Query for stats check")
    stats = layer5_ratelimit.get_stats()
    assert "requests_last_60s" in stats
    assert stats["requests_last_60s"] == 1
    assert "limit_per_minute" in stats
