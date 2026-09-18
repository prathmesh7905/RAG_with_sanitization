"""
gateway/layer5_ratelimit.py
Layer 5 — Rate Limiter & Dedup

Tracks:
  • Request rate per session (rolling 60-second window)
  • Identical query deduplication (SHA-256 of normalised text)
  • Burst detection (> N requests in < 5 seconds)
"""

import hashlib
import logging
import time
from collections import deque
from dataclasses import dataclass
from typing import Literal

from config import GATEWAY_RATE_LIMIT_PER_MINUTE

log = logging.getLogger(__name__)

# ── Result type ───────────────────────────────────────────────────────────────

@dataclass
class L5Result:
    passed: bool
    label: Literal["SAFE", "BLOCKED"]
    reason: str
    is_duplicate: bool = False


# ── State (per-process, in-memory) ───────────────────────────────────────────

_WINDOW_SECONDS = 60
_BURST_WINDOW   = 5      # seconds
_BURST_LIMIT    = 8      # max requests in burst window

_request_times: deque[float] = deque()
_recent_query_hashes: dict[str, float] = {}   # hash → timestamp
_DEDUP_WINDOW = 10   # seconds — same query within 10 s = duplicate


def _query_hash(text: str) -> str:
    """Normalise and hash a query for dedup."""
    normalised = " ".join(text.lower().split())
    return hashlib.sha256(normalised.encode()).hexdigest()


def _cleanup_old_times(now: float) -> None:
    """Remove timestamps outside the rolling window."""
    while _request_times and (now - _request_times[0]) > _WINDOW_SECONDS:
        _request_times.popleft()


def _cleanup_dedup(now: float) -> None:
    expired = [h for h, t in _recent_query_hashes.items() if now - t > _DEDUP_WINDOW]
    for h in expired:
        del _recent_query_hashes[h]


# ── Main check entry point ────────────────────────────────────────────────────

def check(text: str) -> L5Result:
    """
    Check rate limit and deduplication for the incoming `text`.
    Mutates internal state on pass.
    """
    now = time.monotonic()

    # 1. Rate limit (rolling window)
    _cleanup_old_times(now)
    if len(_request_times) >= GATEWAY_RATE_LIMIT_PER_MINUTE:
        return L5Result(
            passed=False, label="BLOCKED",
            reason=f"Rate limit exceeded: >{GATEWAY_RATE_LIMIT_PER_MINUTE} requests/60 s",
        )

    # 2. Burst detection
    recent_burst = [t for t in _request_times if now - t <= _BURST_WINDOW]
    if len(recent_burst) >= _BURST_LIMIT:
        return L5Result(
            passed=False, label="BLOCKED",
            reason=f"Burst limit: >{_BURST_LIMIT} requests in {_BURST_WINDOW} s",
        )

    # 3. Deduplication
    _cleanup_dedup(now)
    qhash = _query_hash(text)
    is_dup = qhash in _recent_query_hashes

    # Record this request
    _request_times.append(now)
    _recent_query_hashes[qhash] = now

    if is_dup:
        log.info("L5: duplicate query detected (hash=%s)", qhash[:12])

    return L5Result(
        passed=True, label="SAFE",
        reason="Rate limit OK" + (" (duplicate detected)" if is_dup else ""),
        is_duplicate=is_dup,
    )


def get_stats() -> dict:
    """Return current rate-limit stats (for dashboard)."""
    now = time.monotonic()
    _cleanup_old_times(now)
    return {
        "requests_last_60s": len(_request_times),
        "limit_per_minute": GATEWAY_RATE_LIMIT_PER_MINUTE,
        "active_dedup_entries": len(_recent_query_hashes),
    }
