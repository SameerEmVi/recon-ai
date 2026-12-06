"""Per-host heavy-tool serialization in the shared RateLimiter.

The flood-prone external tools (ffuf/nuclei/katana) pace themselves INSIDE their
subprocess, so per-bucket spacing can't throttle their request stream. Instead
the limiter caps how many may run against ONE host at once via a
"heavy:<host>:<tool>" guard bucket. Default 1 ⇒ they take turns, so N heavy
tools on a host no longer sum to N× the scan rate on a fragile origin.
"""

from __future__ import annotations

import asyncio

from ratelimit import NOOP, RateLimiter


async def _runner(limiter, bucket, state):
    async with limiter.guard(bucket):
        state["cur"] += 1
        state["peak"] = max(state["peak"], state["cur"])
        await asyncio.sleep(0.05)
        state["cur"] -= 1


async def test_heavy_tools_serialized_on_same_host():
    lim = RateLimiter(heavy_per_host_concurrency=1)
    state = {"cur": 0, "peak": 0}
    await asyncio.gather(
        _runner(lim, "heavy:hostA:ffuf", state),
        _runner(lim, "heavy:hostA:nuclei", state),
        _runner(lim, "heavy:hostA:katana", state),
    )
    assert state["peak"] == 1   # exactly one heavy tool per host at a time


async def test_heavy_tools_parallel_across_hosts():
    lim = RateLimiter(heavy_per_host_concurrency=1)
    state = {"cur": 0, "peak": 0}
    await asyncio.gather(
        _runner(lim, "heavy:hostA:ffuf", state),
        _runner(lim, "heavy:hostB:ffuf", state),
    )
    assert state["peak"] == 2   # different hosts are independent


async def test_configured_cap_of_two():
    lim = RateLimiter(heavy_per_host_concurrency=2)
    state = {"cur": 0, "peak": 0}
    await asyncio.gather(
        _runner(lim, "heavy:hostA:ffuf", state),
        _runner(lim, "heavy:hostA:nuclei", state),
        _runner(lim, "heavy:hostA:katana", state),
    )
    assert state["peak"] == 2   # at most two at once, third waits


async def test_noop_never_serializes():
    state = {"cur": 0, "peak": 0}
    await asyncio.gather(
        _runner(NOOP, "heavy:hostA:ffuf", state),
        _runner(NOOP, "heavy:hostA:nuclei", state),
    )
    assert state["peak"] == 2   # the frozen NOOP limiter must never throttle


async def test_non_heavy_buckets_unaffected():
    # A default limiter (no heavy cap) treats heavy buckets like any other.
    lim = RateLimiter()
    state = {"cur": 0, "peak": 0}
    await asyncio.gather(
        _runner(lim, "heavy:hostA:ffuf", state),
        _runner(lim, "heavy:hostA:nuclei", state),
    )
    assert state["peak"] == 2   # off by default ⇒ no serialization
