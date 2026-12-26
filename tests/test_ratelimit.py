# -*- coding: utf-8 -*-
"""HTTP / UDP 速率限制器测试，含 P0-2 LRU 淘汰顺序回归。"""
import time

from http_api import HttpRateLimiter
from udp import UdpRateLimiter


def _http_rl(burst=1, rps=0.0, max_entries=10, enabled=True):
    rl = HttpRateLimiter()
    rl._enabled = enabled
    rl._burst = float(burst)
    rl._rps = rps
    rl._max_entries = max_entries
    return rl


def test_http_disabled():
    assert _http_rl(enabled=False).check("ip") is True


def test_http_burst_exhausts():
    rl = _http_rl(burst=1, rps=0.0)
    assert rl.check("ip") is True
    assert rl.check("ip") is False


def test_http_refill():
    rl = _http_rl(burst=1, rps=1000.0)
    assert rl.check("ip") is True
    time.sleep(0.002)
    assert rl.check("ip") is True


def test_http_lru_no_overshoot():
    """P0-2 回归：淘汰在插入之后执行，表长永不超过 max_entries。"""
    rl = _http_rl(burst=1, rps=0.0, max_entries=1)
    assert rl.check("a") is True
    assert rl.check("b") is True
    assert len(rl._table) == 1
    assert "b" in rl._table  # 最新 key 保留，最旧的 a 被淘汰


def _udp_rl(burst=5, pps=0.0, cps=100.0, max_entries=10, max_pending=5, enabled=True):
    rl = UdpRateLimiter()
    rl._enabled = enabled
    rl._burst = float(burst)
    rl._packet_per_sec = pps
    rl._connect_per_sec = cps
    rl._max_entries = max_entries
    rl._max_pending = max_pending
    return rl


def test_udp_disabled():
    assert _udp_rl(enabled=False).check("k") is True


def test_udp_packet_burst():
    rl = _udp_rl(burst=2, pps=0.0)
    assert rl.check("k") is True
    assert rl.check("k") is True
    assert rl.check("k") is False


def test_udp_pending_tracking():
    rl = _udp_rl(burst=10, pps=0.0, max_pending=1)
    assert rl.check("k", track_pending=True) is True
    assert rl.check("k", track_pending=True) is False
    rl.release_pending("k")
    assert rl.check("k", track_pending=True) is True


def test_udp_cleanup_stale():
    rl = _udp_rl(burst=10, pps=0.0)
    rl.check("k")
    now = time.monotonic()
    removed = rl.cleanup_stale(now + 1000.0, 10.0)
    assert removed == 1
    assert "k" not in rl._table
