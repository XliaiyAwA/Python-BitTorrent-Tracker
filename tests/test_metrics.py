# -*- coding: utf-8 -*-
"""MetricsCollector 计数、快照持久化字段、render 命名测试。"""
import pytest

from metrics import MetricsCollector
from utils import json_loads


def test_counters_and_render():
    m = MetricsCollector()
    m.set_torrents(5)
    m.set_peers(12)
    m.set_udp_connections(3)
    m.inc_announce("http")
    m.inc_announce("http")
    m.inc_announce("udp", failed=True)
    m.inc_scrape("http")
    m.inc_rate_limit()
    m.inc_udp_connect()
    m.inc_udp_error()
    m.observe_duration("http_announce", 0.5)
    m.observe_db_flush(0.01, 7)

    text = m.render()
    # 去 _total 后缀的 gauge（P3-12 修复）
    assert "tracker_torrents 5" in text
    assert "tracker_peers 12" in text
    assert "tracker_udp_connections 3" in text
    assert "tracker_torrents_total" not in text
    assert 'tracker_announce_requests_total{protocol="http"} 2' in text
    assert 'tracker_announce_failures_total{protocol="udp"} 1' in text
    assert "tracker_udp_connect_requests_total 1" in text
    assert "tracker_udp_errors_total 1" in text
    assert "tracker_db_flush_total 1" in text
    assert 'tracker_request_duration_seconds_sum{endpoint="http_announce"} 0.5' in text


def test_snapshot_roundtrip():
    m1 = MetricsCollector()
    m1.inc_announce("http")
    m1.inc_udp_connect()
    m1.inc_udp_error()
    m1.observe_db_flush(0.2, 3, error=True)
    raw = m1.snapshot_json()
    data = json_loads(raw)
    # 新增持久化字段（P3-13 修复）
    assert data["udp_connect_total"] == 1
    assert data["udp_errors"] == 1
    assert data["db_flush_total"] == 1
    assert data["db_flush_errors"] == 1
    assert data["db_flush_seconds"] == pytest.approx(0.2)

    m2 = MetricsCollector()
    m2.load_snapshot_json(raw)
    assert m2._udp_connect_total == 1
    assert m2._udp_errors == 1
    assert m2._db_flush_total == 1
    assert m2._db_flush_errors == 1
    assert m2._announce_total["http"] == 1
