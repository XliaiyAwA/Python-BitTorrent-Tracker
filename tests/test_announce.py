# -*- coding: utf-8 -*-
"""Tracker.announce / scrape / cleanup 核心逻辑测试。"""
import asyncio

import pytest

import core
from models import TorrentInfo


@pytest.fixture
def tracker(tmp_path, monkeypatch):
    monkeypatch.setattr(core, "DB_FILE", str(tmp_path / "t.db"))
    monkeypatch.setattr(core, "DATA_FILE", str(tmp_path / "state.json"))
    monkeypatch.setattr(core, "DB_FLUSH_BATCH", 10 ** 9)
    monkeypatch.setattr(core, "ALLOW_PRIVATE_IP", True)
    return core.Tracker()


def test_announce_and_scrape(tracker):
    async def run():
        ih = b"a" * 20
        pid1, pid2 = b"1" * 20, b"2" * 20
        s1, peers1, err1 = await tracker.announce(
            ih, pid1, "1.2.3.4", 6881, 0, 0, 100, "started")
        assert err1 is None
        assert s1 == {"complete": 0, "incomplete": 1, "downloaded": 0}
        assert peers1 == []

        s2, peers2, _ = await tracker.announce(
            ih, pid2, "2.3.4.5", 6882, 0, 0, 0, "started")
        assert s2 == {"complete": 1, "incomplete": 1, "downloaded": 0}
        assert [p.peer_id for p in peers2] == [pid1]

        res = await tracker.scrape([ih])
        assert res[ih] == {b"seeders": 1, b"completed": 0, b"leechers": 1}

    asyncio.run(run())


def test_announce_completed_increments(tracker):
    async def run():
        ih = b"a" * 20
        pid = b"1" * 20
        await tracker.announce(ih, pid, "1.2.3.4", 6881, 0, 0, 100, "started")
        s, _, _ = await tracker.announce(
            ih, pid, "1.2.3.4", 6881, 0, 0, 0, "completed")
        assert s["downloaded"] == 1
        assert s["complete"] == 1
        assert s["incomplete"] == 0

    asyncio.run(run())


def test_announce_stopped_removes(tracker):
    async def run():
        ih = b"a" * 20
        pid = b"1" * 20
        await tracker.announce(ih, pid, "1.2.3.4", 6881, 0, 0, 100, "started")
        s, peers, _ = await tracker.announce(
            ih, pid, "1.2.3.4", 6881, 0, 0, 100, "stopped")
        assert s == {"complete": 0, "incomplete": 0, "downloaded": 0}
        assert peers == []
        assert ih not in tracker.torrents

    asyncio.run(run())


def test_announce_transfer_clamp(tracker):
    async def run():
        ih = b"a" * 20
        pid = b"1" * 20
        await tracker.announce(ih, pid, "1.2.3.4", 6881, -5, -1, 10 ** 30, "started")
        p = tracker.torrents[ih][pid]
        assert p.uploaded == 0
        assert p.downloaded == 0
        assert p.left == core.MAX_TRANSFER_VALUE

    asyncio.run(run())


def test_announce_private_ip_filtered(tmp_path, monkeypatch):
    monkeypatch.setattr(core, "DB_FILE", str(tmp_path / "t.db"))
    monkeypatch.setattr(core, "DATA_FILE", str(tmp_path / "state.json"))
    monkeypatch.setattr(core, "DB_FLUSH_BATCH", 10 ** 9)
    monkeypatch.setattr(core, "ALLOW_PRIVATE_IP", False)
    t = core.Tracker()

    async def run():
        ih = b"a" * 20
        s, _, _ = await t.announce(ih, b"1" * 20, "127.0.0.1", 6881, 0, 0, 100, "started")
        assert s == {"complete": 0, "incomplete": 0, "downloaded": 0}
        assert ih in t.torrents and t.torrents[ih] == {}

    asyncio.run(run())


def test_max_peers_per_torrent(tmp_path, monkeypatch):
    monkeypatch.setattr(core, "DB_FILE", str(tmp_path / "t.db"))
    monkeypatch.setattr(core, "DATA_FILE", str(tmp_path / "state.json"))
    monkeypatch.setattr(core, "DB_FLUSH_BATCH", 10 ** 9)
    monkeypatch.setattr(core, "ALLOW_PRIVATE_IP", True)
    monkeypatch.setattr(core, "MAX_PEERS_PER_TORRENT", 2)
    t = core.Tracker()

    async def run():
        ih = b"a" * 20
        for i in range(3):
            await t.announce(
                ih, bytes([i + 1]) * 20, f"1.2.3.{i + 1}", 6881 + i, 0, 0, 100, "started")
        assert len(t.torrents[ih]) == 2

    asyncio.run(run())


def test_cold_eviction(tmp_path, monkeypatch):
    """P0-1 回归：无元数据且无 peer 的条目被淘汰；有元数据的豁免。"""
    monkeypatch.setattr(core, "DB_FILE", str(tmp_path / "t.db"))
    monkeypatch.setattr(core, "DATA_FILE", str(tmp_path / "state.json"))
    monkeypatch.setattr(core, "DB_FLUSH_BATCH", 10 ** 9)
    monkeypatch.setattr(core, "COLD_TORRENT_TIMEOUT", 0)
    monkeypatch.setattr(core, "MAX_COLD_TORRENTS", 10)
    t = core.Tracker()
    orphan = b"o" * 20
    with_meta = b"m" * 20
    t.torrent_info[orphan] = TorrentInfo(info_hash=orphan)
    t.completed_count[orphan] = 3
    t.torrent_info[with_meta] = TorrentInfo(info_hash=with_meta, name="ubuntu.iso")
    t.completed_count[with_meta] = 1

    asyncio.run(t.cleanup_once())

    assert orphan not in t.torrent_info
    assert orphan not in t.completed_count
    assert with_meta in t.torrent_info
    assert with_meta in t.completed_count
