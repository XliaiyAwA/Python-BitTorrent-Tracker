# -*- coding: utf-8 -*-
"""SQLiteStore 测试：落库、墓碑合并、统计查询（只读连接）。"""
import asyncio
import time

from models import Peer
from storage import SQLiteStore


def _peer(pid, ip="1.2.3.4", port=6881, uploaded=0, downloaded=0, left=0):
    return Peer(
        peer_id=pid, ip=ip, port=port, last_seen=time.time(),
        uploaded=uploaded, downloaded=downloaded, left=left,
    )


def test_schema_created(tmp_path):
    store = SQLiteStore(str(tmp_path / "s.db"))
    store.open_and_init_sync()
    conn = store._ensure_conn()
    tables = {r[0] for r in conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table'")}
    assert {"torrents", "peers", "stats_history", "meta"} <= tables


def test_flush_peer_persists(tmp_path):
    store = SQLiteStore(str(tmp_path / "s.db"))
    store.open_and_init_sync()
    ih = b"a" * 20
    store.queue_peer(ih, _peer(b"1" * 20))
    store.queue_torrent(ih, 1, 0, 0)
    asyncio.run(store.flush_now())
    torrent_rows, peer_rows = store.load_all_sync(0.0)
    assert len(peer_rows) == 1
    assert peer_rows[0][0] == ih
    assert peer_rows[0][2] == "1.2.3.4"
    assert len(torrent_rows) == 1
    assert torrent_rows[0][0] == ih


def test_queue_discards_delete_tombstone(tmp_path):
    """同 key 删除墓碑 + 重建写入时，重建优先（不整体删除）。"""
    store = SQLiteStore(str(tmp_path / "s.db"))
    store.open_and_init_sync()
    ih = b"a" * 20
    store.queue_del_torrent(ih)
    assert ih in store._pend_del_torrents
    store.queue_torrent(ih, 2, 3, 5)
    assert ih not in store._pend_del_torrents
    asyncio.run(store.flush_now())
    rows = store.query_all_stats_sync(0.0)
    assert len(rows) == 1
    assert rows[0][0] == ih
    assert rows[0][5] == 2  # seeders
    assert rows[0][6] == 3  # leechers
    assert rows[0][4] == 5  # completed


def test_queue_del_torrent_deletes(tmp_path):
    store = SQLiteStore(str(tmp_path / "s.db"))
    store.open_and_init_sync()
    ih = b"a" * 20
    store.queue_torrent(ih, 1, 1, 0)
    store.queue_peer(ih, _peer(b"1" * 20))
    asyncio.run(store.flush_now())
    store.queue_del_torrent(ih)
    asyncio.run(store.flush_now())
    torrent_rows, peer_rows = store.load_all_sync(0.0)
    assert len(torrent_rows) == 0
    assert len(peer_rows) == 0


def test_query_all_stats_aggregates(tmp_path):
    store = SQLiteStore(str(tmp_path / "s.db"))
    store.open_and_init_sync()
    ih = b"a" * 20
    store.queue_torrent(ih, 1, 1, 2)
    store.queue_peer(ih, _peer(b"1" * 20))
    store.queue_peer(ih, _peer(b"2" * 20, ip="1.2.3.5", port=6882,
                               uploaded=100, downloaded=50, left=0))
    asyncio.run(store.flush_now())
    rows = store.query_all_stats_sync(0.0)
    assert len(rows) == 1
    r = rows[0]
    # (info_hash, name, size, creation_date, completed, seeders, leechers, uploaded_sum, downloaded_sum, peer_count)
    assert r[0] == ih
    assert r[4] == 2    # completed
    assert r[5] == 1    # seeders
    assert r[6] == 1    # leechers
    assert r[7] == 100  # uploaded 合计
    assert r[8] == 50   # downloaded 合计
    assert r[9] == 2    # peer 数


def test_load_meta(tmp_path):
    store = SQLiteStore(str(tmp_path / "s.db"))
    store.open_and_init_sync()
    asyncio.run(store.flush_now(metrics_snapshot=b'{"a":1}'))
    meta = store.load_meta_sync()
    assert meta["metrics"] == '{"a":1}'
