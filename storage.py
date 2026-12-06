# -*- coding: utf-8 -*-
"""SQLite 持久层：批量落库（write-behind）+ 启动加载 + 统计查询。"""

import asyncio
import logging
import sqlite3
import threading
import time

from config import MAX_TRANSFER_VALUE
from models import Peer, TorrentInfo

logger = logging.getLogger("tracker")


# ---------------------------------------------------------------------------
# SQL 语句
# ---------------------------------------------------------------------------
_PEER_UPSERT_SQL = """
INSERT INTO peers (info_hash, peer_id, ip, port, last_seen, uploaded, downloaded, left)
VALUES (?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(info_hash, peer_id) DO UPDATE SET
    ip = excluded.ip,
    port = excluded.port,
    last_seen = excluded.last_seen,
    uploaded = excluded.uploaded,
    downloaded = excluded.downloaded,
    left = excluded.left
"""

_TORRENT_COUNTER_SQL = """
INSERT INTO torrents (info_hash, seeders, leechers, completed, updated_at)
VALUES (?, ?, ?, ?, ?)
ON CONFLICT(info_hash) DO UPDATE SET
    seeders = excluded.seeders,
    leechers = excluded.leechers,
    completed = excluded.completed,
    updated_at = excluded.updated_at
"""

_TORRENT_META_SQL = """
INSERT INTO torrents (info_hash, name, size, piece_length, creation_date, comment, created_by, updated_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(info_hash) DO UPDATE SET
    name = excluded.name,
    size = excluded.size,
    piece_length = excluded.piece_length,
    creation_date = excluded.creation_date,
    comment = excluded.comment,
    created_by = excluded.created_by,
    updated_at = excluded.updated_at
"""

_ALL_STATS_SQL = """
SELECT t.info_hash, t.name, t.size, t.creation_date, t.completed, t.seeders, t.leechers,
       COALESCE(SUM(CASE WHEN p.last_seen > ? THEN p.uploaded ELSE 0 END), 0),
       COALESCE(SUM(CASE WHEN p.last_seen > ? THEN p.downloaded ELSE 0 END), 0),
       COUNT(CASE WHEN p.last_seen > ? THEN 1 END)
FROM torrents t
LEFT JOIN peers p ON p.info_hash = t.info_hash
GROUP BY t.info_hash
"""


def _chunked(rows: list, size: int):
    """把行列表切成不超过 size 的块，控制单条 executemany 的内存峰值。"""
    for i in range(0, len(rows), size):
        yield rows[i : i + size]


class SQLiteStore:
    """SQLite 持久层：批量落库（write-behind）+ 启动加载 + 统计查询。"""

    _SCHEMA = (
        """
        CREATE TABLE IF NOT EXISTS torrents (
            info_hash BLOB PRIMARY KEY,
            name TEXT NOT NULL DEFAULT '',
            size INTEGER NOT NULL DEFAULT 0,
            piece_length INTEGER NOT NULL DEFAULT 0,
            creation_date REAL NOT NULL DEFAULT 0,
            comment TEXT,
            created_by TEXT,
            completed INTEGER NOT NULL DEFAULT 0,
            seeders INTEGER NOT NULL DEFAULT 0,
            leechers INTEGER NOT NULL DEFAULT 0,
            updated_at REAL NOT NULL DEFAULT 0
        )
        """,
        """
        CREATE TABLE IF NOT EXISTS peers (
            info_hash BLOB NOT NULL,
            peer_id BLOB NOT NULL,
            ip TEXT NOT NULL,
            port INTEGER NOT NULL,
            last_seen REAL NOT NULL,
            uploaded INTEGER NOT NULL DEFAULT 0,
            downloaded INTEGER NOT NULL DEFAULT 0,
            left INTEGER NOT NULL DEFAULT 0,
            PRIMARY KEY (info_hash, peer_id)
        )
        """,
        "CREATE INDEX IF NOT EXISTS idx_peers_last_seen ON peers (last_seen)",
        """
        CREATE TABLE IF NOT EXISTS stats_history (
            ts REAL NOT NULL,
            info_hash BLOB NOT NULL,
            seeders INTEGER NOT NULL,
            leechers INTEGER NOT NULL
        )
        """,
        "CREATE INDEX IF NOT EXISTS idx_stats_history_ts ON stats_history (ts)",
        "CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT)",
    )

    def __init__(self, db_path: str) -> None:
        self.db_path = db_path
        self._conn: sqlite3.Connection | None = None
        self._read_conn: sqlite3.Connection | None = None
        # 串行化所有 sqlite3 调用（连接以 check_same_thread=False 创建，
        # 实际只在本锁保护下被 to_thread 工作线程依次使用）
        self._write_lock = threading.Lock()
        # 串行化只读统计连接（独立于写连接，避免 /stats 占用写锁）
        self._read_lock = threading.Lock()
        # 串行化 flush 流程，保证批次按产生顺序落库
        self._flush_seq_lock = asyncio.Lock()
        # pending 结构仅在事件循环线程内访问/修改
        # (info_hash, peer_id) -> Peer（upsert）或 None（删除墓碑）
        self._pend_peers: dict[tuple[bytes, bytes], Peer | None] = {}
        # info_hash -> (seeders, leechers, completed) 绝对值快照
        self._pend_torrents: dict[bytes, tuple[int, int, int]] = {}
        # info_hash -> 元数据快照（立即取值为元组，避免后续原地修改与写线程竞争）
        self._pend_meta: dict[
            bytes, tuple[str, int, int, float, str | None, str | None]
        ] = {}
        self._pend_del_torrents: set[bytes] = set()
        self._dirty = False

    # -- 事件循环侧：变更入队（同 key 后写覆盖，天然合并高频更新） -----------

    def queue_peer(self, info_hash: bytes, peer: Peer) -> None:
        self._pend_del_torrents.discard(info_hash)
        self._pend_peers[(info_hash, peer.peer_id)] = peer
        self._dirty = True

    def queue_del_peer(self, info_hash: bytes, peer_id: bytes) -> None:
        self._pend_peers[(info_hash, peer_id)] = None
        self._dirty = True

    def queue_torrent(self, info_hash: bytes, seeders: int, leechers: int, completed: int) -> None:
        self._pend_del_torrents.discard(info_hash)
        self._pend_torrents[info_hash] = (seeders, leechers, completed)
        self._dirty = True

    def queue_meta(self, info: TorrentInfo) -> None:
        self._pend_del_torrents.discard(info.info_hash)
        self._pend_meta[info.info_hash] = (
            info.name,
            info.size,
            info.piece_length,
            info.creation_date,
            info.comment,
            info.created_by,
        )
        self._dirty = True

    def queue_del_torrent(self, info_hash: bytes) -> None:
        self._pend_del_torrents.add(info_hash)
        self._pend_torrents.pop(info_hash, None)
        self._pend_meta.pop(info_hash, None)
        self._dirty = True

    def pending_count(self) -> int:
        return (
            len(self._pend_peers)
            + len(self._pend_torrents)
            + len(self._pend_meta)
            + len(self._pend_del_torrents)
        )

    # -- flush 流程 -----------------------------------------------------------

    async def flush_now(self, metrics_snapshot: bytes | None = None) -> int:
        """收集 pending 批次并在线程内单事务写入。返回落库变更数。"""
        async with self._flush_seq_lock:
            batch = self._take_batch()
            if batch is None and metrics_snapshot is None:
                return 0
            try:
                return await asyncio.to_thread(
                    self._flush_batch_sync, batch, metrics_snapshot
                )
            except Exception:
                # 批次已取走但写入失败：合并回 pending 等待下次重试
                self._merge_back(batch)
                raise

    def _take_batch(self):
        if not self._dirty:
            return None
        batch = (
            self._pend_peers,
            self._pend_torrents,
            self._pend_meta,
            self._pend_del_torrents,
        )
        self._pend_peers = {}
        self._pend_torrents = {}
        self._pend_meta = {}
        self._pend_del_torrents = set()
        self._dirty = False
        return batch

    def _merge_back(self, batch) -> None:
        """落库失败时把批次放回 pending；期间新产生的变更（更新）优先保留。"""
        if batch is None:
            return
        pend_peers, pend_torrents, pend_meta, pend_del = batch
        for k, v in pend_peers.items():
            self._pend_peers.setdefault(k, v)
        for k, v in pend_torrents.items():
            self._pend_torrents.setdefault(k, v)
        for k, v in pend_meta.items():
            self._pend_meta.setdefault(k, v)
        for k in pend_del:
            # 若期间该种子又有新写入，则以新状态为准，不再整体删除
            if k not in self._pend_torrents and k not in self._pend_meta:
                self._pend_del_torrents.add(k)
        self._dirty = True

    def _ensure_conn(self) -> sqlite3.Connection:
        if self._conn is not None:
            return self._conn
        conn = sqlite3.connect(
            self.db_path, isolation_level=None, check_same_thread=False, timeout=5.0
        )
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=NORMAL")
        conn.execute("PRAGMA busy_timeout=5000")
        conn.execute("PRAGMA temp_store=MEMORY")
        conn.execute("PRAGMA cache_size=-16000")
        try:
            conn.execute("PRAGMA mmap_size=134217728")
        except sqlite3.Error:
            pass
        for stmt in self._SCHEMA:
            conn.execute(stmt)
        mode = conn.execute("PRAGMA journal_mode").fetchone()
        if mode and str(mode[0]).lower() != "wal":
            logger.warning(
                "SQLite journal_mode=%s（非 WAL，并发读性能受限；请确认数据库在本地磁盘）",
                mode[0],
            )
        self._conn = conn
        return conn

    def _ensure_read_conn(self) -> sqlite3.Connection:
        if self._read_conn is not None:
            return self._read_conn
        conn = sqlite3.connect(
            self.db_path, isolation_level=None, check_same_thread=False, timeout=5.0
        )
        conn.execute("PRAGMA query_only=ON")
        conn.execute("PRAGMA busy_timeout=5000")
        self._read_conn = conn
        return conn

    def _flush_batch_sync(self, batch, metrics_snapshot: bytes | None) -> int:
        with self._write_lock:
            conn = self._ensure_conn()
            count = 0
            try:
                conn.execute("BEGIN")
                if batch is not None:
                    pend_peers, pend_torrents, pend_meta, pend_del = batch
                    now = time.time()
                    if pend_peers:
                        upserts: list[tuple] = []
                        deletes: list[tuple] = []
                        for (ih, pid), p in pend_peers.items():
                            if p is None:
                                deletes.append((ih, pid))
                            else:
                                # 防御性钳制：确保任何来源的 Peer 值都不超过
                                # SQLite INTEGER 上界，避免单条毒数据阻塞整批落库
                                upserts.append(
                                    (ih, pid, p.ip, p.port, p.last_seen,
                                     max(0, min(p.uploaded, MAX_TRANSFER_VALUE)),
                                     max(0, min(p.downloaded, MAX_TRANSFER_VALUE)),
                                     max(0, min(p.left, MAX_TRANSFER_VALUE)))
                                )
                        for chunk in _chunked(upserts, 10_000):
                            conn.executemany(_PEER_UPSERT_SQL, chunk)
                        for chunk in _chunked(deletes, 10_000):
                            conn.executemany(
                                "DELETE FROM peers WHERE info_hash=? AND peer_id=?",
                                chunk,
                            )
                        count += len(pend_peers)
                    if pend_torrents:
                        rows = [
                            (ih, s, l, c, now)
                            for ih, (s, l, c) in pend_torrents.items()
                        ]
                        for chunk in _chunked(rows, 10_000):
                            conn.executemany(_TORRENT_COUNTER_SQL, chunk)
                        count += len(rows)
                    if pend_meta:
                        rows = [
                            (ih, name, size, plen, cdate, comment, created_by, now)
                            for ih, (name, size, plen, cdate, comment, created_by)
                            in pend_meta.items()
                        ]
                        for chunk in _chunked(rows, 10_000):
                            conn.executemany(_TORRENT_META_SQL, chunk)
                        count += len(rows)
                    # 整体删除放在最后：同批次的墓碑/重建操作先落地，语义安全
                    if pend_del:
                        dels = [(ih,) for ih in pend_del]
                        conn.executemany("DELETE FROM peers WHERE info_hash=?", dels)
                        conn.executemany("DELETE FROM torrents WHERE info_hash=?", dels)
                        count += len(dels)
                if metrics_snapshot is not None:
                    conn.execute(
                        "INSERT INTO meta(key, value) VALUES('metrics', ?) "
                        "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                        (metrics_snapshot.decode("utf-8"),),
                    )
                conn.execute("COMMIT")
                return count
            except Exception:
                try:
                    conn.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
                raise

    # -- 启动加载 / 查询 / 维护 -----------------------------------------------

    def open_and_init_sync(self) -> None:
        with self._write_lock:
            self._ensure_conn()

    def load_meta_sync(self) -> dict[str, str]:
        with self._write_lock:
            conn = self._ensure_conn()
            return {k: v for k, v in conn.execute("SELECT key, value FROM meta")}

    def load_all_sync(self, cutoff: float) -> tuple[list, list]:
        """加载种子元数据与未过期 peer 行（原始行，由 Tracker 装配校验）。"""
        with self._write_lock:
            conn = self._ensure_conn()
            torrent_rows = conn.execute(
                "SELECT info_hash, name, size, piece_length, creation_date, "
                "comment, created_by, completed FROM torrents"
            ).fetchall()
            peer_rows = conn.execute(
                "SELECT info_hash, peer_id, ip, port, last_seen, uploaded, downloaded, left "
                "FROM peers WHERE last_seen > ? AND port BETWEEN 1 AND 65535",
                (cutoff,),
            ).fetchall()
        return torrent_rows, peer_rows

    def query_all_stats_sync(self, cutoff: float) -> list:
        with self._read_lock:
            conn = self._ensure_read_conn()
            return conn.execute(_ALL_STATS_SQL, (cutoff, cutoff, cutoff)).fetchall()

    def insert_stats_history_sync(
        self, rows: list[tuple[float, bytes, int, int]], cutoff: float
    ) -> None:
        if not rows:
            return
        with self._write_lock:
            conn = self._ensure_conn()
            try:
                conn.execute("BEGIN")
                for chunk in _chunked(rows, 10_000):
                    conn.executemany(
                        "INSERT INTO stats_history(ts, info_hash, seeders, leechers) "
                        "VALUES(?, ?, ?, ?)",
                        chunk,
                    )
                conn.execute("DELETE FROM stats_history WHERE ts < ?", (cutoff,))
                conn.execute("COMMIT")
            except Exception:
                try:
                    conn.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
                raise

    def checkpoint_sync(self) -> None:
        with self._write_lock:
            if self._conn is None:
                return
            try:
                self._conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            except sqlite3.Error as exc:
                logger.warning("WAL checkpoint 失败：%s", exc)
            try:
                self._conn.execute("PRAGMA optimize")
            except sqlite3.Error as exc:
                logger.debug("PRAGMA optimize 失败：%s", exc)

    def close_sync(self) -> None:
        with self._write_lock:
            if self._conn is not None:
                try:
                    self._conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
                except sqlite3.Error:
                    pass
                self._conn.close()
                self._conn = None
        with self._read_lock:
            if self._read_conn is not None:
                try:
                    self._read_conn.close()
                except sqlite3.Error:
                    pass
                self._read_conn = None
