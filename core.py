# -*- coding: utf-8 -*-
"""异步 Tracker 核心：announce/scrape 业务逻辑、内存状态、清理与落库调度。"""

import asyncio
import logging
import os
import sqlite3
import time
from collections import OrderedDict
from dataclasses import asdict
from typing import Any

from config import (
    ALLOW_PRIVATE_IP,
    CLEANUP_INTERVAL,
    COLD_TORRENT_TIMEOUT,
    DATA_FILE,
    DB_FILE,
    DB_FLUSH_BATCH,
    DB_FLUSH_INTERVAL,
    MAX_COLD_TORRENTS,
    MAX_PEERS_PER_TORRENT,
    MAX_TORRENTS,
    MAX_TRANSFER_VALUE,
    NEW_HASH_BURST,
    NEW_HASH_MAX_ENTRIES,
    NEW_HASH_RATE_PER_SEC,
    PEER_TIMEOUT,
)
from metrics import MetricsCollector
from models import Peer, TorrentInfo, TorrentStateDict
from storage import SQLiteStore
from utils import (
    bytes_to_hex,
    hex_to_bytes,
    is_private_ip,
    is_valid_ip,
    json_loads,
    rand,
    warn_throttled,
)

logger = logging.getLogger("tracker")


class Tracker:
    def __init__(self) -> None:
        self.data_file: str = DATA_FILE
        self.store: SQLiteStore = SQLiteStore(DB_FILE)
        self.lock: asyncio.Lock = asyncio.Lock()
        self.torrents: dict[bytes, dict[bytes, Peer]] = {}
        self.torrent_info: dict[bytes, TorrentInfo] = {}
        self.completed_count: dict[bytes, int] = {}
        # 每个种子的 [seeders, leechers] 增量计数：announce/scrape O(1) 取用。
        # 由 announce/stopped 增量维护，cleanup 移除过期 peer 时重算校准（自愈）。
        # 误差上界：最近一个 CLEANUP_INTERVAL 内过期但尚未清理的 peer。
        self._swarm_counts: dict[bytes, list[int]] = {}
        # 追踪"空 swarm"条目开始闲置的时刻（monotonic 秒），用于冷种子淘汰。
        # 键为 info_hash；恢复活跃时清除，cleanup_once 负责播种与淘汰。
        self._idle_since: dict[bytes, float] = {}
        self._stop_event = asyncio.Event()
        # 防 info_hash 洪水：ip -> (tokens, last_monotonic)
        self._new_hash_table: OrderedDict[str, list[float]] = OrderedDict()
        self._flush_task: asyncio.Task[None] | None = None
        self._metrics: "MetricsCollector | None" = None

    async def initialize(self, metrics: "MetricsCollector | None" = None) -> None:
        """启动加载：优先 SQLite；空库时尝试从旧版 JSON 状态文件一次性迁移。"""
        self._metrics = metrics
        await asyncio.to_thread(self.store.open_and_init_sync)

        meta = await asyncio.to_thread(self.store.load_meta_sync)
        if metrics is not None and meta.get("metrics"):
            metrics.load_snapshot_json(meta["metrics"])

        cutoff = time.time() - PEER_TIMEOUT
        torrent_rows, peer_rows = await asyncio.to_thread(
            self.store.load_all_sync, cutoff
        )
        if self._apply_db_rows(torrent_rows, peer_rows):
            return
        # SQLite 为空：尝试从旧版 JSON 状态文件迁移（一次性）
        if os.path.exists(self.data_file):
            await self._migrate_from_json()
        else:
            logger.info("未发现历史状态，以空状态启动（DB: %s）", self.store.db_path)

    def _apply_db_rows(self, torrent_rows: list, peer_rows: list) -> bool:
        """把 SQLite 加载的原始行装配进内存结构。返回是否有有效数据。"""
        now_wall = time.time()
        mono_now = time.monotonic()
        infos: dict[bytes, TorrentInfo] = {}
        completed: dict[bytes, int] = {}
        for row in torrent_rows:
            ih = row[0]
            if not isinstance(ih, bytes) or len(ih) != 20:
                continue
            infos[ih] = TorrentInfo(
                info_hash=ih,
                name=row[1] or "",
                size=int(row[2] or 0),
                piece_length=int(row[3] or 0),
                creation_date=float(row[4] or 0.0),
                comment=row[5],
                created_by=row[6],
            )
            completed[ih] = max(0, int(row[7] or 0))

        swarms: dict[bytes, dict[bytes, Peer]] = {}
        skipped = 0
        for row in peer_rows:
            ih, pid = row[0], row[1]
            if (
                not isinstance(ih, bytes)
                or len(ih) != 20
                or not isinstance(pid, bytes)
                or len(pid) != 20
            ):
                skipped += 1
                continue
            ip = row[2]
            port = int(row[3])
            if not is_valid_ip(ip) or not (0 <= port <= 65535):
                skipped += 1
                continue
            last_seen = float(row[4])
            peer = Peer(
                peer_id=pid,
                ip=ip,
                port=port,
                last_seen=last_seen,
                uploaded=int(row[5] or 0),
                downloaded=int(row[6] or 0),
                left=int(row[7] or 0),
                mono_seen=mono_now - max(0.0, now_wall - last_seen),
            )
            swarm = swarms.get(ih)
            if swarm is None:
                swarm = {}
                swarms[ih] = swarm
            existing = swarm.get(pid)
            if existing is not None and existing.last_seen >= peer.last_seen:
                continue
            swarm[pid] = peer

        if not infos and not swarms:
            if skipped:
                logger.warning("SQLite 中仅有 %d 条非法记录，按空状态启动", skipped)
            return False

        counts: dict[bytes, list[int]] = {}
        for ih, swarm in swarms.items():
            seeders = sum(1 for p in swarm.values() if p.left == 0)
            counts[ih] = [seeders, len(swarm) - seeders]

        self.torrent_info.update(infos)
        self.completed_count.update(completed)
        self.torrents.update(swarms)
        self._swarm_counts.update(counts)
        if skipped:
            logger.warning("SQLite 加载时跳过 %d 条非法 peer 记录", skipped)
        logger.info(
            "状态从 %s 加载完毕：种子元数据 %d 条，活跃种子 %d 个，活跃 peer %d 个",
            self.store.db_path,
            len(infos),
            len(swarms),
            sum(len(s) for s in swarms.values()),
        )
        return True

    async def _migrate_from_json(self) -> None:
        """从旧版 JSON 状态文件一次性迁移到 SQLite，成功后归档 JSON。"""
        try:
            raw = await asyncio.to_thread(self._read_file_sync, self.data_file)
        except OSError as exc:
            logger.error("读取 JSON 状态文件失败：%s", exc)
            return
        if not raw:
            return
        try:
            state = json_loads(raw)
        except Exception as exc:
            logger.error("JSON 状态文件解析失败，放弃迁移：%s", exc)
            return
        torrents_data = state.get("torrents", {}) if isinstance(state, dict) else {}
        if not isinstance(torrents_data, dict) or not torrents_data:
            logger.warning("JSON 状态文件无有效数据，跳过迁移")
            return

        now = time.time()
        loaded = skipped = 0
        for hex_hash, tdata in torrents_data.items():
            try:
                info_hash = hex_to_bytes(hex_hash)
                if len(info_hash) != 20:
                    raise ValueError(f"info_hash 长度非法: {len(info_hash)} 字节")
                info = TorrentInfo.from_dict(tdata["info"])
                if len(info.info_hash) != 20:
                    info.info_hash = info_hash

                unique: dict[bytes, Peer] = {}
                for pdata in tdata.get("peers_info", []):
                    last_seen = float(pdata.get("last_seen", 0))
                    if now - last_seen >= PEER_TIMEOUT:
                        continue
                    peer = Peer.from_dict(pdata)
                    if len(peer.peer_id) != 20 or not is_valid_ip(peer.ip):
                        continue
                    if not (0 <= peer.port <= 65535):
                        continue
                    existing = unique.get(peer.peer_id)
                    if existing is None or peer.last_seen > existing.last_seen:
                        unique[peer.peer_id] = peer

                self.torrent_info[info_hash] = info
                self.completed_count[info_hash] = max(
                    0, int(tdata.get("stats", {}).get("completed", 0))
                )
                if unique:
                    self.torrents[info_hash] = unique
                    seeders = sum(1 for p in unique.values() if p.left == 0)
                    self._swarm_counts[info_hash] = [seeders, len(unique) - seeders]
                loaded += 1
            except Exception as exc:
                logger.warning("迁移时跳过损坏的种子记录 %s: %s", hex_hash, exc)
                skipped += 1

        # 全量入队并立即落库
        for info in self.torrent_info.values():
            self.store.queue_meta(info)
        for ih, swarm in self.torrents.items():
            for p in swarm.values():
                self.store.queue_peer(ih, p)
            s, l = self._swarm_counts.get(ih, [0, 0])
            self.store.queue_torrent(ih, s, l, self.completed_count.get(ih, 0))
        for ih, c in self.completed_count.items():
            if ih not in self.torrents:
                self.store.queue_torrent(ih, 0, 0, c)
        try:
            await self.store.flush_now()
        except sqlite3.Error as exc:
            logger.error("迁移落库失败：%s", exc)
            return
        try:
            os.replace(self.data_file, f"{self.data_file}.migrated.{int(time.time())}")
        except OSError:
            pass
        logger.info(
            "JSON → SQLite 迁移完成：成功 %d 条，跳过 %d 条（DB: %s）",
            loaded,
            skipped,
            self.store.db_path,
        )

    def _allow_new_hash(self, ip: str) -> bool:
        """单 IP 新建种子限速（Token Bucket）"""
        now = time.monotonic()
        table = self._new_hash_table
        entry = table.get(ip)
        if entry is None:
            entry = [float(NEW_HASH_BURST), now]
            table[ip] = entry
            while len(table) > NEW_HASH_MAX_ENTRIES:
                table.popitem(last=False)
        else:
            table.move_to_end(ip)
            elapsed = max(0.0, now - entry[1])
            entry[0] = min(float(NEW_HASH_BURST), entry[0] + elapsed * NEW_HASH_RATE_PER_SEC)
            entry[1] = now
        if entry[0] < 1.0:
            return False
        entry[0] -= 1.0
        return True

    def _has_torrent_metadata(self, info_hash: bytes) -> bool:
        """种子是否有"有意义"元数据（决定是否豁免冷淘汰）。"""
        info = self.torrent_info.get(info_hash)
        if info is None:
            return False
        return bool(
            info.name or info.size or info.piece_length
            or info.creation_date or info.comment or info.created_by
        )

    async def cleanup_loop(self) -> None:
        while not self._stop_event.is_set():
            try:
                await asyncio.wait_for(self._stop_event.wait(), timeout=CLEANUP_INTERVAL)
                break
            except asyncio.TimeoutError:
                pass
            try:
                await self.cleanup_once()
            except Exception:
                logger.exception("定期清理异常")

    async def cleanup_once(self) -> None:
        cutoff_mono = time.monotonic() - PEER_TIMEOUT
        async with self.lock:
            for info_hash in tuple(self.torrents.keys()):
                peers = self.torrents.get(info_hash)
                if peers is None:
                    continue
                if not peers:
                    self.torrents.pop(info_hash, None)
                    self._swarm_counts.pop(info_hash, None)
                    continue
                expired = [pid for pid, p in peers.items() if p.mono_seen < cutoff_mono]
                if not expired:
                    continue
                for pid in expired:
                    del peers[pid]
                    self.store.queue_del_peer(info_hash, pid)
                if peers:
                    # 重算计数，顺带自愈校准增量计数器
                    seeders = sum(1 for p in peers.values() if p.left == 0)
                    leechers = len(peers) - seeders
                    self._swarm_counts[info_hash] = [seeders, leechers]
                    self.store.queue_torrent(
                        info_hash, seeders, leechers,
                        self.completed_count.get(info_hash, 0),
                    )
                else:
                    self.torrents.pop(info_hash, None)
                    self._swarm_counts.pop(info_hash, None)
                    self.store.queue_torrent(
                        info_hash, 0, 0, self.completed_count.get(info_hash, 0)
                    )
            # 冷种子淘汰：释放"无活跃 peer 且无元数据"的遗留条目（修复无界内存增长）
            now_mono = time.monotonic()
            # 先清掉不再空闲的旧记录（已恢复活跃或已补上元数据）
            for ih in tuple(self._idle_since.keys()):
                if ih in self.torrents or self._has_torrent_metadata(ih):
                    self._idle_since.pop(ih, None)
            # 为所有空闲候选播种 idle 时刻
            idle_keys: set[bytes] = set()
            for ih in tuple(self.torrent_info.keys()):
                if ih not in self.torrents and not self._has_torrent_metadata(ih):
                    idle_keys.add(ih)
            for ih in tuple(self.completed_count.keys()):
                if ih not in self.torrents and not self._has_torrent_metadata(ih):
                    idle_keys.add(ih)
            for ih in idle_keys:
                self._idle_since.setdefault(ih, now_mono)
            # 淘汰：先处理容量溢出（最久未活动优先），再处理闲置超时
            expired_ids: list[bytes] = []
            if len(self._idle_since) > MAX_COLD_TORRENTS:
                ordered = sorted(self._idle_since.items(), key=lambda kv: kv[1])
                overflow = len(self._idle_since) - MAX_COLD_TORRENTS
                expired_ids = [ih for ih, _ in ordered[:overflow]]
            for ih, since in tuple(self._idle_since.items()):
                if ih not in expired_ids and now_mono - since >= COLD_TORRENT_TIMEOUT:
                    expired_ids.append(ih)
            for ih in expired_ids:
                self.torrent_info.pop(ih, None)
                self.completed_count.pop(ih, None)
                self._idle_since.pop(ih, None)
                self.store.queue_del_torrent(ih)
            if expired_ids:
                logger.debug("清理了 %d 个冷种子条目", len(expired_ids))
        logger.debug("清理完成，活跃种子数：%d", len(self.torrents))

    @staticmethod
    def _build_state_entry(
        info_dict: dict[str, Any], peers: tuple[Peer, ...], completed: int
    ) -> TorrentStateDict:
        seeders = 0
        for p in peers:
            if p.left == 0:
                seeders += 1
        leechers = len(peers) - seeders
        return {
            "info": info_dict,
            "peers_info": [p.to_dict() for p in peers],
            "stats": {
                "complete": seeders,
                "incomplete": leechers,
                "peers": len(peers),
                "completed": completed,
            },
        }

    async def save_state(self, metrics: "MetricsCollector | None" = None) -> None:
        """强制把内存变更落库并做 WAL checkpoint"""
        count = await self.flush_to_db(metrics)
        await asyncio.to_thread(self.store.checkpoint_sync)
        logger.info("状态已持久化至 %s（本次落库 %d 条变更）", self.store.db_path, count)

    async def flush_to_db(self, metrics: "MetricsCollector | None" = None) -> int:
        """把 pending 变更批量写入 SQLite，并上报 flush 观测指标。"""
        start = time.monotonic()
        snap = metrics.snapshot_json() if metrics is not None else None
        try:
            count = await self.store.flush_now(snap)
        except Exception:
            if metrics is not None:
                metrics.observe_db_flush(
                    time.monotonic() - start, self.store.pending_count(), error=True
                )
            raise
        if metrics is not None:
            metrics.observe_db_flush(time.monotonic() - start, self.store.pending_count())
        return count

    def _maybe_flush(self) -> None:
        """pending 变更达到批量阈值时触发后台 flush（不阻塞热路径）。"""
        if self.store.pending_count() < DB_FLUSH_BATCH:
            return
        task = self._flush_task
        if task is not None and not task.done():
            return
        self._flush_task = asyncio.create_task(self._background_flush())

    async def _background_flush(self) -> None:
        try:
            await self.store.flush_now()
        except Exception:
            logger.exception("后台 SQLite flush 失败")

    async def db_flush_loop(self) -> None:
        """定期把 pending 变更落库（write-behind 的时间维度触发）。

        与 _maybe_flush 的批量阈值触发互补：低流量时保证变更在
        DB_FLUSH_INTERVAL 秒内持久化，缩小崩溃丢失窗口。
        """
        while not self._stop_event.is_set():
            try:
                await asyncio.wait_for(self._stop_event.wait(), timeout=DB_FLUSH_INTERVAL)
                break
            except asyncio.TimeoutError:
                pass
            try:
                if self.store.pending_count():
                    await self.flush_to_db(self._metrics)
            except Exception:
                logger.exception("定期 SQLite flush 失败")

    async def build_json_snapshot(self) -> dict[str, Any]:
        """构建与旧版 JSON 状态文件兼容的内存快照（供 /export_state 备份使用）。"""
        raw_entries: list[tuple[bytes, dict[str, Any], tuple[Peer, ...], int]] = []
        async with self.lock:
            cutoff_mono = time.monotonic() - PEER_TIMEOUT
            seen: set[bytes] = set()
            for info_hash, info in self.torrent_info.items():
                seen.add(info_hash)
                peers_dict = self.torrents.get(info_hash)
                peers = (
                    tuple(p for p in peers_dict.values() if p.mono_seen >= cutoff_mono)
                    if peers_dict
                    else ()
                )
                raw_entries.append(
                    (info_hash, asdict(info), peers, self.completed_count.get(info_hash, 0))
                )
            for info_hash, peers_dict in self.torrents.items():
                if info_hash in seen:
                    continue
                peers = tuple(p for p in peers_dict.values() if p.mono_seen >= cutoff_mono)
                if peers:
                    seen.add(info_hash)
                    raw_entries.append(
                        (
                            info_hash,
                            asdict(TorrentInfo(info_hash=info_hash)),
                            peers,
                            self.completed_count.get(info_hash, 0),
                        )
                    )
            for info_hash, count in self.completed_count.items():
                if info_hash in seen:
                    continue
                if count > 0:
                    raw_entries.append(
                        (info_hash, asdict(TorrentInfo(info_hash=info_hash)), (), count)
                    )

        snapshot: dict[str, TorrentStateDict] = {}
        for info_hash, info_dict, peers, completed in raw_entries:
            hex_hash = bytes_to_hex(info_hash)
            info_dict["info_hash"] = hex_hash
            snapshot[hex_hash] = self._build_state_entry(info_dict, peers, completed)
        return {"torrents": snapshot}

    @staticmethod
    def _read_file_sync(filepath: str) -> bytes:
        with open(filepath, "rb") as f:
            return f.read()

    async def stop(self) -> None:
        """停止后台循环（不关闭数据库连接，关闭连接请调用 close()）。"""
        self._stop_event.set()

    async def close(self, metrics: "MetricsCollector | None" = None) -> None:
        """落库 + checkpoint + 关闭 SQLite 连接，进程退出前调用。

        Windows 上 SQLite 连接不关闭会让 .db/.db-wal 文件继续保持占用，
        目录也因此无法删除，所以关闭流程里必须显式关连接。
        """
        self._stop_event.set()
        try:
            await self.save_state(metrics)
        except Exception as exc:
            logger.warning("关闭前保存状态失败：%s", exc)
        try:
            await asyncio.to_thread(self.store.close_sync)
        except Exception as exc:
            logger.warning("关闭 SQLite 连接失败：%s", exc)

    async def announce(
        self,
        info_hash: bytes,
        peer_id: bytes,
        ip: str,
        port: int,
        uploaded: int,
        downloaded: int,
        left: int,
        event: str | None,
        numwant: int = 50,
        transport: str = "p2p",
    ) -> tuple[dict[str, int], list[Peer], str | None]:
        """处理 announce 请求。"""
        # 输入校验：防止负值/超大值污染统计
        uploaded = max(0, min(uploaded, MAX_TRANSFER_VALUE))
        downloaded = max(0, min(downloaded, MAX_TRANSFER_VALUE))
        left = max(0, min(left, MAX_TRANSFER_VALUE))

        zero_stats = {"complete": 0, "incomplete": 0, "downloaded": 0}
        is_private = not ALLOW_PRIVATE_IP and is_private_ip(ip)
        snapshot: tuple[Peer, ...] = ()
        async with self.lock:
            peers = self.torrents.get(info_hash)
            if event == "stopped" and transport == "ws":
                current = peers.get(peer_id) if peers else None
                if current is None or current.transport != "ws":
                    # 过期或已被经典 peer 接管，不能创建空种群或删除持久化记录。
                    seeders, leechers = self._swarm_counts.get(info_hash, (0, 0))
                    return {
                        "complete": seeders,
                        "incomplete": leechers,
                        "downloaded": self.completed_count.get(info_hash, 0),
                    }, [], None
            if peers is None:
                if len(self.torrents) >= MAX_TORRENTS:
                    warn_throttled(
                        "max_torrents",
                        "达到最大种子数上限 %d，拒绝新 info_hash %s",
                        MAX_TORRENTS,
                        bytes_to_hex(info_hash),
                    )
                    return zero_stats, [], "Torrent limit reached"
                if not self._allow_new_hash(ip):
                    warn_throttled(
                        f"new_hash_flood:{ip}",
                        "IP %s 新建种子过快，已触发限速",
                        ip,
                    )
                    return zero_stats, [], "Rate limit: too many new torrents"
                peers = {}
                self.torrents[info_hash] = peers
            if info_hash not in self.torrent_info:
                self.torrent_info[info_hash] = TorrentInfo(info_hash=info_hash)
            if info_hash not in self.completed_count:
                self.completed_count[info_hash] = 0
            counts = self._swarm_counts.setdefault(info_hash, [0, 0])

            now_wall = time.time()
            now_mono = time.monotonic()
            old_peer = peers.get(peer_id)

            if event == "stopped":
                if old_peer is not None:
                    del peers[peer_id]
                    if old_peer.left == 0:
                        counts[0] = max(0, counts[0] - 1)
                    else:
                        counts[1] = max(0, counts[1] - 1)
                    if old_peer.transport != "ws":
                        self.store.queue_del_peer(info_hash, peer_id)
                if peers:
                    seeders, leechers = counts
                else:
                    self.torrents.pop(info_hash, None)
                    self._swarm_counts.pop(info_hash, None)
                    seeders = leechers = 0
                completed = self.completed_count.get(info_hash, 0)
                self.store.queue_torrent(info_hash, seeders, leechers, completed)
                self._maybe_flush()
                return (
                    {"complete": seeders, "incomplete": leechers, "downloaded": completed},
                    [],
                    None,
                )

            if not is_private:
                if event == "completed":
                    left = 0
                    if old_peer is None or old_peer.left > 0:
                        self.completed_count[info_hash] += 1

                if old_peer is None and len(peers) >= MAX_PEERS_PER_TORRENT:
                    # 仅在满员时做一次性惰性过期清理，避免每请求全扫描
                    cutoff_mono = now_mono - PEER_TIMEOUT
                    expired = [
                        pid for pid, p in peers.items() if p.mono_seen < cutoff_mono
                    ]
                    for pid in expired:
                        p = peers.pop(pid)
                        if p.left == 0:
                            counts[0] = max(0, counts[0] - 1)
                        else:
                            counts[1] = max(0, counts[1] - 1)
                        self.store.queue_del_peer(info_hash, pid)

                if old_peer is not None or len(peers) < MAX_PEERS_PER_TORRENT:
                    new_peer = Peer(
                        peer_id=peer_id,
                        ip=ip,
                        port=port,
                        last_seen=now_wall,
                        uploaded=uploaded,
                        downloaded=downloaded,
                        left=left,
                        mono_seen=now_mono,
                        transport=transport,
                    )
                    peers[peer_id] = new_peer
                    self._idle_since.pop(info_hash, None)
                    # 增量维护 seeders/leechers 计数器
                    old_is_seed = old_peer is not None and old_peer.left == 0
                    new_is_seed = left == 0
                    if old_peer is None:
                        if new_is_seed:
                            counts[0] += 1
                        else:
                            counts[1] += 1
                    elif old_is_seed and not new_is_seed:
                        counts[0] = max(0, counts[0] - 1)
                        counts[1] += 1
                    elif not old_is_seed and new_is_seed:
                        counts[0] += 1
                        counts[1] = max(0, counts[1] - 1)
                    if transport != "ws":
                        self.store.queue_peer(info_hash, new_peer)
                    elif old_peer is not None and old_peer.transport != "ws":
                        # 同一 (info_hash, peer_id) 从 p2p 变成 ws：删掉旧落库行，
                        # 否则重启后会被当成经典 p2p peer 返回
                        self.store.queue_del_peer(info_hash, peer_id)
                else:
                    warn_throttled(
                        f"max_peers:{bytes_to_hex(info_hash)}",
                        "种子 %s 达到最大对等体数，拒绝新对等体",
                        bytes_to_hex(info_hash),
                    )

            seeders, leechers = counts
            completed = self.completed_count.get(info_hash, 0)
            stats = {
                "complete": seeders,
                "incomplete": leechers,
                "downloaded": completed,
            }
            self.store.queue_torrent(info_hash, seeders, leechers, completed)
            if peers:
                snapshot = tuple(peers.values())
            self._maybe_flush()

        if is_private or numwant <= 0 or not snapshot:
            return stats, [], None

        # 锁外过滤 + 采样：过期 peer 在此被跳过（实际删除交给定期清理）
        # transport 隔离："ws"（WebTorrent/WebRTC）与 "p2p"（HTTP/UDP 经典）
        # 的 peer 互不可见——经典客户端无法直连 WebRTC peer，反之亦然
        cutoff_mono = time.monotonic() - PEER_TIMEOUT
        candidates = [
            p
            for p in snapshot
            if p.mono_seen >= cutoff_mono
            and p.port > 0
            and p.peer_id != peer_id
            and p.transport == transport
        ]
        n = len(candidates)
        if numwant >= n:
            rand.shuffle(candidates)
            return stats, candidates, None
        return stats, rand.sample(candidates, numwant), None

    async def scrape(self, info_hashes: list[bytes]) -> dict[bytes, dict[bytes, int]]:
        # 增量计数器使 scrape 降为 O(hash 数)，无需遍历 peer
        async with self.lock:
            result: dict[bytes, dict[bytes, int]] = {}
            for ih in info_hashes:
                counts = self._swarm_counts.get(ih)
                if counts is not None:
                    seeders, leechers = counts
                else:
                    seeders = leechers = 0
                result[ih] = {
                    b"seeders": seeders,
                    b"completed": self.completed_count.get(ih, 0),
                    b"leechers": leechers,
                }
            return result

    async def snapshot_swarm_stats(self) -> list[tuple[float, bytes, int, int]]:
        """当前各种子计数的快照（供 stats_history 定期采样）。"""
        ts = time.time()
        async with self.lock:
            return [
                (ts, ih, counts[0], counts[1])
                for ih, counts in self._swarm_counts.items()
                if counts[0] or counts[1]
            ]

    async def get_all_stats(self) -> dict[str, dict[str, Any]]:
        """先清理过期 peer 并强制 flush，再经 SQLite 聚合查询。"""
        await self.cleanup_once()
        await self.flush_to_db()
        cutoff = time.time() - PEER_TIMEOUT
        rows = await asyncio.to_thread(self.store.query_all_stats_sync, cutoff)
        result: dict[str, dict[str, Any]] = {}
        for row in rows:
            ih = row[0]
            if not isinstance(ih, bytes) or len(ih) != 20:
                continue
            result[bytes_to_hex(ih)] = {
                "name": row[1] or "",
                "size": int(row[2] or 0),
                "creation_date": float(row[3] or 0.0),
                "complete": int(row[5] or 0),
                "incomplete": int(row[6] or 0),
                "downloaded": int(row[4] or 0),
                "uploaded_bytes": int(row[7] or 0),
                "downloaded_bytes": int(row[8] or 0),
                "peers": int(row[9] or 0),
            }
        return result

    async def upsert_torrent_info(
        self, info_hash: bytes, fields: dict[str, Any]
    ) -> None:
        """新增或更新种子元数据（供 /add_torrent_info 端点使用）。"""
        async with self.lock:
            info = self.torrent_info.get(info_hash)
            if info is not None:
                for field, value in fields.items():
                    setattr(info, field, value)
            else:
                info = TorrentInfo(
                    info_hash=info_hash,
                    name=fields.get("name", ""),
                    size=fields.get("size", 0),
                    piece_length=fields.get("piece_length", 0),
                    creation_date=float(fields.get("creation_date", time.time())),
                    comment=fields.get("comment"),
                    created_by=fields.get("created_by"),
                )
                self.torrent_info[info_hash] = info
            if info_hash not in self.completed_count:
                self.completed_count[info_hash] = 0
            self.store.queue_meta(info)
            counts = self._swarm_counts.get(info_hash, [0, 0])
            self.store.queue_torrent(
                info_hash, counts[0], counts[1], self.completed_count[info_hash]
            )
