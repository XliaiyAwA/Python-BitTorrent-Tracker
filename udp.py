# -*- coding: utf-8 -*-
"""异步 UDP Tracker 协议处理（BEP 15）与双栈 Socket 启动。"""

import asyncio
import ipaddress
import logging
import secrets
import socket
import struct
import time
from collections import OrderedDict
from dataclasses import dataclass
from typing import Any

from config import (
    ACTION_ANNOUNCE,
    ACTION_CONNECT,
    ACTION_ERROR,
    ACTION_SCRAPE,
    ALLOW_PRIVATE_IP,
    API_KEY,
    COMPACT4_STRUCT,
    COMPACT6_STRUCT,
    INTERVAL,
    MAX_NUMWANT,
    MAX_SCRAPE_HASHES,
    MAX_UDP_CONNECTIONS,
    MAX_UDP_PACKET_SIZE,
    PROTECT_ANNOUNCE,
    PROTECT_SCRAPE,
    UDP_ANNOUNCE_HDR_SIZE,
    UDP_ANNOUNCE_HEADER,
    UDP_ANNOUNCE_REQUEST,
    UDP_CONN_CLEANUP_INTERVAL,
    UDP_CONNECT_RESPONSE,
    UDP_CONNECTION_TIMEOUT,
    UDP_ERROR_HEADER,
    UDP_EVENT_MAP,
    UDP_MAX_PENDING_TASKS,
    UDP_MTU,
    UDP_PROTOCOL_ID,
    UDP_RATE_LIMIT_BURST,
    UDP_RATE_LIMIT_CONNECT_PER_SEC,
    UDP_RATE_LIMIT_ENABLED,
    UDP_RATE_LIMIT_PACKET_PER_SEC,
    UDP_RATE_MAX_ENTRIES,
    UDP_RATE_MAX_PENDING_PER_IP,
    UDP_SCRAPE_HEADER,
    UDP_SCRAPE_STATS,
    UINT32_MAX,
)
from metrics import MetricsCollector
from utils import (
    constant_time_compare_int,
    is_private_ip,
    normalize_ip,
    rand,
    udp_key_from_api_key,
    warn_throttled,
)

logger = logging.getLogger("tracker")

# 兼容别名常量
UDP_ACTION_CONNECT = ACTION_CONNECT
UDP_ACTION_ANNOUNCE = ACTION_ANNOUNCE
UDP_ACTION_SCRAPE = ACTION_SCRAPE
UDP_ACTION_ERROR = ACTION_ERROR


# ---------------------------------------------------------------------------
# UDP 速率限制（per-IP/addr 双令牌桶 + 并发上限）
# ---------------------------------------------------------------------------
@dataclass(slots=True)
class _UdpRateEntry:
    """每个 UDP 客户端的速率限制状态（双 Token Bucket）。"""

    packet_tokens: float
    connect_tokens: float
    last_update: float
    pending: int = 0


class UdpRateLimiter:
    """per-addr 双 Token Bucket 速率限制器（防 UDP 洪泛与反射放大攻击）。

    内部使用 OrderedDict 实现 O(1) LRU 淘汰，同时支持独立调用 check(ip)。
    """

    def __init__(self) -> None:
        self._enabled = UDP_RATE_LIMIT_ENABLED
        self._packet_per_sec = UDP_RATE_LIMIT_PACKET_PER_SEC
        self._connect_per_sec = UDP_RATE_LIMIT_CONNECT_PER_SEC
        self._burst = UDP_RATE_LIMIT_BURST
        self._max_pending = UDP_RATE_MAX_PENDING_PER_IP
        self._max_entries = UDP_RATE_MAX_ENTRIES
        self._table: OrderedDict[Any, _UdpRateEntry] = OrderedDict()

    def check(self, key: Any, is_connect: bool = False, track_pending: bool = False) -> bool:
        """同步双令牌桶检查（单事件循环线程内调用，无需加锁）。"""
        if not self._enabled:
            return True

        now = time.monotonic()
        entry = self._table.get(key)
        if entry is None:
            entry = _UdpRateEntry(
                packet_tokens=float(self._burst),
                connect_tokens=float(max(1, self._connect_per_sec)),
                last_update=now,
            )
            self._table[key] = entry
            while len(self._table) > self._max_entries:
                self._table.popitem(last=False)
        else:
            self._table.move_to_end(key)

        elapsed = max(0.0, now - entry.last_update)
        entry.packet_tokens = min(
            float(self._burst),
            entry.packet_tokens + elapsed * self._packet_per_sec,
        )
        entry.connect_tokens = min(
            float(max(1, self._connect_per_sec)),
            entry.connect_tokens + elapsed * self._connect_per_sec,
        )
        entry.last_update = now

        if entry.packet_tokens < 1.0:
            return False
        entry.packet_tokens -= 1.0

        if is_connect:
            if entry.connect_tokens < 1.0:
                return False
            entry.connect_tokens -= 1.0

        if track_pending:
            if entry.pending >= self._max_pending:
                return False
            entry.pending += 1

        return True

    def release_pending(self, key: Any) -> None:
        entry = self._table.get(key)
        if entry is not None:
            entry.pending = max(0, entry.pending - 1)

    def cleanup_stale(self, now_mono: float, timeout: float) -> int:
        stale = [
            addr
            for addr, entry in self._table.items()
            if entry.pending == 0 and now_mono - entry.last_update > timeout
        ]
        for addr in stale:
            self._table.pop(addr, None)
        return len(stale)


# ---------------------------------------------------------------------------
# 异步 UDP Tracker 协议（BEP 15）
# ---------------------------------------------------------------------------
class UdpTrackerProtocol(asyncio.DatagramProtocol):
    """UDP tracker 协议处理（BEP 15）。

    完整支持：
    - IPv4 / IPv6 双栈地址族识别与同族 compact 编码
    - 1400 字节 MTU 分片防御截断
    - `secrets.randbits(64)` 加密安全连接 ID + 恒时比较 + 不刷新过期时间防连接劫持
    - 双 Token Bucket 限流 + Semaphore(256) 并发保护
    - 私有 Tracker 模式（SHA-256 派生 UDP key，启用 PROTECT_SCRAPE 时拒绝 UDP scrape）
    """

    def __init__(
        self,
        tracker=None,
        metrics: MetricsCollector | None = None,
        rate_limiter: UdpRateLimiter | None = None,
        stop_event: asyncio.Event | None = None,
        host: str = "0.0.0.0",
        port: int = 6969,
    ) -> None:
        self.host = host
        self.port = port
        self._tracker = tracker
        self._stop_event = stop_event if stop_event is not None else asyncio.Event()
        self._metrics = metrics if metrics is not None else MetricsCollector()
        self.rate_limiter = rate_limiter if rate_limiter is not None else UdpRateLimiter()
        self.transport: asyncio.DatagramTransport | None = None

        # addr_key -> (connection_id, created_monotonic)
        # 注意：created_monotonic 在连接建立后不随请求刷新，严格 2 分钟过期，防止连接劫持
        self.connections: OrderedDict[tuple[str, int], tuple[int, float]] = OrderedDict()
        self._conn_id_set: set[int] = set()
        self._udp_key = udp_key_from_api_key(API_KEY)
        self._key_required = bool(self._udp_key is not None and PROTECT_ANNOUNCE)
        self._sem = asyncio.Semaphore(256)
        self._tasks: set[asyncio.Task[None]] = set()

    def _get_tracker(self):
        """惰性获取 Tracker 实例（避免循环导入）。"""
        if self._tracker is None:
            from core import Tracker
            self._tracker = Tracker()
        return self._tracker

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self.transport = transport  # type: ignore[assignment]

    def datagram_received(self, data: bytes, addr: tuple[Any, ...]) -> None:
        if len(data) > MAX_UDP_PACKET_SIZE:
            self._metrics.inc_udp_error()
            return

        if len(self._tasks) >= UDP_MAX_PENDING_TASKS:
            self._metrics.inc_udp_error()
            return

        addr_key = self._addr_key(addr)

        if self.rate_limiter._enabled:
            is_connect = False
            if len(data) >= 16:
                try:
                    first_qword = struct.unpack("!Q", data[0:8])[0]
                    action = struct.unpack("!II", data[8:16])[0]
                    is_connect = first_qword == UDP_PROTOCOL_ID and action == ACTION_CONNECT
                except struct.error:
                    pass
            if not self.rate_limiter.check(addr_key, is_connect=is_connect, track_pending=True):
                self._metrics.inc_rate_limit()
                warn_throttled(f"udp_rate_limit_{addr_key[0]}", "UDP 速率限制触发: %s", addr_key[0])
                return

        task = asyncio.create_task(self._handle_with_sem(data, addr, addr_key))
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)

    def error_received(self, exc: Exception) -> None:
        # ICMP 不可达等错误在公网环境很常见，降级为 warning 避免误报
        logger.warning("UDP 传输错误：%s", exc)

    def connection_lost(self, exc: Exception | None) -> None:
        if exc:
            logger.warning("UDP 连接丢失：%s", exc)
        self.transport = None

    @staticmethod
    def _addr_key(addr: tuple[Any, ...]) -> tuple[str, int]:
        return (str(addr[0]), int(addr[1]))

    async def cleanup_connections_loop(self) -> None:
        while not self._stop_event.is_set():
            try:
                await asyncio.wait_for(
                    self._stop_event.wait(), timeout=UDP_CONN_CLEANUP_INTERVAL
                )
                break
            except asyncio.TimeoutError:
                pass
            try:
                await self.cleanup_connections()
                self._metrics.set_udp_connections(len(self.connections))
            except Exception:
                logger.exception("UDP 连接清理异常")

    async def cleanup_connections(self) -> None:
        """清理过期的 UDP connection_id 与空闲的速率限制条目（使用单调时钟）。"""
        now_mono = time.monotonic()
        expired = [
            addr
            for addr, (_, created) in self.connections.items()
            if now_mono - created > UDP_CONNECTION_TIMEOUT
        ]
        for addr in expired:
            cid = self.connections.pop(addr, None)
            if cid is not None:
                self._conn_id_set.discard(cid[0])
        if expired:
            logger.debug("清理了 %d 个过期 UDP 连接", len(expired))

        stale_count = self.rate_limiter.cleanup_stale(now_mono, UDP_CONNECTION_TIMEOUT)
        if stale_count:
            logger.debug("清理了 %d 个过期 UDP 速率限制条目", stale_count)

    async def _handle_with_sem(
        self, data: bytes, addr: tuple[Any, ...], addr_key: tuple[str, int]
    ) -> None:
        try:
            async with self._sem:
                await self._handle(data, addr)
        finally:
            if self.rate_limiter._enabled:
                self.rate_limiter.release_pending(addr_key)

    async def _handle(self, data: bytes, addr: tuple[Any, ...]) -> None:
        if len(data) < 16:
            self._metrics.inc_udp_error()
            return
        try:
            action, trans_id = struct.unpack("!II", data[8:16])
            first_qword = struct.unpack("!Q", data[0:8])[0]
        except struct.error:
            self._metrics.inc_udp_error()
            return

        addr_key = self._addr_key(addr)

        if first_qword == UDP_PROTOCOL_ID and action == ACTION_CONNECT:
            try:
                await self._handle_connect(trans_id, addr, addr_key)
            except Exception:
                logger.exception("UDP connect 处理异常，来源 %s:%d", addr_key[0], addr_key[1])
            return

        if action == ACTION_CONNECT:
            # protocol_id 不匹配的非法 connect 包
            self._metrics.inc_udp_error()
            return

        conn_id = first_qword
        stored = self.connections.get(addr_key)
        if stored is None or not constant_time_compare_int(stored[0], conn_id):
            self._metrics.inc_udp_error()
            self._send_error(trans_id, "Invalid connection ID", addr)
            return

        # 单调时钟判断连接是否过期（不刷新 created 时间戳，防止连接劫持）
        if (time.monotonic() - stored[1]) > UDP_CONNECTION_TIMEOUT:
            cid = self.connections.pop(addr_key, None)
            if cid is not None:
                self._conn_id_set.discard(cid[0])
            self._metrics.set_udp_connections(len(self.connections))
            self._metrics.inc_udp_error()
            self._send_error(trans_id, "Invalid connection ID", addr)
            return

        # 仅调整 LRU 淘汰顺序，不修改创建时间 stored[1]
        self.connections.move_to_end(addr_key)

        try:
            if action == ACTION_ANNOUNCE:
                await self._handle_announce(data, trans_id, addr)
            elif action == ACTION_SCRAPE:
                await self._handle_scrape(data, trans_id, addr)
            else:
                self._metrics.inc_udp_error()
                self._send_error(trans_id, f"Invalid action {action}", addr)
        except Exception:
            logger.exception("UDP 处理异常，来源 %s:%d", addr_key[0], addr_key[1])

    async def _handle_connect(
        self, trans_id: int, addr: tuple[Any, ...], addr_key: tuple[str, int]
    ) -> None:
        old = self.connections.get(addr_key)
        if old is not None:
            self._conn_id_set.discard(old[0])

        max_retries = 100
        conn_id = secrets.randbits(64) or 1
        retries = 0
        while conn_id in self._conn_id_set or conn_id == UDP_PROTOCOL_ID:
            conn_id = secrets.randbits(64) or 1
            retries += 1
            if retries >= max_retries:
                logger.error(
                    "无法分配新 connection_id（已重试 %d 次），_conn_id_set 大小: %d",
                    max_retries,
                    len(self._conn_id_set),
                )
                self._send_error(trans_id, "Server busy, please retry", addr)
                return

        self.connections[addr_key] = (conn_id, time.monotonic())
        self._conn_id_set.add(conn_id)
        self.connections.move_to_end(addr_key)

        while len(self.connections) > MAX_UDP_CONNECTIONS:
            evicted_addr, (evicted_cid, _) = self.connections.popitem(last=False)
            self._conn_id_set.discard(evicted_cid)
            logger.debug("UDP 连接表达到上限，淘汰 %s:%d", evicted_addr[0], evicted_addr[1])

        response = UDP_CONNECT_RESPONSE.pack(ACTION_CONNECT, trans_id, conn_id)
        self._sendto(response, addr)
        self._metrics.inc_udp_connect()
        self._metrics.set_udp_connections(len(self.connections))

    def _validate_udp_key(self, key: int) -> bool:
        if not self._key_required or self._udp_key is None:
            return True
        return constant_time_compare_int(key, self._udp_key)

    async def _handle_announce(
        self, data: bytes, trans_id: int, addr: tuple[Any, ...]
    ) -> None:
        if len(data) < 98:
            self._metrics.inc_udp_error()
            self._send_error(trans_id, "Malformed announce request (too short)", addr)
            return
        try:
            (
                info_hash,
                peer_id,
                downloaded,
                left,
                uploaded,
                event,
                ip_raw,
                key,
                numwant,
                port,
            ) = UDP_ANNOUNCE_REQUEST.unpack(data[16:98])
        except struct.error:
            self._metrics.inc_udp_error()
            self._send_error(trans_id, "Malformed announce request", addr)
            return

        if port < 1 or port > 65535:
            self._metrics.inc_udp_error()
            self._send_error(trans_id, "Invalid port", addr)
            return

        if not self._validate_udp_key(key):
            self._metrics.inc_announce("udp", failed=True)
            self._send_error(trans_id, "Invalid key (private tracker)", addr)
            return

        raw_client = str(addr[0])
        # 先归一化再判断地址族：双栈 socket 上 IPv4 客户端源地址形如 "::ffff:a.b.c.d"
        normalized_client = normalize_ip(raw_client)
        client_is_v6 = ":" in normalized_client

        if not client_is_v6 and ip_raw != 0:
            try:
                client_ip = socket.inet_ntoa(struct.pack("!I", ip_raw))
                if not ALLOW_PRIVATE_IP and is_private_ip(client_ip):
                    client_ip = normalized_client
            except (struct.error, OSError):
                client_ip = normalized_client
        else:
            client_ip = normalized_client

        event_str = UDP_EVENT_MAP.get(event)
        if event_str is None and event != 0:
            logger.debug(
                "UDP announce 收到未知 event 值 %d，来源 %s:%d",
                event,
                addr[0],
                addr[1],
            )

        # numwant 为 signed int32：-1（0xFFFFFFFF）表示使用默认值 MAX_NUMWANT
        if numwant < 0:
            numwant += 0x100000000
        if numwant == 0xFFFFFFFF or numwant > MAX_NUMWANT:
            numwant = MAX_NUMWANT

        start = time.monotonic()
        stats, peers, failure = await self._get_tracker().announce(
            info_hash,
            peer_id,
            client_ip,
            port,
            uploaded,
            downloaded,
            left,
            event_str,
            numwant,
        )
        self._metrics.observe_duration("udp_announce", time.monotonic() - start)
        if failure is not None:
            self._metrics.inc_announce("udp", failed=True)
            self._send_error(trans_id, failure, addr)
            return
        self._metrics.inc_announce("udp")

        interval = INTERVAL
        leechers = min(stats["incomplete"], UINT32_MAX)
        seeders = min(stats["complete"], UINT32_MAX)

        if client_is_v6:
            same_family = [p for p in peers if ":" in normalize_ip(p.ip)]
            peer_entry_size = 18
        else:
            same_family = [p for p in peers if ":" not in normalize_ip(p.ip)]
            peer_entry_size = 6

        if not same_family and peers:
            logger.debug(
                "UDP announce: 无同地址族 peer 可用（客户端 %s，%d 个跨族 peer），返回空 peer 列表",
                "IPv6" if client_is_v6 else "IPv4",
                len(peers),
            )

        max_peer_bytes = max(0, UDP_MTU - UDP_ANNOUNCE_HDR_SIZE)
        max_peers_by_mtu = max_peer_bytes // peer_entry_size

        if len(same_family) > max_peers_by_mtu:
            same_family = rand.sample(same_family, max_peers_by_mtu)
        else:
            rand.shuffle(same_family)

        parts: list[bytes] = []
        packer = COMPACT6_STRUCT if client_is_v6 else COMPACT4_STRUCT
        af = socket.AF_INET6 if client_is_v6 else socket.AF_INET
        for p in same_family:
            ip_norm = normalize_ip(p.ip)
            try:
                packed = socket.inet_pton(af, ip_norm)
                parts.append(packer.pack(packed, p.port))
            except OSError:
                continue
        peer_blob = b"".join(parts)

        response = UDP_ANNOUNCE_HEADER.pack(
            ACTION_ANNOUNCE, trans_id, interval, leechers, seeders
        ) + peer_blob
        self._sendto(response, addr)

    async def _handle_scrape(
        self, data: bytes, trans_id: int, addr: tuple[Any, ...]
    ) -> None:
        if len(data) < 16:
            self._metrics.inc_udp_error()
            self._send_error(trans_id, "Malformed scrape request", addr)
            return
        payload_len = len(data) - 16
        if payload_len % 20 != 0:
            self._metrics.inc_udp_error()
            self._send_error(trans_id, "Malformed scrape request", addr)
            return
        if API_KEY and PROTECT_SCRAPE:
            self._metrics.inc_scrape("udp", failed=True)
            self._send_error(
                trans_id, "Scrape not allowed via UDP (private tracker)", addr
            )
            return

        count = payload_len // 20
        if count == 0:
            self._sendto(UDP_SCRAPE_HEADER.pack(ACTION_SCRAPE, trans_id), addr)
            return
        if count > MAX_SCRAPE_HASHES:
            count = MAX_SCRAPE_HASHES

        hashes = [data[16 + i * 20 : 16 + (i + 1) * 20] for i in range(count)]
        start = time.monotonic()
        files = await self._get_tracker().scrape(hashes)
        self._metrics.observe_duration("udp_scrape", time.monotonic() - start)
        self._metrics.inc_scrape("udp")

        parts: list[bytes] = [UDP_SCRAPE_HEADER.pack(ACTION_SCRAPE, trans_id)]
        for ih in hashes:
            stats = files.get(ih)
            if stats is None:
                parts.append(UDP_SCRAPE_STATS.pack(0, 0, 0))
            else:
                parts.append(
                    UDP_SCRAPE_STATS.pack(
                        min(stats[b"seeders"], UINT32_MAX),
                        min(stats[b"completed"], UINT32_MAX),
                        min(stats[b"leechers"], UINT32_MAX),
                    )
                )
        self._sendto(b"".join(parts), addr)

    def _send_error(self, trans_id: int, message: str, addr: tuple[Any, ...]) -> None:
        response = UDP_ERROR_HEADER.pack(ACTION_ERROR, trans_id) + message.encode("utf-8")
        self._sendto(response, addr)

    def _sendto(self, data: bytes, addr: tuple[Any, ...]) -> None:
        if self.transport is not None:
            self.transport.sendto(data, addr)


# ---------------------------------------------------------------------------
# 双栈 UDP Socket 创建与服务启动
# ---------------------------------------------------------------------------
def create_udp_socket(host: str, port: int) -> socket.socket:
    """创建 UDP socket：优先尝试 IPv6 双栈（兼容 0.0.0.0 与 ::），失败回退 IPv4。"""
    sock = _try_create_v6_dual(host, port)
    if sock is not None:
        return sock
    return _create_v4(host, port)


def _try_create_v6_dual(host: str, port: int) -> socket.socket | None:
    try:
        addr = ipaddress.ip_address(host)
        if isinstance(addr, ipaddress.IPv6Address):
            family = socket.AF_INET6
            bind = (host, port)
        elif isinstance(addr, ipaddress.IPv4Address) and str(addr) != "0.0.0.0":
            return None
        else:
            family = socket.AF_INET6
            bind = ("::", port)
    except ValueError:
        family = socket.AF_INET6
        bind = ("::", port)

    try:
        sock = socket.socket(family, socket.SOCK_DGRAM)
    except OSError:
        return None
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
    except (AttributeError, OSError):
        pass
    if family == socket.AF_INET6:
        try:
            sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
        except OSError:
            pass
    try:
        sock.bind(bind)
    except OSError:
        sock.close()
        return None
    sock.setblocking(False)
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8 * 1024 * 1024)
    except OSError:
        pass
    return sock


def _create_v4(host: str, port: int) -> socket.socket:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
    except (AttributeError, OSError):
        pass
    sock.bind((host, port))
    sock.setblocking(False)
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8 * 1024 * 1024)
    except OSError:
        pass
    return sock


async def setup_udp_server(
    host: str,
    port: int,
    tracker,
    metrics: MetricsCollector,
    stop_event: asyncio.Event,
) -> UdpTrackerProtocol:
    """绑定双栈 UDP socket 并注册到当前 asyncio 事件循环。"""
    loop = asyncio.get_running_loop()
    sock = create_udp_socket(host, port)
    protocol = UdpTrackerProtocol(
        tracker=tracker,
        metrics=metrics,
        stop_event=stop_event,
        host=host,
        port=port,
    )

    await loop.create_datagram_endpoint(
        lambda: protocol,
        sock=sock,
    )

    logger.info("UDP Tracker 监听于 %s:%d（asyncio 模式）", host, port)
    if protocol.rate_limiter._enabled:
        logger.info(
            "UDP Tracker 已启用 per-IP 速率限制: 包 %d/s, connect %d/s, burst %d",
            protocol.rate_limiter._packet_per_sec,
            protocol.rate_limiter._connect_per_sec,
            protocol.rate_limiter._burst,
        )
    if protocol._key_required:
        logger.info("UDP Tracker 已启用 API Key 验证（私有模式）")

    return protocol
