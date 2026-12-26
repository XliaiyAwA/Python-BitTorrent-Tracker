# -*- coding: utf-8 -*-
"""WebSocket tracker：WebTorrent/WebRTC peer 接入（bittorrent-tracker 兼容协议）。

协议要点（与 webtorrent/bittorrent-tracker 服务端行为对齐，证据见 EVIDENCE.md）：
- 仅接受 JSON 文本帧；二进制帧以 1003 关闭，action ∈ {"announce", "scrape"}；失败回 {"failure reason": ...} 且不断开
- info_hash / peer_id 是 20 字节二进制字符串（JS hex2bin 产物），
  Python 侧按 latin-1 编解码无损往返
- announce 响应不含 peers 列表：peer 发现靠 offer/answer 转发
- 显式携带 offers 时按 core 采样出的同通道（transport="ws"）peer 一一配对转发，
  每个 peer 只收一个 offer；多出的 offer 丢弃
- answer 型 announce（携带 answer + to_peer_id）按 to_peer_id 路由给目标 socket，不回发响应
- WS peer 生命周期 = 连接生命周期；连接关闭时按已注册 info_hash 全部摘除（event="stopped"）
- WS peer 不落库（socket 生命周期短，重启后无意义），仅存内存 swarm
"""
from __future__ import annotations

import asyncio
import json
import logging
import math
import time
from collections import deque
from dataclasses import dataclass, field
from typing import TYPE_CHECKING
from weakref import WeakValueDictionary

from aiohttp import WSMsgType, web

from config import (
    INTERVAL,
    MAX_SCRAPE_HASHES,
    MAX_TRANSFER_VALUE,
    VALID_EVENTS,
    WS_ALLOWED_ORIGINS,
    WS_MAX_CONNECTIONS,
    WS_MAX_CONNECTIONS_PER_IP,
    WS_MAX_MESSAGE_SIZE,
    WS_MAX_OFFERS,
)

if TYPE_CHECKING:  # 仅类型检查器可见，避免运行时循环导入
    from core import Tracker

    from metrics import MetricsCollector

logger = logging.getLogger("tracker")

# core.announce 的 transport 维度取值（经典 HTTP/UDP peer 为默认值 "p2p"）
WS_TRANSPORT = "ws"
_MAX_FRAMES = 32
_WRITE_TIMEOUT = 5.0
_CLOSE_TIMEOUT = 5.0


def _ws_interval() -> int:
    """与参考实现一致：WS announce 间隔取 HTTP 的 1/5（向上取整），加速 peer 发现。"""
    return max(1, -(-INTERVAL // 5))


def _origin_allowed(origin: str | None) -> bool:
    """校验浏览器 Origin；空白名单放行，缺失 Origin 放行非浏览器客户端。"""
    if not WS_ALLOWED_ORIGINS:
        return True
    if not origin:
        return True
    candidate = origin.strip().rstrip("/").lower()
    return any(
        candidate == allowed.strip().rstrip("/").lower()
        for allowed in WS_ALLOWED_ORIGINS
    )


class _WSFailure(Exception):
    """协议级失败：转成 {"failure reason": ...} 帧回给客户端，连接保持。"""


def _to_20_bytes(value: object, what: str) -> bytes:
    """JS 端 info_hash/peer_id 是 20 字符的二进制字符串，按 latin-1 解码为 20 字节。"""
    if not isinstance(value, str):
        raise _WSFailure(f"Invalid {what}")
    try:
        raw = value.encode("latin-1")
    except UnicodeEncodeError as exc:
        raise _WSFailure(f"Invalid {what}") from exc
    if len(raw) != 20:
        raise _WSFailure(f"Invalid {what}")
    return raw


def _parse_left(value: object) -> int:
    """与参考实现一致：Number(left) 非负取 floor，否则视为 Infinity（按 leecher 计）。"""
    if value is None:
        return MAX_TRANSFER_VALUE
    try:
        f = float(value)
    except (TypeError, ValueError, OverflowError):
        return MAX_TRANSFER_VALUE
    if math.isnan(f) or math.isinf(f) or f < 0:
        return MAX_TRANSFER_VALUE
    return min(int(f), MAX_TRANSFER_VALUE)


def _reject_json_constant(value: str) -> None:
    """拒绝 JSON.parse 不接受的 NaN / Infinity / -Infinity。"""
    raise ValueError(f"Invalid JSON constant: {value}")


def _ws_dumps(obj: dict) -> str:
    return json.dumps(obj, ensure_ascii=False, separators=(",", ":"))


@dataclass(slots=True)
class _Frame:
    text: str
    kind: str = "response"
    route: tuple[bytes, WSConnection, bytes, bytes] | None = None
    done: asyncio.Future[bool] | None = None
    size: int = field(init=False)

    def __post_init__(self) -> None:
        try:
            self.size = len(self.text.encode("utf-8"))
        except UnicodeEncodeError as exc:
            raise _WSFailure("Invalid signal encoding") from exc


@dataclass(eq=False)
class WSConnection:
    """一条 WS 连接的运行时身份（peer_id 由首次 announce 绑定）。"""

    ws: web.WebSocketResponse
    ip: str
    port: int
    peer_id: bytes | None = None
    info_hashes: set[bytes] = field(default_factory=set)
    session: WSSession = field(init=False, repr=False)
    closing: bool = field(default=False, init=False)


class WSRegistry:
    """(info_hash, peer_id) -> WSConnection 注册表 + 全局/per-IP 活动连接计数。

    同一身份的核心更新与绑定变更共用一把锁；网络发送不持锁。
    绑定语义与参考实现 socket_pool 一致：同 peer_id 后到者覆盖前者，
    unbind 带连接身份校验，防止同 peer_id 重连时误删新连接的注册。
    """

    def __init__(
        self,
        max_connections: int = WS_MAX_CONNECTIONS,
        max_connections_per_ip: int | None = None,
    ) -> None:
        self._conns: dict[tuple[bytes, bytes], WSConnection] = {}
        self._active: set[WSConnection] = set()
        self._max_connections = max_connections
        self._max_connections_per_ip = (
            WS_MAX_CONNECTIONS_PER_IP
            if max_connections_per_ip is None
            else max_connections_per_ip
        )
        self._active_by_ip: dict[str, int] = {}
        self.closing = False
        self._locks: WeakValueDictionary[tuple[bytes, bytes], asyncio.Lock] = WeakValueDictionary()

    async def shutdown(self, app: web.Application) -> None:
        self.closing = True
        sessions = [conn.session for conn in self._active]
        for session in sessions:
            if session.prepared:
                session.disconnect(1001)
        # 握手中的请求会在 prepare 返回后自行关闭，等待 finally 释放名额。
        if not sessions:
            return
        try:
            async with asyncio.timeout(_CLOSE_TIMEOUT):
                await asyncio.gather(*(s.finished.wait() for s in sessions))
        except TimeoutError:
            for session in sessions:
                if session.handler is not None:
                    session.handler.cancel()
            await asyncio.gather(*(s.finished.wait() for s in sessions))

    def peer_lock(self, info_hash: bytes, peer_id: bytes) -> asyncio.Lock:
        # 持有者与等待者均持强引用，最后一个退出后自动回收。
        return self._locks.setdefault((info_hash, peer_id), asyncio.Lock())

    def __len__(self) -> int:
        """swarm 注册条目数（不是 socket 数；socket 数见 active_connections）。"""
        return len(self._conns)

    @property
    def active_connections(self) -> int:
        return len(self._active)

    def try_register(self, conn: WSConnection) -> bool:
        """占用一个连接名额；同一连接重复调用保持幂等。"""
        if self.closing:
            return False
        if conn in self._active:
            return True
        if len(self._active) >= self._max_connections:
            return False
        if (
            self._max_connections_per_ip > 0
            and self._active_by_ip.get(conn.ip, 0) >= self._max_connections_per_ip
        ):
            return False
        self._active.add(conn)
        self._active_by_ip[conn.ip] = self._active_by_ip.get(conn.ip, 0) + 1
        return True

    def unregister(self, conn: WSConnection) -> None:
        if conn not in self._active:
            return
        self._active.remove(conn)
        remaining = self._active_by_ip.get(conn.ip, 0) - 1
        if remaining > 0:
            self._active_by_ip[conn.ip] = remaining
        else:
            self._active_by_ip.pop(conn.ip, None)

    def bind(self, conn: WSConnection, info_hash: bytes) -> None:
        if conn.peer_id is None:
            return
        key = (info_hash, conn.peer_id)
        previous = self._conns.get(key)
        if previous is not None and previous is not conn:
            previous.info_hashes.discard(info_hash)
        self._conns[key] = conn
        conn.info_hashes.add(info_hash)

    def unbind(self, conn: WSConnection, info_hash: bytes) -> None:
        conn.info_hashes.discard(info_hash)
        if conn.peer_id is None:
            return
        key = (info_hash, conn.peer_id)
        if self._conns.get(key) is conn:
            del self._conns[key]

    def get(self, info_hash: bytes, peer_id: bytes) -> WSConnection | None:
        conn = self._conns.get((info_hash, peer_id))
        return conn if conn is not None and not conn.closing else None

    def owns(self, conn: WSConnection, ih: bytes, peer_id: bytes) -> bool:
        return self._conns.get((ih, peer_id)) is conn


class WSSession:
    """单条 WS 连接的协议处理会话（收帧 → 分发 → 清理）。"""

    def __init__(
        self,
        registry: WSRegistry,
        tracker: Tracker,
        metrics: MetricsCollector,
        ws: web.WebSocketResponse,
        ip: str,
        port: int,
        *,
        scrape_error: str | None = None,
    ) -> None:
        self.registry = registry
        self.tracker = tracker
        self.metrics = metrics
        self.scrape_error = scrape_error
        self.conn = WSConnection(ws=ws, ip=ip, port=port)
        self.conn.session = self
        self.handler: asyncio.Task | None = None
        self._pending: deque[_Frame] = deque()
        self._pending_bytes = 0
        self._writer: asyncio.Task[None] | None = None
        self._close_task: asyncio.Task[None] | None = None
        self.prepared = False
        self.finished = asyncio.Event()

    def _finish(self, frame: _Frame, result: str) -> None:
        if frame.route is not None:
            self.metrics.inc_ws_relay(frame.kind, result)
        if frame.done is not None and not frame.done.done():
            frame.done.set_result(result == "sent")

    def _enqueue(self, frame: _Frame) -> None:
        if self.conn.closing:
            self._finish(frame, "offline")
            return
        if (len(self._pending) >= _MAX_FRAMES
                or self._pending_bytes + frame.size > 4 * WS_MAX_MESSAGE_SIZE):
            self._finish(frame, "queue_full")
            self.disconnect(1011)
            return
        self._pending.append(frame)
        self._pending_bytes += frame.size
        if self._writer is None or self._writer.done():
            self._writer = asyncio.create_task(self._drain(), name="ws-writer")

    async def _drain(self) -> None:
        # 仅有一个写入者，队列清空即退出，空闲连接无需常驻任务。
        while self._pending and not self.conn.closing:
            frame = self._pending.popleft()
            self._pending_bytes -= frame.size
            if frame.route is not None:
                ih, source, sender, receiver = frame.route
                if (self.registry.get(ih, sender) is not source
                        or self.registry.get(ih, receiver) is not self.conn):
                    self._finish(frame, "stale")
                    continue
            try:
                async with asyncio.timeout(_WRITE_TIMEOUT):
                    await self.conn.ws.send_str(frame.text)
            except asyncio.CancelledError:
                self._finish(frame, "stale")
                raise
            except Exception as exc:
                self._finish(frame, "timeout" if isinstance(exc, TimeoutError) else "error")
                self.disconnect(1011)
                return
            self._finish(frame, "sent")

    def _stop_writer(self) -> None:
        self.conn.closing = True
        if self._writer is not None and self._writer is not asyncio.current_task():
            self._writer.cancel()
        while self._pending:
            self._finish(self._pending.popleft(), "stale")
        self._pending_bytes = 0

    def disconnect(self, code: int) -> None:
        if self.conn.closing:
            return
        self._stop_writer()
        self._close_task = asyncio.create_task(self._close_socket(code))

    async def _close_socket(self, code: int) -> None:
        try:
            async with asyncio.timeout(_CLOSE_TIMEOUT):
                await self.conn.ws.close(code=code)
        except (TimeoutError, OSError):
            logger.warning("WS 关闭超时或连接已断开")

    async def run(self) -> None:
        ws = self.conn.ws
        try:
            async for msg in ws:
                if self.conn.closing:
                    break
                if msg.type == WSMsgType.TEXT:
                    await self._handle_message(msg.data)
                elif msg.type == WSMsgType.BINARY:
                    logger.warning("WS 收到二进制帧；tracker 仅接受 JSON 文本帧")
                    await ws.close(code=1003, message=b"Text frames only")
                    break
                elif msg.type == WSMsgType.ERROR:
                    break
        finally:
            await self._cleanup()

    # ------------------------------------------------------------------
    # 帧分发
    # ------------------------------------------------------------------
    def _inc_failure(self, endpoint: str) -> None:
        if endpoint == "ws_scrape":
            self.metrics.inc_scrape("ws", failed=True)
        else:
            self.metrics.inc_announce("ws", failed=True)

    async def _handle_message(self, raw: str) -> None:
        start = time.monotonic()
        endpoint = "ws_announce"
        response: dict | None = None
        relay: list[tuple[WSConnection, _Frame]] = []
        try:
            try:
                payload = json.loads(raw, parse_constant=_reject_json_constant)
            except (ValueError, RecursionError) as exc:
                raise _WSFailure("Invalid JSON payload") from exc
            if not isinstance(payload, dict):
                raise _WSFailure("Invalid payload")
            action = payload.get("action")
            if action == "announce":
                response, relay = await self._announce(payload)
                self.metrics.inc_announce("ws")
            elif action == "scrape":
                endpoint = "ws_scrape"
                response = await self._scrape(payload)
                self.metrics.inc_scrape("ws")
            else:
                self.metrics.inc_announce("ws", failed=True)
                response = {"failure reason": "Unknown action"}
        except _WSFailure as exc:
            self._inc_failure(endpoint)
            response = {"failure reason": str(exc)}
        except Exception:
            logger.exception("WS 消息处理错误")
            self._inc_failure(endpoint)
            response = {"failure reason": "Internal tracker error"}
        try:
            # 先回 announce/scrape 响应，再转发 offer；避免慢 peer 拖住发起者
            if response is not None:
                done = asyncio.get_running_loop().create_future()
                self._enqueue(_Frame(_ws_dumps(response), done=done))
                if not await done:
                    return
            for target, frame in relay:
                target.session._enqueue(frame)
            if relay:
                await asyncio.sleep(0)  # 让各连接的写入任务运行，不等待对端排空
        finally:
            self.metrics.observe_duration(endpoint, time.monotonic() - start)

    # ------------------------------------------------------------------
    # announce（含 offer 转发 / answer 路由）
    # ------------------------------------------------------------------
    async def _announce(
        self, payload: dict
    ) -> tuple[dict | None, list[tuple[WSConnection, _Frame]]]:
        info_hash = _to_20_bytes(payload.get("info_hash"), "info_hash")
        peer_id = _to_20_bytes(payload.get("peer_id"), "peer_id")

        event = payload.get("event")
        if event is not None and not isinstance(event, str):
            raise _WSFailure("Invalid event")
        if event not in VALID_EVENTS:
            event = None
        to_peer_id: bytes | None = None
        if "answer" in payload:
            if not isinstance(payload["answer"], dict) or event == "stopped":
                raise _WSFailure("Invalid answer")
            if "offer_id" in payload and not isinstance(payload["offer_id"], str):
                raise _WSFailure("Invalid offer_id")
            to_peer_id = _to_20_bytes(payload.get("to_peer_id"), "to_peer_id")
        left = _parse_left(payload.get("left"))

        raw_offers = payload.get("offers", [])
        if not isinstance(raw_offers, list):
            raise _WSFailure("Invalid offers")
        valid_offers = [
            item for item in raw_offers[:WS_MAX_OFFERS]
            if isinstance(item, dict) and isinstance(item.get("offer"), dict)
            and isinstance(item.get("offer_id"), str) and item["offer_id"]
        ]

        is_answer = to_peer_id is not None
        # 只有普通 announce 才需要为 offer 选 peer；answer/stopped 不占 numwant
        numwant = 0 if (is_answer or event == "stopped") else len(valid_offers)

        if event == "stopped":
            stats = await self._stop(info_hash, peer_id)
            peers = []
        else:
            if self.conn.peer_id is not None and self.conn.peer_id != peer_id:
                await self._leave_all()
            async with self.registry.peer_lock(info_hash, peer_id):
                stats, peers, failure = await self.tracker.announce(
                    info_hash=info_hash,
                    peer_id=peer_id,
                    ip=self.conn.ip,
                    port=self.conn.port,
                    uploaded=0,
                    downloaded=0,
                    left=left,
                    event=event,
                    numwant=numwant,
                    transport=WS_TRANSPORT,
                )
                if failure is not None:
                    raise _WSFailure(failure)
                self.conn.peer_id = peer_id
                self.registry.bind(self.conn, info_hash)

        if to_peer_id is not None:
            return None, self._route_answer(payload, info_hash, peer_id, to_peer_id)

        response = {
            "action": "announce",
            "interval": _ws_interval(),
            "info_hash": info_hash.decode("latin-1"),
            "complete": stats["complete"],
            "incomplete": stats["incomplete"],
            "downloaded": stats["downloaded"],
        }

        relay: list[tuple[WSConnection, _Frame]] = []
        if valid_offers and peers:
            frame_peer_id = peer_id.decode("latin-1")
            frame_ih = info_hash.decode("latin-1")
            for peer, offer in zip(peers, valid_offers):
                target = self.registry.get(info_hash, peer.peer_id)
                if target is None or target is self.conn:
                    self.metrics.inc_ws_relay("offer", "offline")
                    continue
                frame = _ws_dumps(
                    {
                        "action": "announce",
                        "offer": offer["offer"],
                        "offer_id": offer["offer_id"],
                        "peer_id": frame_peer_id,
                        "info_hash": frame_ih,
                    }
                )
                route = (info_hash, self.conn, peer_id, peer.peer_id)
                relay.append((target, _Frame(frame, "offer", route)))
        return response, relay

    def _route_answer(
        self,
        payload: dict,
        info_hash: bytes,
        peer_id: bytes,
        to_peer_id: bytes,
    ) -> list[tuple[WSConnection, _Frame]]:
        target = self.registry.get(info_hash, to_peer_id)
        if target is None:
            self.metrics.inc_ws_relay("answer", "offline")
            return []
        frame = {
            "action": "announce",
            "answer": payload.get("answer"),
            "peer_id": peer_id.decode("latin-1"),
            "info_hash": info_hash.decode("latin-1"),
        }
        # 参考实现 JSON.stringify 会省略 undefined；这里同样不输出 null offer_id
        if "offer_id" in payload:
            frame["offer_id"] = payload.get("offer_id")
        route = (info_hash, self.conn, peer_id, to_peer_id)
        return [(target, _Frame(_ws_dumps(frame), "answer", route))]

    # ------------------------------------------------------------------
    # scrape
    # ------------------------------------------------------------------
    async def _scrape(self, payload: dict) -> dict:
        if self.scrape_error is not None:
            raise _WSFailure(self.scrape_error)
        raw_hashes = payload.get("info_hash")
        if not isinstance(raw_hashes, list):
            raw_hashes = [raw_hashes]
        raw_hashes = raw_hashes[:MAX_SCRAPE_HASHES]
        hashes: list[bytes] = []
        originals: list[str] = []
        for raw in raw_hashes:
            hashes.append(_to_20_bytes(raw, "info_hash"))
            originals.append(raw)  # type: ignore[arg-type]
        result = await self.tracker.scrape(hashes) if hashes else {}
        empty = {b"seeders": 0, b"completed": 0, b"leechers": 0}
        files = {}
        for raw, ih in zip(originals, hashes):
            r = result.get(ih, empty)
            files[raw] = {
                "complete": r[b"seeders"],
                "incomplete": r[b"leechers"],
                "downloaded": r[b"completed"],
            }
        return {"action": "scrape", "files": files}

    # ------------------------------------------------------------------
    # 连接关闭：按已注册 info_hash 全部摘除
    # ------------------------------------------------------------------
    async def _stop(self, ih: bytes, peer_id: bytes) -> dict[str, int]:
        async with self.registry.peer_lock(ih, peer_id):
            if not self.registry.owns(self.conn, ih, peer_id):
                # 重复停止或新连接已接管，只读统计。
                row = (await self.tracker.scrape([ih]))[ih]
                return {
                    "complete": row[b"seeders"],
                    "incomplete": row[b"leechers"],
                    "downloaded": row[b"completed"],
                }
            stats, _, failure = await self.tracker.announce(
                ih, peer_id, self.conn.ip, self.conn.port, 0, 0, 0,
                "stopped", 0, transport=WS_TRANSPORT,
            )
            if failure is not None:
                raise _WSFailure(failure)
            self.registry.unbind(self.conn, ih)
            return stats

    async def _leave_all(self) -> None:
        peer_id = self.conn.peer_id
        if peer_id is None:
            return
        for ih in list(self.conn.info_hashes):
            try:
                await self._stop(ih, peer_id)
            except Exception:
                self.registry.unbind(self.conn, ih)
                logger.exception("WS peer 摘除失败")

    async def _cleanup(self) -> None:
        # 进入解绑后不再取消请求，避免关停超时打断多种群清理。
        self.handler = None
        self._stop_writer()
        if self._writer is not None:
            await asyncio.gather(self._writer, return_exceptions=True)
        await self._leave_all()
        if self._close_task is not None:
            await self._close_task


async def handle_ws_announce(
    request: web.Request,
    client_ip: str,
    *,
    scrape_error: str | None = None,
) -> web.StreamResponse:
    """/announce 的 WebSocket 升级入口（由 http_api 在检测到 Upgrade 头时调用）。"""
    registry: WSRegistry = request.app["ws_registry"]
    metrics: MetricsCollector = request.app["metrics"]
    if not _origin_allowed(request.headers.get("Origin")):
        return web.Response(status=403, text="WebSocket origin not allowed")
    ws = web.WebSocketResponse(max_msg_size=WS_MAX_MESSAGE_SIZE, heartbeat=30.0)
    peername = request.transport.get_extra_info("peername") if request.transport else None
    port = 0
    if isinstance(peername, tuple) and len(peername) > 1:
        try:
            port = int(peername[1])
        except (TypeError, ValueError):
            port = 0
    session = WSSession(
        registry,
        request.app["tracker"],
        metrics,
        ws,
        client_ip,
        port,
        scrape_error=scrape_error,
    )
    # 名额占用必须发生在 await prepare 之前，避免并发握手 check-then-act 竞争
    if registry.closing:
        return web.Response(status=503, text="WebSocket tracker shutting down")
    if not registry.try_register(session.conn):
        return web.Response(status=503, text="WebSocket connection limit reached")
    session.handler = asyncio.current_task()
    try:
        await ws.prepare(request)
        session.prepared = True
        metrics.set_ws_connections(registry.active_connections)
        if registry.closing:
            session.disconnect(1001)
            await session._cleanup()
        else:
            await session.run()
    finally:
        session.handler = None
        registry.unregister(session.conn)
        metrics.set_ws_connections(registry.active_connections)
        session.finished.set()
    return ws
