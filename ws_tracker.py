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

import json
import logging
import math
import time
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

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
from utils import bytes_to_hex

if TYPE_CHECKING:  # 仅类型检查器可见，避免运行时循环导入
    from core import Tracker

    from metrics import MetricsCollector

logger = logging.getLogger("tracker")

# core.announce 的 transport 维度取值（经典 HTTP/UDP peer 为默认值 "p2p"）
WS_TRANSPORT = "ws"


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


@dataclass(eq=False)
class WSConnection:
    """一条 WS 连接的运行时身份（peer_id 由首次 announce 绑定）。"""

    ws: web.WebSocketResponse
    ip: str
    port: int
    peer_id: bytes | None = None
    info_hashes: set[bytes] = field(default_factory=set)


class WSRegistry:
    """(info_hash, peer_id) -> WSConnection 注册表 + 全局/per-IP 活动连接计数。

    所有方法均为事件循环单线程内无 await 的同步操作（天然原子）。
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

    def __len__(self) -> int:
        """swarm 注册条目数（不是 socket 数；socket 数见 active_connections）。"""
        return len(self._conns)

    @property
    def active_connections(self) -> int:
        return len(self._active)

    def try_register(self, conn: WSConnection) -> bool:
        """占用一个连接名额；同一连接重复调用保持幂等。"""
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
        self._conns[(info_hash, conn.peer_id)] = conn
        conn.info_hashes.add(info_hash)

    def unbind(self, conn: WSConnection, info_hash: bytes) -> None:
        if conn.peer_id is None:
            return
        key = (info_hash, conn.peer_id)
        if self._conns.get(key) is conn:
            del self._conns[key]

    def get(self, info_hash: bytes, peer_id: bytes) -> WSConnection | None:
        return self._conns.get((info_hash, peer_id))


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

    async def run(self) -> None:
        ws = self.conn.ws
        try:
            async for msg in ws:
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
        relay: list[tuple[WSConnection, bytes, str]] = []
        try:
            try:
                payload = json.loads(raw, parse_constant=_reject_json_constant)
            except (json.JSONDecodeError, ValueError) as exc:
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
                await self.conn.ws.send_str(_ws_dumps(response))
            if relay:
                await self._forward_offers(relay)
        finally:
            self.metrics.observe_duration(endpoint, time.monotonic() - start)

    # ------------------------------------------------------------------
    # announce（含 offer 转发 / answer 路由）
    # ------------------------------------------------------------------
    async def _announce(
        self, payload: dict
    ) -> tuple[dict | None, list[tuple[WSConnection, bytes, str]]]:
        info_hash = _to_20_bytes(payload.get("info_hash"), "info_hash")
        peer_id = _to_20_bytes(payload.get("peer_id"), "peer_id")

        # answer 必须在任何 rebind / swarm 变更之前校验 to_peer_id，
        # 避免“缺 to_peer_id 的 answer”被当成普通 announce 注册并回包。
        answer = payload.get("answer")
        to_peer_id: bytes | None = None
        if answer is not None:
            to_peer_id = _to_20_bytes(payload.get("to_peer_id"), "to_peer_id")

        # 绑定/重绑定：peer_id 生命周期 = 连接生命周期；换 peer_id 视为重连
        if self.conn.peer_id is not None and self.conn.peer_id != peer_id:
            old_peer_id = self.conn.peer_id
            for ih in list(self.conn.info_hashes):
                owner = self.registry.get(ih, old_peer_id)
                self.registry.unbind(self.conn, ih)
                if owner is not None and owner is not self.conn:
                    # 该 (ih, old_peer_id) 已被新连接接管，不能替它发 stopped
                    continue
                try:
                    await self.tracker.announce(
                        ih,
                        old_peer_id,
                        self.conn.ip,
                        self.conn.port,
                        0,
                        0,
                        0,
                        "stopped",
                        0,
                        transport=WS_TRANSPORT,
                    )
                except Exception:
                    logger.exception(
                        "WS peer 重绑摘除失败：%s", bytes_to_hex(old_peer_id)
                    )
            self.conn.info_hashes.clear()
        self.conn.peer_id = peer_id

        event = payload.get("event")
        if event not in VALID_EVENTS:
            event = None
        left = _parse_left(payload.get("left"))

        raw_offers = payload.get("offers")
        valid_offers: list[dict] = []
        if isinstance(raw_offers, list):
            for offer in raw_offers[:WS_MAX_OFFERS]:
                if (
                    isinstance(offer, dict)
                    and "offer" in offer
                    and "offer_id" in offer
                ):
                    valid_offers.append(offer)

        is_answer = to_peer_id is not None
        # 只有普通 announce 才需要为 offer 选 peer；answer/stopped 不占 numwant
        numwant = 0 if (is_answer or event == "stopped") else len(valid_offers)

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

        if event == "stopped":
            self.registry.unbind(self.conn, info_hash)
            self.conn.info_hashes.discard(info_hash)
        else:
            self.registry.bind(self.conn, info_hash)

        if to_peer_id is not None:
            await self._route_answer(payload, info_hash, peer_id, to_peer_id)
            return None, []  # answer 型 announce 不回发响应

        response = {
            "action": "announce",
            "interval": _ws_interval(),
            "info_hash": info_hash.decode("latin-1"),
            "complete": stats["complete"],
            "incomplete": stats["incomplete"],
            "downloaded": stats["downloaded"],
        }

        relay: list[tuple[WSConnection, bytes, str]] = []
        if valid_offers and peers:
            frame_peer_id = peer_id.decode("latin-1")
            frame_ih = info_hash.decode("latin-1")
            for peer, offer in zip(peers, valid_offers):
                target = self.registry.get(info_hash, peer.peer_id)
                if target is None or target is self.conn:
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
                relay.append((target, info_hash, frame))
        return response, relay

    async def _forward_offers(
        self, relay: list[tuple[WSConnection, bytes, str]]
    ) -> None:
        """逐个目标发送已配对好的 offer 帧；单个死连接不影响其他目标。"""
        for target, info_hash, frame in relay:
            try:
                await target.ws.send_str(frame)
            except Exception:
                # 对端已断开：摘除其注册；swarm 条目由其自身会话 _cleanup 摘除，
                # 死 socket 交给 aiohttp / heartbeat=30 关闭。
                logger.warning("WS offer 转发失败，摘除死连接")
                self.registry.unbind(target, info_hash)

    async def _route_answer(
        self,
        payload: dict,
        info_hash: bytes,
        peer_id: bytes,
        to_peer_id: bytes,
    ) -> None:
        target = self.registry.get(info_hash, to_peer_id)
        if target is None:
            # 与参考实现一致：目标不在线仅告警，不回包不断连
            logger.warning("WS answer 目标不在线：%s", bytes_to_hex(to_peer_id))
            return
        frame = {
            "action": "announce",
            "answer": payload.get("answer"),
            "peer_id": peer_id.decode("latin-1"),
            "info_hash": info_hash.decode("latin-1"),
        }
        # 参考实现 JSON.stringify 会省略 undefined；这里同样不输出 null offer_id
        if "offer_id" in payload:
            frame["offer_id"] = payload.get("offer_id")
        try:
            await target.ws.send_str(_ws_dumps(frame))
        except Exception:
            logger.warning("WS answer 转发失败，摘除死连接")
            self.registry.unbind(target, info_hash)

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
    async def _cleanup(self) -> None:
        conn = self.conn
        for ih in list(conn.info_hashes):
            if conn.peer_id is None:
                self.registry.unbind(conn, ih)
                continue
            owner = self.registry.get(ih, conn.peer_id)
            self.registry.unbind(conn, ih)
            if owner is not None and owner is not conn:
                # 同 peer_id 的新连接已接管；旧连接不能再删它刚注册的 swarm peer
                continue
            try:
                await self.tracker.announce(
                    ih,
                    conn.peer_id,
                    conn.ip,
                    conn.port,
                    0,
                    0,
                    0,
                    "stopped",
                    0,
                    transport=WS_TRANSPORT,
                )
            except Exception:
                logger.exception("WS peer 摘除失败：%s", bytes_to_hex(conn.peer_id))
        conn.info_hashes.clear()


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
    if not registry.try_register(session.conn):
        return web.Response(status=503, text="WebSocket connection limit reached")
    try:
        await ws.prepare(request)
        metrics.set_ws_connections(registry.active_connections)
        await session.run()
    finally:
        registry.unregister(session.conn)
        metrics.set_ws_connections(registry.active_connections)
    return ws
