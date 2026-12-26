# -*- coding: utf-8 -*-
"""WebSocket tracker 单元测试：announce 响应 / offer 转发 / answer 路由 /
scrape / stopped 摘除 / 连接关闭清理 / 与经典 HTTP peer 的通道隔离。"""
import asyncio
import json

import pytest

import core
import http_api
import ws_tracker
from metrics import MetricsCollector
from ws_tracker import WSConnection, WSRegistry, WSSession, _ws_interval

INFO_HASH = b"0123456789abcdefghij"
PEER_A = b"A" * 20
PEER_B = b"B" * 20
PEER_X = b"X" * 20


class FakeWS:
    """记录 send_str 的最小 ws 桩（不经真实 socket）。"""

    def __init__(self) -> None:
        self.sent: list[str] = []

    async def send_str(self, s: str) -> None:
        self.sent.append(s)
    async def close(self, *, code: int) -> None:
        self.close_code = code



@pytest.fixture
def tracker(monkeypatch, tmp_path):
    monkeypatch.setattr(core, "DB_FILE", str(tmp_path / "ws.db"))
    monkeypatch.setattr(core, "DATA_FILE", str(tmp_path / "ws.dat"))
    monkeypatch.setattr(core, "DB_FLUSH_BATCH", 1)
    monkeypatch.setattr(core, "ALLOW_PRIVATE_IP", True)
    return core.Tracker()


def make_sessions(tracker, count=2):
    """count 个共享同一 registry 的会话（含独立 FakeWS）。"""
    reg = WSRegistry()
    metrics = MetricsCollector()
    out = []
    for i in range(count):
        out.append(
            WSSession(reg, tracker, metrics, FakeWS(), "127.0.0.1", 51000 + i)
        )
    return reg, out


def payload(peer_id, event="started", left=1000, **extra):
    p = {
        "action": "announce",
        "info_hash": INFO_HASH.decode("latin-1"),
        "peer_id": peer_id.decode("latin-1"),
        "event": event,
        "left": left,
    }
    p.update(extra)
    return json.dumps(p)


def frames(ws):
    return [json.loads(x) for x in ws.sent]


def test_ws_announce_response_and_registry(tracker):
    async def main():
        reg, (s,) = make_sessions(tracker, 1)
        await s._handle_message(payload(PEER_A))
        fs = frames(s.conn.ws)
        assert len(fs) == 1
        r = fs[0]
        assert r["action"] == "announce"
        assert r["interval"] == _ws_interval()
        assert r["complete"] == 0
        assert r["incomplete"] == 1
        assert r["downloaded"] == 0
        assert r["info_hash"] == INFO_HASH.decode("latin-1")
        assert len(reg) == 1
        _, peers, failure = await tracker.announce(
            INFO_HASH, PEER_X, "127.0.0.1", 1, 0, 0, 0, None, 50, transport="ws"
        )
        assert failure is None
        assert [p.peer_id for p in peers] == [PEER_A]
        assert peers[0].transport == "ws"

    asyncio.run(main())


def test_ws_announce_completed_counts(tracker):
    async def main():
        reg, (s,) = make_sessions(tracker, 1)
        await s._handle_message(payload(PEER_A))
        await s._handle_message(payload(PEER_A, event="completed", left=0))
        r = frames(s.conn.ws)[-1]
        assert r["complete"] == 1
        assert r["incomplete"] == 0
        assert r["downloaded"] == 1

    asyncio.run(main())


def test_ws_announce_stopped_removes(tracker):
    async def main():
        reg, (s,) = make_sessions(tracker, 1)
        await s._handle_message(payload(PEER_A))
        await s._handle_message(payload(PEER_A, event="stopped"))
        assert len(reg) == 0
        _, peers, _ = await tracker.announce(
            INFO_HASH, PEER_X, "127.0.0.1", 1, 0, 0, 0, None, 50, transport="ws"
        )
        assert peers == []

    asyncio.run(main())


def test_ws_offer_forwarded_to_swarm_only(tracker):
    async def main():
        reg, (sa, sb) = make_sessions(tracker, 2)
        await sa._handle_message(payload(PEER_A))
        offer = {"offer": {"type": "offer", "sdp": "x"}, "offer_id": "oid-1"}
        await sb._handle_message(payload(PEER_B, offers=[offer]))
        fs_a = frames(sa.conn.ws)
        fwd = [f for f in fs_a if "offer_id" in f]
        assert len(fwd) == 1
        assert fwd[0]["offer_id"] == "oid-1"
        assert fwd[0]["offer"] == {"type": "offer", "sdp": "x"}
        assert fwd[0]["peer_id"] == PEER_B.decode("latin-1")
        assert fwd[0]["info_hash"] == INFO_HASH.decode("latin-1")
        assert len(frames(sb.conn.ws)) == 1
        assert "offer_id" not in frames(sb.conn.ws)[0]

    asyncio.run(main())


def test_ws_offer_over_limit_truncated(tracker, monkeypatch):
    """3 个 peer、5 个 offer、上限 2：只转发 2 个，且每个 peer 最多一个。"""
    import ws_tracker as wt

    monkeypatch.setattr(wt, "WS_MAX_OFFERS", 2)
    async def main():
        reg, (sa, sb, sc, sd) = make_sessions(tracker, 4)
        for session, peer_id in ((sa, PEER_A), (sb, PEER_B), (sc, PEER_X)):
            await session._handle_message(payload(peer_id))
        offers = [
            {"offer": {"sdp": str(i)}, "offer_id": "oid-" + str(i)}
            for i in range(5)
        ]
        await sd._handle_message(payload(PEER_B, offers=offers))
        per_target = [frames(s.conn.ws) for s in (sa, sb, sc)]
        fwd = [f for frames_ in per_target for f in frames_ if "offer_id" in f]
        assert len(fwd) == 2
        assert {f["offer_id"] for f in fwd} == {"oid-0", "oid-1"}
        assert all(
            sum(1 for f in fs if "offer_id" in f) <= 1 for fs in per_target
        )

    asyncio.run(main())


def test_ws_answer_routed_to_target(tracker):
    async def main():
        reg, (sa, sb) = make_sessions(tracker, 2)
        await sa._handle_message(payload(PEER_A))
        n_a = len(sa.conn.ws.sent)
        await sb._handle_message(
            payload(
                PEER_B,
                answer={"type": "answer", "sdp": "y"},
                to_peer_id=PEER_A.decode("latin-1"),
            )
        )
        fs_a = frames(sa.conn.ws)[n_a:]
        assert len(fs_a) == 1
        assert fs_a[0]["action"] == "announce"
        assert fs_a[0]["answer"] == {"type": "answer", "sdp": "y"}
        assert fs_a[0]["peer_id"] == PEER_B.decode("latin-1")
        assert len(frames(sb.conn.ws)) == 0

    asyncio.run(main())


def test_ws_scrape(tracker):
    async def main():
        reg, (sa, sb) = make_sessions(tracker, 2)
        await sa._handle_message(payload(PEER_A, left=1000))
        await sb._handle_message(payload(PEER_B, left=0))
        n = len(sa.conn.ws.sent)
        req = json.dumps(
            {"action": "scrape", "info_hash": [INFO_HASH.decode("latin-1")]}
        )
        await sa._handle_message(req)
        fs = frames(sa.conn.ws)[n:]
        assert len(fs) == 1
        files = fs[0]["files"]
        assert files[INFO_HASH.decode("latin-1")] == {
            "complete": 1,
            "incomplete": 1,
            "downloaded": 0,
        }

    asyncio.run(main())


def test_ws_invalid_info_hash_failure_frame(tracker):
    async def main():
        reg, (s,) = make_sessions(tracker, 1)
        bad = json.dumps(
            {
                "action": "announce",
                "info_hash": "tooshort",
                "peer_id": PEER_A.decode("latin-1"),
            }
        )
        await s._handle_message(bad)
        fs = frames(s.conn.ws)
        assert len(fs) == 1
        assert "failure reason" in fs[0]
        assert len(reg) == 0

    asyncio.run(main())


def test_ws_transport_isolated_from_http(tracker):
    async def main():
        await tracker.announce(
            INFO_HASH, PEER_X, "1.2.3.4", 6881, 0, 0, 100, None, 50
        )
        reg, (s,) = make_sessions(tracker, 1)
        await s._handle_message(payload(PEER_A))
        _, peers_http, _ = await tracker.announce(
            INFO_HASH, PEER_B, "1.2.3.4", 6882, 0, 0, 100, None, 50
        )
        ids = {p.peer_id for p in peers_http}
        assert PEER_X in ids and PEER_A not in ids
        _, peers_ws, _ = await tracker.announce(
            INFO_HASH, PEER_B, "127.0.0.1", 1, 0, 0, 100, None, 50, transport="ws"
        )
        ids_ws = {p.peer_id for p in peers_ws}
        assert PEER_A in ids_ws and PEER_X not in ids_ws

    asyncio.run(main())


def test_ws_cleanup_on_close(tracker):
    async def main():
        reg, (sa, sb) = make_sessions(tracker, 2)
        await sa._handle_message(payload(PEER_A))
        await sb._handle_message(payload(PEER_B))
        assert len(reg) == 2
        await sa._cleanup()
        assert len(reg) == 1
        # scrape 放在探测前：探测 peer X（left=0）会以 seeder 注册，污染计数
        r = await tracker.scrape([INFO_HASH])
        assert r[INFO_HASH][b"seeders"] == 0
        assert r[INFO_HASH][b"leechers"] == 1  # B 未清理，仍是 leecher
        _, peers, _ = await tracker.announce(
            INFO_HASH, PEER_X, "127.0.0.1", 1, 0, 0, 0, None, 50, transport="ws"
        )
        assert [p.peer_id for p in peers] == [PEER_B]

    asyncio.run(main())


def test_ws_peer_id_rebind_on_same_conn(tracker):
    async def main():
        reg, (s,) = make_sessions(tracker, 1)
        await s._handle_message(payload(PEER_A))
        await s._handle_message(payload(PEER_B))
        assert len(reg) == 1
        _, peers, _ = await tracker.announce(
            INFO_HASH, PEER_X, "127.0.0.1", 1, 0, 0, 0, None, 50, transport="ws"
        )
        assert [p.peer_id for p in peers] == [PEER_B]

    asyncio.run(main())


def test_ws_disabled_falls_back_to_http(tracker, monkeypatch):
    """ENABLE_WEBSOCKET=false 时，带 Upgrade 头的 /announce 走原 HTTP 路径。"""

    async def main():
        import bencodepy
        from aiohttp import ClientSession
        from aiohttp.test_utils import TestServer
        from http_api import create_app

        monkeypatch.setattr(http_api, "ENABLE_WEBSOCKET", False)
        app = create_app(tracker=tracker)
        server = TestServer(app)
        await server.start_server()
        try:
            async with ClientSession() as http:
                async with http.get(
                    server.make_url("/announce"),
                    params={
                        "info_hash": INFO_HASH.hex(),
                        "peer_id": PEER_A.hex(),
                        "port": "51000",
                        "left": "1000",
                        "event": "started",
                    },
                    headers={"Upgrade": "websocket", "Connection": "Upgrade"},
                ) as resp:
                    body = bencodepy.decode(await resp.read())
                # bencode 响应 = 原始 HTTP tracker 行为，而非 101 升级
                assert b"interval" in body, body

            # swarm 里留下的是经典 p2p peer
            _, peers, failure = await tracker.announce(
                INFO_HASH, PEER_X, "127.0.0.1", 1, 0, 0, 0, None, 50,
                transport="p2p",
            )
            assert failure is None
            assert [p.peer_id for p in peers] == [PEER_A]
            assert peers[0].transport == "p2p"
        finally:
            await server.close()

    asyncio.run(main())


def test_ws_invalid_json_failure_frame(tracker):
    """非 JSON 载荷回 failure reason 帧且不断开、不注册。"""

    async def main():
        reg, (s,) = make_sessions(tracker, 1)
        await s._handle_message("not-json{{{")
        fs = frames(s.conn.ws)
        assert len(fs) == 1
        assert fs[0]["failure reason"] == "Invalid JSON payload"
        assert len(reg) == 0
        # 连接保持：随后合法帧仍被正常处理
        await s._handle_message(payload(PEER_A))
        assert len(reg) == 1

    asyncio.run(main())


def test_ws_forward_offer_dead_peer_skipped(tracker):
    """转发目标 send_str 抛异常时摘除死连接并跳过，发起者处理不受影响。"""

    class DeadWS(FakeWS):
        async def send_str(self, s: str) -> None:
            raise ConnectionResetError("peer gone")

    async def main():
        reg, (sa, sb) = make_sessions(tracker, 2)
        await sa._handle_message(payload(PEER_A))
        sa.conn.ws = DeadWS()  # 模拟 A 的 socket 在注册后死亡
        offer = {"offer": {"type": "offer", "sdp": "x"}, "offer_id": "oid-d"}
        await sb._handle_message(payload(PEER_B, offers=[offer]))
        # sb 的 announce 正常完成（响应帧已发出，无 failure reason）
        resp = frames(sb.conn.ws)[0]
        assert resp["action"] == "announce"
        assert "failure reason" not in resp
        # 发送失败只关闭目标，由其会话退出时统一摘除。
        await sa._cleanup()
        assert sa.conn.ws.close_code == 1011
        assert sa.metrics._ws_relays["offer", "error"] == 1
        assert len(reg) == 1
        _, peers, failure = await tracker.announce(
            INFO_HASH, PEER_X, "127.0.0.1", 1, 0, 0, 0, None, 50, transport="ws"
        )
        assert failure is None
        assert [p.peer_id for p in peers] == [PEER_B]

    asyncio.run(main())


def test_ws_scrape_unknown_hash_defaults(tracker):
    """scrape 未经 announce 的 info_hash 回全 0 而非 KeyError。"""

    async def main():
        reg, (s,) = make_sessions(tracker, 1)
        req = json.dumps(
            {"action": "scrape", "info_hash": [INFO_HASH.decode("latin-1")]}
        )
        await s._handle_message(req)
        fs = frames(s.conn.ws)
        assert len(fs) == 1
        files = fs[0]["files"]
        assert files[INFO_HASH.decode("latin-1")] == {
            "complete": 0,
            "incomplete": 0,
            "downloaded": 0,
        }

    asyncio.run(main())

def test_ws_offers_paired_one_per_peer(tracker):
    """3 个 peer、3 个 offer：每个 peer 恰好收到一个，不重复。"""

    async def main():
        reg, (sa, sb, sc, sd) = make_sessions(tracker, 4)
        for session, peer_id in ((sa, PEER_A), (sb, PEER_B), (sc, PEER_X)):
            await session._handle_message(payload(peer_id))
        offers = [
            {"offer": {"sdp": str(i)}, "offer_id": "oid-" + str(i)}
            for i in range(3)
        ]
        await sd._handle_message(payload(b"D" * 20, offers=offers))
        per_target = [frames(s.conn.ws) for s in (sa, sb, sc)]
        fwd = [f for fs in per_target for f in fs if "offer_id" in f]
        assert len(fwd) == 3
        assert {f["offer_id"] for f in fwd} == {"oid-0", "oid-1", "oid-2"}
        assert all(sum(1 for f in fs if "offer_id" in f) == 1 for fs in per_target)

    asyncio.run(main())


def test_ws_offers_more_than_peers(tracker):
    """offer 多于 peer 时只转发一个 offer 给唯一 peer，其余不广播。"""

    async def main():
        reg, (sa, sb) = make_sessions(tracker, 2)
        await sa._handle_message(payload(PEER_A))
        offers = [
            {"offer": {"sdp": str(i)}, "offer_id": "oid-" + str(i)}
            for i in range(3)
        ]
        await sb._handle_message(payload(PEER_B, offers=offers))
        fwd = [f for f in frames(sa.conn.ws) if "offer_id" in f]
        assert len(fwd) == 1
        assert fwd[0]["offer_id"] == "oid-0"

    asyncio.run(main())


def test_ws_offers_not_broadcast(tracker):
    """两个 peer、两个 offer：每个 peer 各收到一个，不是每个 peer 都收到两个。"""

    async def main():
        reg, (sa, sb, sc) = make_sessions(tracker, 3)
        await sa._handle_message(payload(PEER_A))
        await sb._handle_message(payload(PEER_B))
        offers = [
            {"offer": {"sdp": str(i)}, "offer_id": "oid-" + str(i)}
            for i in range(2)
        ]
        await sc._handle_message(payload(PEER_X, offers=offers))
        per_target = [frames(s.conn.ws) for s in (sa, sb)]
        counts = [sum(1 for f in fs if "offer_id" in f) for fs in per_target]
        assert counts == [1, 1]
        ids = {f["offer_id"] for fs in per_target for f in fs if "offer_id" in f}
        assert ids == {"oid-0", "oid-1"}

    asyncio.run(main())


def test_ws_invalid_peer_id_failure(tracker):
    async def main():
        reg, (s,) = make_sessions(tracker, 1)
        raw = json.loads(payload(PEER_A))
        raw["peer_id"] = "short"
        await s._handle_message(json.dumps(raw))
        fs = frames(s.conn.ws)
        assert len(fs) == 1
        assert "failure reason" in fs[0]
        assert len(reg) == 0

    asyncio.run(main())


def test_ws_invalid_scrape_hash_counts_scrape_failure(tracker):
    async def main():
        reg, (s,) = make_sessions(tracker, 1)
        req = json.dumps({"action": "scrape", "info_hash": ["short"]})
        await s._handle_message(req)
        fs = frames(s.conn.ws)
        assert len(fs) == 1
        assert "failure reason" in fs[0]
        assert s.metrics._scrape_fail["ws"] == 1
        assert s.metrics._announce_fail["ws"] == 0

    asyncio.run(main())


def test_ws_answer_requires_to_peer_id(tracker):
    async def main():
        reg, (s,) = make_sessions(tracker, 1)
        await s._handle_message(
            payload(PEER_B, answer={"type": "answer", "sdp": "y"})
        )
        fs = frames(s.conn.ws)
        assert len(fs) == 1
        assert "failure reason" in fs[0]
        assert len(reg) == 0

    asyncio.run(main())


def test_ws_answer_dead_target_no_response(tracker):
    class DeadWS(FakeWS):
        async def send_str(self, s: str) -> None:
            raise ConnectionResetError("answer target gone")

    async def main():
        reg, (sa, sb) = make_sessions(tracker, 2)
        await sa._handle_message(payload(PEER_A))
        sa.conn.ws = DeadWS()
        await sb._handle_message(
            payload(
                PEER_B,
                answer={"type": "answer", "sdp": "y"},
                to_peer_id=PEER_A.decode("latin-1"),
            )
        )
        assert reg.get(INFO_HASH, PEER_A) is None
        assert len(sb.conn.ws.sent) == 0

    asyncio.run(main())


def test_ws_huge_left_is_leecher(tracker):
    """超出 float 范围的 left 归为 MAX_TRANSFER_VALUE，仍算 leecher。"""

    async def main():
        reg, (s,) = make_sessions(tracker, 1)
        await s._handle_message(payload(PEER_A, left=10**400))
        r = frames(s.conn.ws)[-1]
        assert r["complete"] == 0
        assert r["incomplete"] == 1

    asyncio.run(main())


def test_ws_left_false_is_seeder(tracker):
    async def main():
        reg, (s,) = make_sessions(tracker, 1)
        await s._handle_message(payload(PEER_A, left=False))
        r = frames(s.conn.ws)[-1]
        assert r["complete"] == 1
        assert r["incomplete"] == 0

    asyncio.run(main())


def test_ws_cleanup_skips_reconnected_peer(tracker):
    """同一 peer_id 重连后，旧连接的 _cleanup 不应删掉新连接。"""

    async def main():
        reg, (sa, sa2) = make_sessions(tracker, 2)
        await sa._handle_message(payload(PEER_A))
        await sa2._handle_message(payload(PEER_A))
        assert reg.get(INFO_HASH, PEER_A) is sa2.conn
        await sa._cleanup()
        assert reg.get(INFO_HASH, PEER_A) is sa2.conn

    asyncio.run(main())


def test_ws_rebind_skips_taken_over_peer(tracker):
    """A 的连接被新连接接管后，旧连接改绑 B 不应把新连接的 A 删掉。"""

    async def main():
        reg, (sa, sb) = make_sessions(tracker, 2)
        await sa._handle_message(payload(PEER_A))
        await sb._handle_message(payload(PEER_A))
        await sa._handle_message(payload(PEER_B))
        assert reg.get(INFO_HASH, PEER_A) is sb.conn
        assert reg.get(INFO_HASH, PEER_B) is sa.conn

    asyncio.run(main())


def test_ws_response_sent_before_offer(tracker):
    class LogWS(FakeWS):
        def __init__(self, events):
            super().__init__()
            self.events = events

        async def send_str(self, s: str) -> None:
            self.events.append(json.loads(s))
            await super().send_str(s)

    async def main():
        events = []
        reg = WSRegistry()
        metrics = MetricsCollector()
        sa = WSSession(reg, tracker, metrics, LogWS(events), "127.0.0.1", 51000)
        sb = WSSession(reg, tracker, metrics, LogWS(events), "127.0.0.1", 51001)
        await sa._handle_message(payload(PEER_A))
        events.clear()
        offer = {"offer": {"sdp": "x"}, "offer_id": "oid-z"}
        await sb._handle_message(payload(PEER_B, offers=[offer]))
        assert len(events) == 2
        assert events[0]["action"] == "announce"
        assert "offer_id" not in events[0]
        assert events[1]["offer_id"] == "oid-z"

    asyncio.run(main())


def test_ws_peer_skips_persistence_queue(tracker, monkeypatch):
    """WS peer 不写 peer 持久化；p2p peer 仍写。"""

    async def main():
        calls = []

        def record_peer(info_hash, peer):
            calls.append((info_hash, peer))

        monkeypatch.setattr(tracker.store, "queue_peer", record_peer)
        reg, (s,) = make_sessions(tracker, 1)
        await s._handle_message(payload(PEER_A))
        assert calls == []
        _, _, failure = await tracker.announce(
            INFO_HASH, PEER_X, "1.2.3.4", 6881, 0, 0, 100, None, 50
        )
        assert failure is None
        assert len(calls) == 1
        assert calls[0][1].peer_id == PEER_X
        assert calls[0][1].transport == "p2p"

    asyncio.run(main())


def test_ws_registry_connection_limit():
    reg = WSRegistry(max_connections=1)
    c1 = WSConnection(FakeWS(), "127.0.0.1", 1)
    c2 = WSConnection(FakeWS(), "127.0.0.1", 2)
    assert reg.try_register(c1) is True
    assert reg.try_register(c1) is True
    assert reg.active_connections == 1
    assert reg.try_register(c2) is False
    reg.unregister(c1)
    assert reg.active_connections == 0
    assert reg.try_register(c2) is True


def test_ws_late_stop_after_takeover(tracker):
    async def main():
        reg, (old, new) = make_sessions(tracker)
        await old._handle_message(payload(PEER_A))
        await new._handle_message(payload(PEER_A))
        await old._handle_message(payload(PEER_A, event="stopped"))
        assert reg.get(INFO_HASH, PEER_A) is new.conn
        assert PEER_A in tracker.torrents[INFO_HASH]

    asyncio.run(main())


@pytest.mark.parametrize("bad", [
    {"event": []}, {"offers": {}}, {"answer": "invalid"},
    {"answer": {}, "to_peer_id": PEER_A.decode(), "offer_id": []},
])
def test_ws_invalid_event_keeps_binding(tracker, bad):
    async def main():
        reg, (s,) = make_sessions(tracker, 1)
        await s._handle_message(payload(PEER_A))
        await s._handle_message(payload(PEER_B, **bad))
        assert "failure reason" in frames(s.conn.ws)[-1]
        assert reg.get(INFO_HASH, PEER_A) is s.conn

    asyncio.run(main())


class SlowWS(FakeWS):
    def __init__(self):
        super().__init__()
        self.started = asyncio.Event()
        self.release = asyncio.Event()

    async def send_str(self, s: str) -> None:
        self.started.set()
        await self.release.wait()
        await super().send_str(s)


def test_ws_slow_offer_target(tracker):
    async def main():
        reg, (slow, fast, sender) = make_sessions(tracker, 3)
        await slow._handle_message(payload(PEER_A))
        await fast._handle_message(payload(PEER_B))
        slow.conn.ws = SlowWS()
        offers = [{"offer": {"sdp": "x"}, "offer_id": str(i)} for i in range(2)]
        try:
            async with asyncio.timeout(1):
                await sender._handle_message(payload(PEER_X, offers=offers))
                await slow.conn.ws.started.wait()
                assert "offer" in frames(fast.conn.ws)[-1]
        finally:
            slow.conn.ws.release.set()
            await slow._cleanup()

    asyncio.run(main())


def test_ws_scrape_auth_error(tracker):
    """握手阶段已确定 scrape 鉴权失败时，scrape 回 failure 帧。"""

    async def main():
        reg = WSRegistry()
        metrics = MetricsCollector()
        s = WSSession(
            reg,
            tracker,
            metrics,
            FakeWS(),
            "127.0.0.1",
            51000,
            scrape_error="Missing key (private tracker)",
        )
        req = json.dumps(
            {"action": "scrape", "info_hash": [INFO_HASH.decode("latin-1")]}
        )
        await s._handle_message(req)
        fs = frames(s.conn.ws)
        assert len(fs) == 1
        assert fs[0]["failure reason"] == "Missing key (private tracker)"
        assert metrics._scrape_fail["ws"] == 1

    asyncio.run(main())


def test_ws_registry_per_ip_connection_limit():
    """同一 IP 超出 per-IP 名额时拒绝，其他 IP 仍可注册；释放后可重新注册。"""
    reg = WSRegistry(max_connections=10, max_connections_per_ip=1)
    c1 = WSConnection(FakeWS(), "203.0.113.1", 1)
    c2 = WSConnection(FakeWS(), "203.0.113.1", 2)
    c3 = WSConnection(FakeWS(), "203.0.113.2", 3)
    assert reg.try_register(c1) is True
    assert reg.try_register(c1) is True  # 幂等，不重复占名额
    assert reg.try_register(c2) is False
    assert reg.try_register(c3) is True
    assert reg.active_connections == 2
    reg.unregister(c1)
    assert reg.try_register(c2) is True
    assert reg.active_connections == 2
    reg.unregister(c2)
    reg.unregister(c3)
    assert reg.active_connections == 0


def test_ws_stop_preserves_other_swarm_and_classic_peer(tracker):
    async def main():
        reg, (s,) = make_sessions(tracker, 1)
        other = b"z" * 20
        await s._handle_message(payload(PEER_A))
        await s._handle_message(payload(PEER_A, info_hash=other.decode()))
        await tracker.announce(INFO_HASH, PEER_A, "127.0.0.1", 80, 0, 0, 1, None)
        for _ in range(2):
            await s._handle_message(payload(PEER_A, event="stopped"))
            assert tracker.torrents[INFO_HASH][PEER_A].transport == "p2p"
            assert reg.get(other, PEER_A) is s.conn
        await s._cleanup()
        assert other not in tracker.torrents
        assert not reg._locks

    asyncio.run(main())


@pytest.mark.parametrize("limit", ["frames", "bytes", "timeout", "cancel", "stale"])
def test_ws_writer_limits_and_cleanup(tracker, monkeypatch, limit):
    async def main():
        reg, (target, sender, replacement) = make_sessions(tracker, 3)
        await target._handle_message(payload(PEER_A))
        target.conn.ws = SlowWS()
        if limit == "timeout":
            monkeypatch.setattr(ws_tracker, "_WRITE_TIMEOUT", 0.02)
        answer = payload(PEER_B, answer={"sdp": "x"}, to_peer_id=PEER_A.decode())
        await sender._handle_message(answer)
        await target.conn.ws.started.wait()
        writer = target._writer
        if limit in ("frames", "bytes"):
            if limit == "bytes":
                monkeypatch.setattr(ws_tracker, "WS_MAX_MESSAGE_SIZE", 256)
            await sender._handle_message(answer)
            size = len(target._pending[0].text.encode("utf-8"))
            count = 32 if limit == "frames" else 1024 // size
            for _ in range(count - 1):
                await sender._handle_message(answer)
            assert len(target._pending) == count
            await sender._handle_message(answer)
            assert target.metrics._ws_relays["answer", "queue_full"] == 1
        elif limit == "timeout":
            await writer
            assert target.metrics._ws_relays["answer", "timeout"] == 1
        elif limit == "stale":
            await sender._handle_message(answer)
            await replacement._handle_message(payload(PEER_A))
            target.conn.ws.release.set()
            await writer
            assert len(target.conn.ws.sent) == 1
            assert target.metrics._ws_relays["answer", "stale"] == 1
        await target._cleanup()
        assert writer.done() and not target._pending and target._pending_bytes == 0
        if limit == "cancel":
            assert writer.cancelled()
        if limit in ("frames", "bytes", "timeout"):
            assert target.conn.ws.close_code == 1011
        assert reg.get(INFO_HASH, PEER_B) is sender.conn

    async def bounded():
        async with asyncio.timeout(2):
            await main()

    asyncio.run(bounded())


def test_ws_offline_answer_and_shutdown(tracker):
    async def main():
        reg, (s,) = make_sessions(tracker, 1)
        await s._handle_message(payload(PEER_A, answer={}, to_peer_id=PEER_B.decode()))
        assert not s.conn.ws.sent
        assert s.metrics._ws_relays["answer", "offline"] == 1
        await s._cleanup()
        await reg.shutdown(http_api.web.Application())
        assert not reg.try_register(s.conn)

    asyncio.run(main())
