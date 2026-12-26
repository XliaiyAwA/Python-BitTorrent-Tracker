# -*- coding: utf-8 -*-
"""WebSocket tracker 真实握手集成测试：升级、帧、鉴权、连接上限与关闭清理。"""

import asyncio
import json

import pytest
from aiohttp import ClientSession, WSMsgType, WSServerHandshakeError
from aiohttp.test_utils import TestServer

import core
import http_api
import ws_tracker
from http_api import create_app
from metrics import MetricsCollector
from ws_tracker import WSRegistry

INFO_HASH = b"0123456789abcdefghij"
INFO_HASH_2 = b"Z" * 20
PEER_A = b"A" * 20
PEER_B = b"B" * 20


@pytest.fixture
def tracker(monkeypatch, tmp_path):
    monkeypatch.setattr(core, "DB_FILE", str(tmp_path / "ws.db"))
    monkeypatch.setattr(core, "DATA_FILE", str(tmp_path / "ws.dat"))
    monkeypatch.setattr(core, "DB_FLUSH_BATCH", 1)
    monkeypatch.setattr(core, "ALLOW_PRIVATE_IP", True)
    return core.Tracker()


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


async def wait_for(predicate, timeout=2.0):
    deadline = asyncio.get_running_loop().time() + timeout
    while asyncio.get_running_loop().time() < deadline:
        if predicate():
            return True
        await asyncio.sleep(0.02)
    return predicate()


def test_real_handshake_frames_and_close_cleanup(tracker):
    async def main():
        metrics = MetricsCollector()
        registry = WSRegistry()
        app = create_app(tracker=tracker, metrics=metrics, ws_registry=registry)
        server = TestServer(app)
        await server.start_server()
        try:
            async with ClientSession() as http:
                async with http.ws_connect(server.make_url("/announce")) as ws:
                    await ws.send_str(payload(PEER_A))
                    first = await ws.receive_json(timeout=2)
                    assert first["action"] == "announce"
                    assert first["incomplete"] == 1
                    assert registry.active_connections == 1

                    await ws.send_str("not-json{{{")
                    bad = await ws.receive_json(timeout=2)
                    assert bad["failure reason"] == "Invalid JSON payload"

                    await ws.send_str(payload(PEER_A, event="stopped"))
                    stopped = await ws.receive_json(timeout=2)
                    assert stopped["action"] == "announce"
                    assert "failure reason" not in stopped

            assert await wait_for(lambda: registry.active_connections == 0)
            assert "tracker_ws_connections 0" in metrics.render()
            _, peers, failure = await tracker.announce(
                INFO_HASH, PEER_B, "127.0.0.1", 1, 0, 0, 100, None, 50,
                transport="ws",
            )
            assert failure is None
            assert peers == []
        finally:
            await server.close()

    asyncio.run(main())


def test_ws_reconnect_relay_and_shutdown(tracker):
    async def main():
        metrics = MetricsCollector()
        registry = WSRegistry()
        app = create_app(tracker=tracker, metrics=metrics, ws_registry=registry)
        async with TestServer(app) as server, ClientSession() as http:
            url = server.make_url("/announce")
            old = await http.ws_connect(url)
            new = await http.ws_connect(url)
            other = await http.ws_connect(url)
            for ws in (old, new):
                await ws.send_str(payload(PEER_A))
                assert (await ws.receive_json(timeout=2))["incomplete"] == 1
            await old.send_str(payload(PEER_A, event="stopped"))
            assert (await old.receive_json(timeout=2))["incomplete"] == 1
            await old.close()
            await new.send_str(payload(PEER_B, event="stopped", answer={}))
            assert "failure reason" in await new.receive_json(timeout=2)

            offer = {"offer": {"sdp": "hello"}, "offer_id": "pair"}
            await other.send_str(payload(PEER_B, offers=[offer]))
            assert (await other.receive_json(timeout=2))["incomplete"] == 2
            incoming = await new.receive_json(timeout=2)
            assert incoming["offer"] == offer["offer"]
            await new.send_str(payload(
                PEER_A, answer={"sdp": "ok"}, offer_id=incoming["offer_id"],
                to_peer_id=incoming["peer_id"],
            ))
            reply = await other.receive_json(timeout=2)
            assert reply["answer"] == {"sdp": "ok"}
            assert reply["offer_id"] == "pair"
            for kind in ("offer", "answer"):
                assert f'tracker_ws_relays_total{{kind="{kind}",result="sent"}} 1' in metrics.render()

            async with asyncio.timeout(3):
                _, first, second = await asyncio.gather(
                    server.close(), new.receive(), other.receive(),
                )
            for msg in (first, second):
                assert msg.type == WSMsgType.CLOSE and msg.data == 1001
            assert not registry._active_by_ip
            assert registry.active_connections == len(registry) == 0
            assert INFO_HASH not in tracker.torrents
            assert not any(t.get_name() == "ws-writer" for t in asyncio.all_tasks())

    asyncio.run(main())


def test_connection_cap_counts_sockets_and_releases(tracker):
    async def main():
        metrics = MetricsCollector()
        registry = WSRegistry(max_connections=1)
        app = create_app(tracker=tracker, metrics=metrics, ws_registry=registry)
        server = TestServer(app)
        await server.start_server()
        try:
            async with ClientSession() as http:
                url = server.make_url("/announce")
                ws1 = await http.ws_connect(url)
                try:
                    await ws1.send_str(payload(PEER_A))
                    assert (await ws1.receive_json(timeout=2))["action"] == "announce"
                    await ws1.send_str(
                        payload(
                            PEER_A,
                            info_hash=INFO_HASH_2.decode("latin-1"),
                        )
                    )
                    assert (await ws1.receive_json(timeout=2))["action"] == "announce"
                    assert registry.active_connections == 1

                    with pytest.raises(WSServerHandshakeError) as exc:
                        await http.ws_connect(url)
                    assert exc.value.status == 503
                finally:
                    await ws1.close()

                assert await wait_for(lambda: registry.active_connections == 0)
                assert "tracker_ws_connections 0" in metrics.render()

                ws3 = await http.ws_connect(url)
                try:
                    await ws3.send_str(payload(PEER_B))
                    assert (await ws3.receive_json(timeout=2))["action"] == "announce"
                finally:
                    await ws3.close()
                assert await wait_for(lambda: registry.active_connections == 0)
        finally:
            await server.close()

    asyncio.run(main())


def test_protect_announce_rejects_missing_key(tracker, monkeypatch):
    monkeypatch.setattr(http_api, "API_KEY", "secret")
    monkeypatch.setattr(http_api, "PROTECT_ANNOUNCE", True)

    async def main():
        app = create_app(tracker=tracker)
        server = TestServer(app)
        await server.start_server()
        try:
            async with ClientSession() as http:
                url = server.make_url("/announce")
                with pytest.raises(WSServerHandshakeError) as exc:
                    await http.ws_connect(url)
                assert exc.value.status == 403

                async with http.ws_connect(url, params={"key": "secret"}) as ws:
                    await ws.send_str(payload(PEER_A))
                    assert (await ws.receive_json(timeout=2))["action"] == "announce"
        finally:
            await server.close()

    asyncio.run(main())


def test_protect_scrape_reports_auth_failure(tracker, monkeypatch):
    monkeypatch.setattr(http_api, "API_KEY", "secret")
    monkeypatch.setattr(http_api, "PROTECT_ANNOUNCE", False)
    monkeypatch.setattr(http_api, "PROTECT_SCRAPE", True)

    async def main():
        app = create_app(tracker=tracker)
        server = TestServer(app)
        await server.start_server()
        try:
            async with ClientSession() as http:
                url = server.make_url("/announce")
                async with http.ws_connect(url) as ws:
                    await ws.send_str(payload(PEER_A))
                    assert (await ws.receive_json(timeout=2))["action"] == "announce"
                    await ws.send_str(
                        json.dumps(
                            {
                                "action": "scrape",
                                "info_hash": [INFO_HASH.decode("latin-1")],
                            }
                        )
                    )
                    bad = await ws.receive_json(timeout=2)
                    assert "failure reason" in bad
                    assert "key" in bad["failure reason"].lower()

                async with http.ws_connect(url, params={"key": "secret"}) as ws:
                    await ws.send_str(payload(PEER_A))
                    assert (await ws.receive_json(timeout=2))["action"] == "announce"
                    await ws.send_str(
                        json.dumps(
                            {
                                "action": "scrape",
                                "info_hash": [INFO_HASH.decode("latin-1")],
                            }
                        )
                    )
                    scraped = await ws.receive_json(timeout=2)
                    assert scraped["files"][INFO_HASH.decode("latin-1")][
                        "incomplete"
                    ] >= 1
        finally:
            await server.close()

    asyncio.run(main())


def test_ws_origin_allowlist(tracker, monkeypatch):
    """配置白名单后，错误 Origin 在握手阶段 403；缺失 Origin 的非浏览器客户端放行。"""
    monkeypatch.setattr(
        ws_tracker, "WS_ALLOWED_ORIGINS", ("https://allowed.example",)
    )

    async def main():
        registry = WSRegistry()
        app = create_app(
            tracker=tracker, metrics=MetricsCollector(), ws_registry=registry
        )
        server = TestServer(app)
        await server.start_server()
        try:
            async with ClientSession() as http:
                url = server.make_url("/announce")
                with pytest.raises(WSServerHandshakeError) as exc:
                    await http.ws_connect(url, origin="https://evil.example")
                assert exc.value.status == 403
                assert registry.active_connections == 0

                async with http.ws_connect(
                    url, origin="https://allowed.example"
                ) as ws:
                    await ws.send_str(payload(PEER_A))
                    assert (await ws.receive_json(timeout=2))["action"] == "announce"
                assert await wait_for(lambda: registry.active_connections == 0)

                async with http.ws_connect(url) as ws:
                    await ws.send_str(payload(PEER_B))
                    assert (await ws.receive_json(timeout=2))["action"] == "announce"
                assert await wait_for(lambda: registry.active_connections == 0)
        finally:
            await server.close()

    asyncio.run(main())


def test_connection_cap_per_ip_counts_sockets_and_releases(tracker):
    """同一 IP 的 WS 并发名额独立于全局名额；关闭后释放。"""

    async def main():
        registry = WSRegistry(max_connections=10, max_connections_per_ip=1)
        app = create_app(
            tracker=tracker, metrics=MetricsCollector(), ws_registry=registry
        )
        server = TestServer(app)
        await server.start_server()
        try:
            async with ClientSession() as http:
                url = server.make_url("/announce")
                ws1 = await http.ws_connect(url)
                try:
                    with pytest.raises(WSServerHandshakeError) as exc:
                        await http.ws_connect(url)
                    assert exc.value.status == 503
                finally:
                    await ws1.close()

                assert await wait_for(lambda: registry.active_connections == 0)

                ws3 = await http.ws_connect(url)
                try:
                    await ws3.send_str(payload(PEER_A))
                    assert (await ws3.receive_json(timeout=2))["action"] == "announce"
                finally:
                    await ws3.close()
                assert await wait_for(lambda: registry.active_connections == 0)
        finally:
            await server.close()

    asyncio.run(main())


def test_binary_frame_closes_with_1003(tracker):
    """协议只接受 JSON 文本帧；二进制帧以 1003 关闭并释放连接名额。"""

    async def main():
        registry = WSRegistry()
        app = create_app(
            tracker=tracker, metrics=MetricsCollector(), ws_registry=registry
        )
        server = TestServer(app)
        await server.start_server()
        try:
            async with ClientSession() as http:
                async with http.ws_connect(server.make_url("/announce")) as ws:
                    await ws.send_bytes(b'{"action": "announce"}')
                    msg = await ws.receive(timeout=2)
                    assert msg.type == WSMsgType.CLOSE
                    assert msg.data == 1003
            assert await wait_for(lambda: registry.active_connections == 0)
            assert len(registry) == 0
        finally:
            await server.close()

    asyncio.run(main())
