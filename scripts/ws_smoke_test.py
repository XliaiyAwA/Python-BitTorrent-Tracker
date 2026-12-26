# -*- coding: utf-8 -*-
"""端到端冒烟：真实 aiohttp server + 两条 WS 客户端连接。

验证链路：Upgrade 分流 → announce 响应 → offer 转发 → answer 路由 →
scrape → HTTP/WS 通道隔离 → 连接关闭后 swarm 清理。

成功时输出五个标记：
OFFER_FORWARDED / ANSWER_ROUTED / SCRAPE_OK / HTTP_SEES_0_WS_PEERS / WS_CLOSE_CLEANS
"""
import asyncio
import json
import sys
import shutil
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import bencodepy
from aiohttp import ClientSession
from aiohttp.test_utils import TestServer

import core
from http_api import create_app

INFO_HEX = "303132333435363738396162636465666768696a"  # "0123456789abcdefghij"
PEER_ID_A = "41" * 20
PEER_ID_B = "42" * 20
PEER_ID_H = "48" * 20

IHASH_BIN = bytes.fromhex(INFO_HEX).decode("latin-1")
PEER_A_BIN = bytes.fromhex(PEER_ID_A).decode("latin-1")
PEER_B_BIN = bytes.fromhex(PEER_ID_B).decode("latin-1")


async def main() -> int:
    # 沙箱可能拒绝写系统临时目录；且 Python 3.14 tempfile.mkdtemp 硬编码 mkdir(0o700)，
    # 受限令牌下子目录 ACL 会拒绝 sqlite 建文件。改用仓库内固定目录（继承父目录 ACL）。
    tmp = Path(__file__).resolve().parents[1] / ".test_tmp" / "ws_smoke"
    tmp.mkdir(parents=True, exist_ok=True)
    core.DB_FILE = str(tmp / "smoke.db")
    core.DATA_FILE = str(tmp / "smoke.dat")
    core.DB_FLUSH_BATCH = 1
    core.ALLOW_PRIVATE_IP = True

    tracker = core.Tracker()
    app = create_app(tracker=tracker)
    server = TestServer(app)
    await server.start_server()

    failures: list[str] = []
    try:
        async with ClientSession() as http:
            ws_a = await http.ws_connect(server.make_url("/announce"))
            ws_b = await http.ws_connect(server.make_url("/announce"))

            # 1) A 首个 announce（started, leecher）
            await ws_a.send_str(json.dumps(
                {"action": "announce", "info_hash": IHASH_BIN,
                 "peer_id": PEER_A_BIN, "event": "started", "left": 1000}))
            r_a = json.loads(await ws_a.receive_str(timeout=5))
            assert r_a["action"] == "announce" and r_a["incomplete"] == 1, r_a

            # 2) B announce 带 offer → 应转发给 A
            offer = {"offer": {"type": "offer", "sdp": "smoke-sdp"},
                     "offer_id": "oid-smoke-1"}
            await ws_b.send_str(json.dumps(
                {"action": "announce", "info_hash": IHASH_BIN,
                 "peer_id": PEER_B_BIN, "event": "started", "left": 1000,
                 "offers": [offer]}))
            r_b = json.loads(await ws_b.receive_str(timeout=5))
            assert r_b["incomplete"] == 2, r_b
            fwd = json.loads(await ws_a.receive_str(timeout=5))
            assert fwd["offer_id"] == "oid-smoke-1", fwd
            assert fwd["peer_id"] == PEER_B_BIN, fwd
            assert fwd["offer"] == offer["offer"], fwd
            print("OFFER_FORWARDED")

            # 3) A 回 answer 给 B → B 应收到 answer 帧
            await ws_a.send_str(json.dumps(
                {"action": "announce", "info_hash": IHASH_BIN,
                 "peer_id": PEER_A_BIN,
                 "answer": {"type": "answer", "sdp": "smoke-answer"},
                 "to_peer_id": PEER_B_BIN}))
            ans = json.loads(await ws_b.receive_str(timeout=5))
            assert ans["answer"]["sdp"] == "smoke-answer", ans
            print("ANSWER_ROUTED")

            # 4) A 发 scrape
            await ws_a.send_str(json.dumps(
                {"action": "scrape", "info_hash": [IHASH_BIN]}))
            sc = json.loads(await ws_a.receive_str(timeout=5))
            assert sc["files"][IHASH_BIN] == {
                "complete": 0, "incomplete": 2, "downloaded": 0}, sc
            print("SCRAPE_OK")

            # 5) HTTP announce：peers 列表不得包含 WS peer
            async with http.get(server.make_url("/announce"), params={
                "info_hash": INFO_HEX, "peer_id": PEER_ID_H,
                "port": "6881", "left": "100", "event": "started",
                "numwant": "50",
            }) as resp:
                body = bencodepy.decode(await resp.read())
            assert b"interval" in body, body
            peers = body.get(b"peers", [])
            ws_ids = {bytes.fromhex(PEER_ID_A), bytes.fromhex(PEER_ID_B)}
            assert all(p[b"peer id"] not in ws_ids for p in peers), peers
            print("HTTP_SEES_0_WS_PEERS")

            # 6) 关闭两条 WS → 服务端清理摘除（swarm 里应只剩 HTTP peer H）
            await ws_a.close()
            await ws_b.close()
            await asyncio.sleep(0.3)
            async with http.get(server.make_url("/scrape"), params={
                "info_hash": INFO_HEX}) as resp:
                sc_body = bencodepy.decode(await resp.read())
            files = sc_body[b"files"][bytes.fromhex(INFO_HEX)]
            assert files[b"complete"] == 0, files
            assert files[b"incomplete"] == 1, files  # 仅剩 HTTP peer
            print("WS_CLOSE_CLEANS")
    except Exception as exc:  # noqa: BLE001
        failures.append(repr(exc))
    finally:
        await server.close()
        shutil.rmtree(tmp, ignore_errors=True)

    if failures:
        print("SMOKE_FAILED:", failures[0])
        return 1
    print("ALL_SMOKE_OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
