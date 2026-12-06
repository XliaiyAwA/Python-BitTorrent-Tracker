# -*- coding: utf-8 -*-
"""UdpTrackerProtocol 协议层测试（无需真实网络）。"""
import asyncio
import struct

import pytest

import udp
from metrics import MetricsCollector


@pytest.fixture
def proto():
    return udp.UdpTrackerProtocol(
        metrics=MetricsCollector(),
        rate_limiter=udp.UdpRateLimiter(),
        stop_event=asyncio.Event(),
    )


def test_addr_key():
    assert udp.UdpTrackerProtocol._addr_key(("1.2.3.4", 6881)) == ("1.2.3.4", 6881)
    assert udp.UdpTrackerProtocol._addr_key(("::1", 9, 0, 0)) == ("::1", 9)


def test_datagram_oversize(proto, monkeypatch):
    monkeypatch.setattr(udp, "MAX_UDP_PACKET_SIZE", 10)
    proto.datagram_received(b"x" * 20, ("1.2.3.4", 6881))
    assert proto._metrics._udp_errors == 1


def test_datagram_task_cap(proto, monkeypatch):
    monkeypatch.setattr(udp, "UDP_MAX_PENDING_TASKS", 2)
    proto._tasks = {object(), object()}
    proto.datagram_received(b"x" * 20, ("1.2.3.4", 6881))
    assert proto._metrics._udp_errors == 1
    assert len(proto._tasks) == 2


def test_handle_connect(proto):
    class FakeTransport:
        def __init__(self):
            self.sent = []

        def sendto(self, data, addr=None):
            self.sent.append((data, addr))

    proto.transport = FakeTransport()
    data = struct.pack("!QII", udp.UDP_PROTOCOL_ID, udp.ACTION_CONNECT, 42)
    asyncio.run(proto._handle(data, ("1.2.3.4", 6881)))
    assert ("1.2.3.4", 6881) in proto.connections
    assert len(proto.transport.sent) == 1
    action, trans_id = struct.unpack("!II", proto.transport.sent[0][0][:8])
    assert action == udp.ACTION_CONNECT
    assert trans_id == 42


def test_handle_invalid_conn_id(proto):
    class FakeTransport:
        def __init__(self):
            self.sent = []

        def sendto(self, data, addr=None):
            self.sent.append((data, addr))

    proto.transport = FakeTransport()
    data = struct.pack("!QII", 0xDEADBEEF, udp.ACTION_ANNOUNCE, 7)
    asyncio.run(proto._handle(data, ("1.2.3.4", 6881)))
    assert proto._metrics._udp_errors == 1
    assert proto.transport.sent
    action, trans_id = struct.unpack("!II", proto.transport.sent[0][0][:8])
    assert action == udp.ACTION_ERROR
    assert trans_id == 7
    assert b"Invalid connection ID" in proto.transport.sent[0][0]
