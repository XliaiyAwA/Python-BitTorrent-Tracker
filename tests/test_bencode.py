# -*- coding: utf-8 -*-
"""http_api 的 bencode 编码、compact peer 编码、API key 校验、可信代理测试。"""
import socket

import bencodepy

import http_api
from models import Peer


def _peer(ip, port):
    return Peer(peer_id=b"p" * 20, ip=ip, port=port, last_seen=0.0)


def test_bencode_response_ok():
    resp = http_api._bencode_response({"interval": 60})
    assert resp.status == 200
    assert resp.body == bencodepy.encode({"interval": 60})


def test_bencode_response_fallback():
    resp = http_api._bencode_response({"x": object()})
    assert resp.body == b"d14:failure reason12:encode errore"


def test_bencode_error_always_200():
    resp = http_api._bencode_error("hello")
    assert resp.status == 200
    assert resp.body.startswith(b"d14:failure reason")


def test_encode_compact_peers_empty():
    v4, v6 = http_api._encode_compact_peers([])
    assert v4 == b"" and v6 == b""


def test_encode_compact_peers_ipv4_ipv6_and_port0():
    peers = [
        _peer("1.2.3.4", 6881),
        _peer("::1", 6882),
        _peer("5.6.7.8", 0),  # port 0 应被跳过
    ]
    v4, v6 = http_api._encode_compact_peers(peers)
    assert len(v4) == 6
    assert v4 == http_api.COMPACT4_STRUCT.pack(
        socket.inet_pton(socket.AF_INET, "1.2.3.4"), 6881
    )
    assert len(v6) == 18
    assert v6 == http_api.COMPACT6_STRUCT.pack(
        socket.inet_pton(socket.AF_INET6, "::1"), 6882
    )


def test_check_api_key(monkeypatch):
    class FakeReq:
        def __init__(self, key=None):
            self.headers = {"X-API-Key": key or ""}

    monkeypatch.setattr(http_api, "API_KEY", "")
    resp = http_api._check_api_key(FakeReq())
    assert resp is not None and resp.status == 403

    monkeypatch.setattr(http_api, "API_KEY", "secret")
    resp = http_api._check_api_key(FakeReq("wrong"))
    assert resp is not None and resp.status == 401
    assert http_api._check_api_key(FakeReq("secret")) is None


def test_is_trusted_proxy(monkeypatch):
    monkeypatch.setattr(http_api, "TRUSTED_PROXY_CIDRS", "10.0.0.0/8")
    monkeypatch.setattr(http_api, "_TRUSTED_PROXY_NETWORKS", None)
    assert http_api._is_trusted_proxy("10.1.2.3")
    assert not http_api._is_trusted_proxy("8.8.8.8")
