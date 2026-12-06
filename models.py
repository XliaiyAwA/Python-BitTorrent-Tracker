# -*- coding: utf-8 -*-
"""数据模型：Peer、TorrentInfo 及其序列化字典类型。"""

import time
from dataclasses import dataclass, asdict
from typing import Any, Self, TypedDict

from utils import bytes_to_hex, hex_to_bytes


# ---------------------------------------------------------------------------
# 类型定义
# ---------------------------------------------------------------------------
class PeerDict(TypedDict):
    peer_id: str
    ip: str
    port: int
    last_seen: float
    uploaded: int
    downloaded: int
    left: int


class TorrentStatsDict(TypedDict):
    complete: int
    incomplete: int
    peers: int
    completed: int


class TorrentStateDict(TypedDict):
    info: dict[str, Any]
    peers_info: list[PeerDict]
    stats: TorrentStatsDict


# ---------------------------------------------------------------------------
# 数据模型
# ---------------------------------------------------------------------------
@dataclass(slots=True, frozen=True)
class Peer:
    peer_id: bytes
    ip: str
    port: int
    last_seen: float
    uploaded: int = 0
    downloaded: int = 0
    left: int = 0
    # 单调时钟版本的 last_seen（仅运行时使用，不持久化）：
    # 过期判断用它，避免 NTP 校时跳变导致 peer 被提前/延迟剔除
    mono_seen: float = 0.0
    # 接入通道："p2p"（HTTP/UDP 经典 peer，互见互通，默认值）或 "ws"
    # （WebTorrent/WebRTC peer，仅与同通道 peer 互换 offer/answer，不持久化）
    transport: str = "p2p"

    def to_dict(self) -> PeerDict:
        return {
            "peer_id": bytes_to_hex(self.peer_id),
            "ip": self.ip,
            "port": self.port,
            "last_seen": self.last_seen,
            "uploaded": self.uploaded,
            "downloaded": self.downloaded,
            "left": self.left,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Self:
        last_seen = float(data.get("last_seen", 0.0))
        age = max(0.0, time.time() - last_seen)
        return cls(
            peer_id=hex_to_bytes(data.get("peer_id", "")),
            ip=data.get("ip", "0.0.0.0"),
            port=int(data.get("port", 0)),
            last_seen=last_seen,
            uploaded=int(data.get("uploaded", 0)),
            downloaded=int(data.get("downloaded", 0)),
            left=int(data.get("left", 0)),
            mono_seen=time.monotonic() - age,
        )


_TORRENT_INFO_FIELDS: frozenset[str] = frozenset({
    "info_hash",
    "name",
    "size",
    "piece_length",
    "creation_date",
    "comment",
    "created_by",
})


@dataclass(slots=True)
class TorrentInfo:
    info_hash: bytes
    name: str = ""
    size: int = 0
    piece_length: int = 0
    creation_date: float = 0.0
    comment: str | None = None
    created_by: str | None = None

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["info_hash"] = bytes_to_hex(self.info_hash)
        return d

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Self:
        filtered = {k: v for k, v in data.items() if k in _TORRENT_INFO_FIELDS}
        filtered["info_hash"] = hex_to_bytes(data.get("info_hash", ""))
        return cls(**filtered)
