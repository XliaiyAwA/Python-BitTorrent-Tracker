# -*- coding: utf-8 -*-
"""可观测性指标：Prometheus 风格的指标收集器（不依赖 prometheus_client）。"""

import logging

from utils import json_dumps, json_loads

logger = logging.getLogger("tracker")


class MetricsCollector:
    """Prometheus 风格的指标收集器（不依赖 prometheus_client）。"""

    def __init__(self) -> None:
        self._torrents = 0
        self._peers = 0
        self._udp_connections = 0
        self._ws_connections = 0
        self._ws_relays = {
            (kind, result): 0
            for kind in ("offer", "answer")
            for result in ("sent", "offline", "stale", "queue_full", "timeout", "error")
        }
        self._announce_total: dict[str, int] = {"http": 0, "udp": 0, "ws": 0}
        self._scrape_total: dict[str, int] = {"http": 0, "udp": 0, "ws": 0}
        self._announce_fail: dict[str, int] = {"http": 0, "udp": 0, "ws": 0}
        self._scrape_fail: dict[str, int] = {"http": 0, "udp": 0, "ws": 0}
        self._rate_limit_hits = 0
        self._request_duration_sum: dict[str, float] = {
            "http_announce": 0.0,
            "http_scrape": 0.0,
            "udp_announce": 0.0,
            "udp_scrape": 0.0,
            "ws_announce": 0.0,
            "ws_scrape": 0.0,
        }
        self._request_duration_count: dict[str, int] = {
            "http_announce": 0,
            "http_scrape": 0,
            "udp_announce": 0,
            "udp_scrape": 0,
            "ws_announce": 0,
            "ws_scrape": 0,
        }
        # SQLite 落库观测
        self._db_flush_total = 0
        self._db_flush_errors = 0
        self._db_flush_seconds = 0.0
        self._db_pending = 0
        # UDP 协议层计数
        self._udp_connect_total = 0
        self._udp_errors = 0

    def set_torrents(self, value: int) -> None:
        self._torrents = value

    def set_peers(self, value: int) -> None:
        self._peers = value

    def set_udp_connections(self, value: int) -> None:
        self._udp_connections = value

    def set_ws_connections(self, value: int) -> None:
        self._ws_connections = value

    def inc_ws_relay(self, kind: str, result: str) -> None:
        self._ws_relays[kind, result] += 1

    def inc_udp_connect(self) -> None:
        """成功处理的 UDP connect 请求数。"""
        self._udp_connect_total += 1

    def inc_udp_error(self) -> None:
        """UDP 协议层错误数（包过短/格式错误/无效 action 等）。"""
        self._udp_errors += 1

    def inc_announce(self, protocol: str, failed: bool = False) -> None:
        self._announce_total[protocol] = self._announce_total.get(protocol, 0) + 1
        if failed:
            self._announce_fail[protocol] = self._announce_fail.get(protocol, 0) + 1

    def inc_scrape(self, protocol: str, failed: bool = False) -> None:
        self._scrape_total[protocol] = self._scrape_total.get(protocol, 0) + 1
        if failed:
            self._scrape_fail[protocol] = self._scrape_fail.get(protocol, 0) + 1

    def inc_rate_limit(self) -> None:
        self._rate_limit_hits += 1

    def observe_duration(self, endpoint: str, duration: float) -> None:
        self._request_duration_sum[endpoint] += duration
        self._request_duration_count[endpoint] += 1

    def observe_db_flush(self, duration: float, pending: int, error: bool = False) -> None:
        self._db_flush_total += 1
        self._db_flush_seconds += duration
        self._db_pending = pending
        if error:
            self._db_flush_errors += 1

    def snapshot_json(self) -> bytes:
        """累计型指标快照（写入 SQLite meta 表，重启不丢计数）。"""
        return json_dumps(
            {
                "announce_total": self._announce_total,
                "scrape_total": self._scrape_total,
                "announce_fail": self._announce_fail,
                "scrape_fail": self._scrape_fail,
                "rate_limit_hits": self._rate_limit_hits,
                "duration_sum": self._request_duration_sum,
                "duration_count": self._request_duration_count,
                "udp_connect_total": self._udp_connect_total,
                "udp_errors": self._udp_errors,
                "db_flush_total": self._db_flush_total,
                "db_flush_errors": self._db_flush_errors,
                "db_flush_seconds": self._db_flush_seconds,
            }
        )

    def load_snapshot_json(self, raw: bytes | str) -> None:
        """从持久化快照恢复累计型指标。"""
        try:
            data = json_loads(raw)
            if not isinstance(data, dict):
                return
            for proto in ("http", "udp", "ws"):
                self._announce_total[proto] = int(data.get("announce_total", {}).get(proto, 0))
                self._scrape_total[proto] = int(data.get("scrape_total", {}).get(proto, 0))
                self._announce_fail[proto] = int(data.get("announce_fail", {}).get(proto, 0))
                self._scrape_fail[proto] = int(data.get("scrape_fail", {}).get(proto, 0))
            self._rate_limit_hits = int(data.get("rate_limit_hits", 0))
            self._udp_connect_total = int(data.get("udp_connect_total", 0))
            self._udp_errors = int(data.get("udp_errors", 0))
            self._db_flush_total = int(data.get("db_flush_total", 0))
            self._db_flush_errors = int(data.get("db_flush_errors", 0))
            self._db_flush_seconds = float(data.get("db_flush_seconds", 0.0))
            for k, v in data.get("duration_sum", {}).items():
                if k in self._request_duration_sum:
                    self._request_duration_sum[k] = float(v)
            for k, v in data.get("duration_count", {}).items():
                if k in self._request_duration_count:
                    self._request_duration_count[k] = int(v)
        except Exception as exc:
            logger.warning("指标快照恢复失败（从 0 开始计数）：%s", exc)

    def render(self) -> str:
        lines: list[str] = []
        lines.append("# HELP tracker_torrents Number of active torrents")
        lines.append("# TYPE tracker_torrents gauge")
        lines.append(f"tracker_torrents {self._torrents}")

        lines.append("# HELP tracker_peers Number of active peers")
        lines.append("# TYPE tracker_peers gauge")
        lines.append(f"tracker_peers {self._peers}")

        lines.append("# HELP tracker_udp_connections Number of active UDP connections")
        lines.append("# TYPE tracker_udp_connections gauge")
        lines.append(f"tracker_udp_connections {self._udp_connections}")

        lines.append("# HELP tracker_ws_connections Number of active WebSocket tracker connections")
        lines.append("# TYPE tracker_ws_connections gauge")
        lines.append(f"tracker_ws_connections {self._ws_connections}")
        lines.append("# HELP tracker_ws_relays_total WebSocket signals by kind and outcome")
        lines.append("# TYPE tracker_ws_relays_total counter")
        for (kind, result), count in self._ws_relays.items():
            lines.append(
                f'tracker_ws_relays_total{{kind="{kind}",result="{result}"}} {count}'
            )

        lines.append("# HELP tracker_udp_connect_requests_total Total successful UDP connect requests")
        lines.append("# TYPE tracker_udp_connect_requests_total counter")
        lines.append(f"tracker_udp_connect_requests_total {self._udp_connect_total}")

        lines.append("# HELP tracker_udp_errors_total Total UDP protocol errors")
        lines.append("# TYPE tracker_udp_errors_total counter")
        lines.append(f"tracker_udp_errors_total {self._udp_errors}")

        # HELP/TYPE 每个指标族只输出一次（Prometheus 文本格式要求）
        lines.append("# HELP tracker_announce_requests_total Total announce requests")
        lines.append("# TYPE tracker_announce_requests_total counter")
        for protocol in ("http", "udp", "ws"):
            lines.append(
                f'tracker_announce_requests_total{{protocol="{protocol}"}} '
                f"{self._announce_total.get(protocol, 0)}"
            )

        lines.append("# HELP tracker_scrape_requests_total Total scrape requests")
        lines.append("# TYPE tracker_scrape_requests_total counter")
        for protocol in ("http", "udp", "ws"):
            lines.append(
                f'tracker_scrape_requests_total{{protocol="{protocol}"}} '
                f"{self._scrape_total.get(protocol, 0)}"
            )

        lines.append("# HELP tracker_announce_failures_total Total failed announce requests")
        lines.append("# TYPE tracker_announce_failures_total counter")
        for protocol in ("http", "udp", "ws"):
            lines.append(
                f'tracker_announce_failures_total{{protocol="{protocol}"}} '
                f"{self._announce_fail.get(protocol, 0)}"
            )

        lines.append("# HELP tracker_scrape_failures_total Total failed scrape requests")
        lines.append("# TYPE tracker_scrape_failures_total counter")
        for protocol in ("http", "udp", "ws"):
            lines.append(
                f'tracker_scrape_failures_total{{protocol="{protocol}"}} '
                f"{self._scrape_fail.get(protocol, 0)}"
            )

        lines.append("# HELP tracker_rate_limit_hits_total Total rate limit hits")
        lines.append("# TYPE tracker_rate_limit_hits_total counter")
        lines.append(f"tracker_rate_limit_hits_total {self._rate_limit_hits}")

        lines.append("# HELP tracker_request_duration_seconds_sum Total request duration in seconds")
        lines.append("# TYPE tracker_request_duration_seconds_sum counter")
        for endpoint, total in self._request_duration_sum.items():
            lines.append(
                f'tracker_request_duration_seconds_sum{{endpoint="{endpoint}"}} {total}'
            )

        lines.append("# HELP tracker_request_duration_seconds_count Total request count")
        lines.append("# TYPE tracker_request_duration_seconds_count counter")
        for endpoint, count in self._request_duration_count.items():
            lines.append(
                f'tracker_request_duration_seconds_count{{endpoint="{endpoint}"}} {count}'
            )

        lines.append("# HELP tracker_db_flush_total Total SQLite flush operations")
        lines.append("# TYPE tracker_db_flush_total counter")
        lines.append(f"tracker_db_flush_total {self._db_flush_total}")

        lines.append("# HELP tracker_db_flush_errors_total Total failed SQLite flush operations")
        lines.append("# TYPE tracker_db_flush_errors_total counter")
        lines.append(f"tracker_db_flush_errors_total {self._db_flush_errors}")

        lines.append("# HELP tracker_db_flush_seconds_sum Total time spent in SQLite flushes")
        lines.append("# TYPE tracker_db_flush_seconds_sum counter")
        lines.append(f"tracker_db_flush_seconds_sum {self._db_flush_seconds}")

        lines.append("# HELP tracker_db_pending_ops Pending changes waiting for SQLite flush")
        lines.append("# TYPE tracker_db_pending_ops gauge")
        lines.append(f"tracker_db_pending_ops {self._db_pending}")

        return "\n".join(lines) + "\n"
