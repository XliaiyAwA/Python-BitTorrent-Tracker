# -*- coding: utf-8 -*-
"""BitTorrent Tracker — 入口 shim。

所有逻辑已拆分到独立模块：
  config.py   — 配置加载（TOML + 环境变量）、常量、日志、自动生成默认配置
  utils.py    — 工具函数（hex/IP/percent 编码/JSON/日志节流等）
  models.py   — 数据模型（Peer、TorrentInfo、TypedDict）
  metrics.py  — Prometheus 风格指标收集器
  storage.py  — SQLite 持久层（WAL + write-behind 异步批量落库）
  core.py     — Tracker 核心（announce/scrape/清理/快照）
  http_api.py — HTTP 路由、速率限制、响应编码、应用工厂
  udp.py      — UDP tracker 协议（BEP 15）与双栈 Socket 启动
  runtime.py  — 信号处理、后台循环、主入口

用法：python tracker.py
"""

import os
import sys

try:
    import aiohttp as _aiohttp  # noqa: F401
    import bencodepy as _bencodepy  # noqa: F401
    import orjson as _orjson  # noqa: F401
except ImportError as exc:
    sys.stderr.write(
        f"缺少依赖：{exc}。请执行: pip install -r requirements.txt\n"
    )
    raise

_ROOT = os.path.dirname(os.path.abspath(__file__))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from core import Tracker  # noqa: E402
from http_api import create_app  # noqa: E402
from metrics import MetricsCollector  # noqa: E402
from runtime import main  # noqa: E402

__all__ = ["Tracker", "MetricsCollector", "create_app", "main"]

if __name__ == "__main__":
    main()
