# -*- coding: utf-8 -*-
"""配置模块：TOML 文件 + 环境变量（环境变量优先级更高）。

首次启动时若找不到 tracker.toml，会自动生成一份带注释的默认配置文件；
之后每次启动都会读取它。环境变量始终优先于 TOML 文件中的同名配置。
"""

import logging
import os
import struct
import sys
import tomllib
from typing import Any, Final

# ---------------------------------------------------------------------------
# 默认配置文件模板（首次启动自动生成）
# ---------------------------------------------------------------------------
# 注意：键名与下方 _env_* 读取逻辑使用的名字一一对应，改动时请保持同步。
_DEFAULT_CONFIG_TEMPLATE = """\
# =============================================================================
# BitTorrent Tracker 配置文件
# =============================================================================
# 本文件由程序首次启动时自动生成。所有配置项都可以通过同名环境变量覆盖，
# 环境变量的优先级高于本文件。布尔值可写 true/false，环境变量可写
# 1/true/yes/on（不区分大小写）。
#
# 修改本文件后需要重启 Tracker 才能生效。
# =============================================================================

# ---- 监听地址与端口 ---------------------------------------------------------
# 监听地址，0.0.0.0 表示监听所有网卡（含 IPv6 双栈）
TRACKER_IP = "0.0.0.0"
# HTTP (TCP) 端口
TRACKER_PORT = 6969
# UDP 端口，默认与 HTTP 端口相同
TRACKER_UDP_PORT = 6969

# ---- 日志 -------------------------------------------------------------------
# 日志级别：DEBUG / INFO / WARNING / ERROR
LOG_LEVEL = "INFO"

# ---- 时间间隔（秒） ---------------------------------------------------------
# 客户端两次 announce 的最小间隔
TRACKER_MIN_INTERVAL = 900
# 建议的 announce 间隔（不能小于 MIN_INTERVAL）
TRACKER_INTERVAL = 900
# peer 超过该时长未 announce 则视为过期剔除
TRACKER_PEER_TIMEOUT = 1800
# 过期 peer 的定期清理间隔
TRACKER_CLEANUP_INTERVAL = 120

# ---- 数据存储 ----------------------------------------------------------------
# SQLite 数据库文件路径
TRACKER_DB_FILE = "tracker_state.db"
# 旧版 JSON 状态文件路径（仅用于一次性迁移 / 导出备份）
TRACKER_DATA_FILE = "tracker_state.json"
# 内存变更批量落库的时间间隔（秒）
TRACKER_DB_FLUSH_INTERVAL = 3
# 内存变更达到该条数时立即触发落库
TRACKER_DB_FLUSH_BATCH = 5000
# 是否记录种子数/peer 数的历史采样（用于趋势统计）
TRACKER_DB_STATS_HISTORY = true
# 历史采样间隔（秒）
TRACKER_STATS_HISTORY_INTERVAL = 60
# 历史数据保留时长（秒），默认 7 天
TRACKER_STATS_HISTORY_RETENTION = 604800
# 定期强制落库 + WAL checkpoint 的间隔（秒）
TRACKER_AUTO_SAVE_INTERVAL = 300

# ---- 容量限制 ----------------------------------------------------------------
# 单个种子最多容纳的 peer 数
TRACKER_MAX_PEERS_PER_TORRENT = 1000
# Tracker 最多容纳的种子数
TRACKER_MAX_TORRENTS = 1000000
# 单次 announce 最多返回的 peer 数
TRACKER_MAX_NUMWANT = 200
# 单次 scrape 最多查询的 info_hash 数
TRACKER_MAX_SCRAPE_HASHES = 74
# 空 swarm 且无元数据的种子条目在内存+数据库中保留的闲置时长（秒）
TRACKER_COLD_TORRENT_TIMEOUT = 86400
# 空 swarm 且无元数据的种子条目在内存中的硬上限（超出后按最久未活动淘汰）
TRACKER_MAX_COLD_TORRENTS = 500000

# ---- 安全与认证 ----------------------------------------------------------------
# 管理 API 密钥。留空则禁用所有管理端点（/stats /save_state /shutdown 等）。
# 生产环境强烈建议设置一个足够长的随机字符串。
TRACKER_API_KEY = ""
# 是否对 announce 启用 API Key 保护（私有 Tracker 模式）
TRACKER_PROTECT_ANNOUNCE = false
# 是否对 scrape 启用 API Key 保护（私有 Tracker 模式）
TRACKER_PROTECT_SCRAPE = false
# 是否允许私有/内网 IP 加入 swarm
TRACKER_ALLOW_PRIVATE_IP = true
# 是否位于反向代理之后（信任 X-Forwarded-For / X-Real-IP 头）
TRACKER_BEHIND_PROXY = false
# 反向代理模式下允许信任 XFF/X-Real-IP 的直接对端 CIDR 白名单（逗号分隔）
TRACKER_TRUSTED_PROXIES = "127.0.0.1,::1"
# 是否对 /metrics 端点启用 API Key 保护（开启后需 X-API-Key 请求头）
TRACKER_PROTECT_METRICS = false
# 是否信任 HTTP announce 的 ip 查询参数（默认关闭，防止伪造他人 IP 污染 swarm）
TRACKER_ALLOW_IP_PARAM = false

# ---- 防 info_hash 洪水（单 IP 新建种子的速率限制） ------------------------------
# 令牌桶突发容量
TRACKER_NEW_HASH_BURST = 20
# 每小时补充的令牌数
TRACKER_NEW_HASH_PER_HOUR = 40
# 限速表最大条目数（超出后 LRU 淘汰）
TRACKER_NEW_HASH_MAX_ENTRIES = 100000

# ---- UDP 协议 ------------------------------------------------------------------
# UDP connection_id 的超时时长（秒）
TRACKER_UDP_CONNECTION_TIMEOUT = 120
# UDP 连接表的定期清理间隔（秒）
TRACKER_UDP_CONN_CLEANUP_INTERVAL = 30
# UDP 连接表的最大条目数
TRACKER_MAX_UDP_CONNECTIONS = 100000
# 单个 UDP 数据包的最大字节数
TRACKER_MAX_UDP_PACKET_SIZE = 4096
# UDP 处理任务（信号量外排队）的全局上限，超出后直接丢弃并计数
TRACKER_UDP_MAX_PENDING_TASKS = 2048
# HTTP 请求体的最大字节数
TRACKER_MAX_HTTP_BODY_SIZE = 65536

# ---- HTTP 速率限制（per-IP 令牌桶） ----------------------------------------------
HTTP_RATE_LIMIT_ENABLED = true
HTTP_RATE_LIMIT_RPS = 20
HTTP_RATE_LIMIT_BURST = 50
HTTP_RATE_LIMIT_MAX_ENTRIES = 200000

# ---- UDP 速率限制（per-IP 双令牌桶，防 DDoS） -------------------------------------
UDP_RATE_LIMIT_ENABLED = true
UDP_RATE_LIMIT_PACKET_PER_SEC = 20
UDP_RATE_LIMIT_CONNECT_PER_SEC = 2
UDP_RATE_LIMIT_BURST = 5
UDP_RATE_MAX_PENDING_PER_IP = 10
UDP_RATE_MAX_ENTRIES = 200000

# ---- WebSocket tracker（WebTorrent/WebRTC peer 接入） ------------------------------
# 是否启用 WebSocket tracker（挂载在 /announce 同一端口，通过 Upgrade 升级）
TRACKER_ENABLE_WEBSOCKET = true
# 单次 WS announce 最多接受的 offer 数（超出部分丢弃，参考实现上限 82）
TRACKER_WS_MAX_OFFERS = 82
# WS 并发连接数上限
TRACKER_WS_MAX_CONNECTIONS = 5000
# 单条 WS 文本消息的最大字节数
TRACKER_WS_MAX_MESSAGE_SIZE = 65536
# 每个 IP 的 WS 并发连接数上限（防止单 IP 占满连接池）
TRACKER_WS_MAX_CONNECTIONS_PER_IP = 100
# 浏览器 Origin 白名单（逗号分隔；留空表示不限制；非浏览器客户端可不带 Origin）
TRACKER_WS_ALLOWED_ORIGINS = ""
"""


# ---------------------------------------------------------------------------
# TOML 加载状态（logging 在导入期尚未配置，先记录、配置完成后统一输出）
# ---------------------------------------------------------------------------
_TOML_LOADED_FROM: str | None = None
_TOML_LOAD_ERROR: str | None = None
_TOML_CREATED_AT: str | None = None


def _candidate_paths(path: str) -> list[str]:
    """返回配置文件的候选查找路径。

    优先级：
      1. 环境变量 TRACKER_CONFIG 指定的路径（显式指定，唯一候选）
      2. 工作目录下的 tracker.toml
      3. 脚本（本模块）所在目录下的 tracker.toml
    """
    explicit = os.environ.get("TRACKER_CONFIG")
    if explicit:
        return [explicit]
    return [path, os.path.join(os.path.dirname(os.path.abspath(__file__)), path)]


def _create_default_config(candidates: list[str]) -> str | None:
    """按候选顺序依次尝试生成默认配置文件，返回成功生成的绝对路径。

    逐个候选尝试而不是只试第一个：以 / 之类不可写的目录为工作目录启动时，
    前一个候选会失败，程序仍能退回到脚本所在目录生成配置，而不是静默使用默认值。
    """
    for target in candidates:
        try:
            with open(target, "x", encoding="utf-8") as f:
                f.write(_DEFAULT_CONFIG_TEMPLATE)
            return os.path.abspath(target)
        except FileExistsError:
            # 并发或竞态下别的进程已创建，直接视为已存在
            return os.path.abspath(target) if os.path.exists(target) else None
        except OSError:
            continue
    return None


def _load_toml_config(path: str = "tracker.toml") -> dict[str, Any]:
    """加载 TOML 配置文件；文件不存在时自动生成默认配置并加载。

    解析失败不再静默：错误信息记录到 _TOML_LOAD_ERROR，待日志系统就绪后输出。
    """
    global _TOML_LOADED_FROM, _TOML_LOAD_ERROR, _TOML_CREATED_AT
    candidates = _candidate_paths(path)
    for p in candidates:
        try:
            with open(p, "rb") as f:
                cfg = tomllib.load(f)
        except FileNotFoundError:
            continue
        except tomllib.TOMLDecodeError as exc:
            # 配置文件存在但解析失败：明确记录，避免静默回退到默认值
            _TOML_LOAD_ERROR = f"TOML 配置文件 {p} 解析失败: {exc}"
            continue
        _TOML_LOADED_FROM = p
        return cfg

    # 所有候选位置都不存在：生成默认配置文件并加载之
    created = _create_default_config(candidates)
    if created is not None:
        _TOML_CREATED_AT = created
        try:
            with open(created, "rb") as f:
                cfg = tomllib.load(f)
            _TOML_LOADED_FROM = created
            return cfg
        except (OSError, tomllib.TOMLDecodeError):
            # 生成后读取失败属异常情况，回退到空配置（使用默认值）
            pass
    return {}


# 全局 TOML 配置快照（仅加载一次，环境变量覆盖）
_toml_cfg = _load_toml_config()




def _env_int_any(names: tuple[str, ...], default: int) -> int:
    """按顺序尝试多个配置名（用于统一 TRACKER_ 前缀并兼容旧名称）。"""
    for name in names:
        raw = os.environ.get(name)
        if raw is not None:
            try:
                return int(raw)
            except (ValueError, TypeError):
                pass
    for name in names:
        toml_val = _toml_cfg.get(name)
        if toml_val is not None:
            try:
                return int(toml_val)
            except (ValueError, TypeError):
                pass
    return default


def _env_bool_any(names: tuple[str, ...], default: bool) -> bool:
    """按顺序尝试多个配置名的布尔值读取。"""
    for name in names:
        raw = os.environ.get(name)
        if raw is not None:
            return raw.strip().lower() in ("1", "true", "yes", "on")
    for name in names:
        toml_val = _toml_cfg.get(name)
        if toml_val is not None:
            return bool(toml_val)
    return default


def _env_str_any(names: tuple[str, ...], default: str) -> str:
    """按顺序尝试多个配置名的字符串读取。"""
    for name in names:
        raw = os.environ.get(name)
        if raw is not None:
            return raw
    for name in names:
        toml_val = _toml_cfg.get(name)
        if toml_val is not None:
            return str(toml_val)
    return default


def _env_log_level(name: str, default: str = "INFO") -> int:
    raw = os.environ.get(name, "").strip().upper()
    if raw:
        return getattr(logging, raw, logging.INFO)
    toml_val = _toml_cfg.get(name)
    if toml_val:
        return getattr(logging, str(toml_val).strip().upper(), logging.INFO)
    return getattr(logging, default, logging.INFO)


IP: str = _env_str_any(("TRACKER_IP",), "0.0.0.0")
PORT: int = _env_int_any(("TRACKER_PORT",), 6969)
UDP_PORT: int = _env_int_any(("TRACKER_UDP_PORT",), PORT)

MIN_INTERVAL: int = _env_int_any(("TRACKER_MIN_INTERVAL", "MIN_INTERVAL"), 900)
INTERVAL: int = _env_int_any(("TRACKER_INTERVAL",), MIN_INTERVAL)
PEER_TIMEOUT: int = _env_int_any(("TRACKER_PEER_TIMEOUT", "PEER_TIMEOUT"), 1800)
DATA_FILE: str = _env_str_any(("TRACKER_DATA_FILE", "DATA_FILE"), "tracker_state.json")
CLEANUP_INTERVAL: int = _env_int_any(("TRACKER_CLEANUP_INTERVAL", "CLEANUP_INTERVAL"), 120)


DB_FILE: str = _env_str_any(("TRACKER_DB_FILE",), "tracker_state.db")
DB_FLUSH_INTERVAL: int = _env_int_any(("TRACKER_DB_FLUSH_INTERVAL",), 3)
DB_FLUSH_BATCH: int = _env_int_any(("TRACKER_DB_FLUSH_BATCH",), 5000)
DB_STATS_HISTORY: bool = _env_bool_any(("TRACKER_DB_STATS_HISTORY",), True)
STATS_HISTORY_INTERVAL: int = _env_int_any(("TRACKER_STATS_HISTORY_INTERVAL",), 60)
STATS_HISTORY_RETENTION: int = _env_int_any(
    ("TRACKER_STATS_HISTORY_RETENTION",), 7 * 86400
)
# 定期强制落库 + WAL checkpoint 的间隔（秒）
AUTO_SAVE_INTERVAL: int = _env_int_any(
    ("TRACKER_AUTO_SAVE_INTERVAL", "AUTO_SAVE_INTERVAL"), 300
)

MAX_PEERS_PER_TORRENT: int = _env_int_any(
    ("TRACKER_MAX_PEERS_PER_TORRENT", "MAX_PEERS_PER_TORRENT"), 1000
)
MAX_TORRENTS: int = _env_int_any(("TRACKER_MAX_TORRENTS", "MAX_TORRENTS"), 1_000_000)
MAX_NUMWANT: int = _env_int_any(("TRACKER_MAX_NUMWANT", "MAX_NUMWANT"), 200)
MAX_SCRAPE_HASHES: int = _env_int_any(("TRACKER_MAX_SCRAPE_HASHES",), 74)
ENABLE_WEBSOCKET: bool = _env_bool_any(
    ("TRACKER_ENABLE_WEBSOCKET", "ENABLE_WEBSOCKET"), True
)
WS_MAX_OFFERS: int = _env_int_any(
    ("TRACKER_WS_MAX_OFFERS", "WS_MAX_OFFERS"), 82
)
WS_MAX_CONNECTIONS: int = _env_int_any(
    ("TRACKER_WS_MAX_CONNECTIONS", "WS_MAX_CONNECTIONS"), 5000
)
WS_MAX_MESSAGE_SIZE: int = _env_int_any(
    ("TRACKER_WS_MAX_MESSAGE_SIZE", "WS_MAX_MESSAGE_SIZE"), 65536
)
WS_MAX_CONNECTIONS_PER_IP: int = _env_int_any(
    ("TRACKER_WS_MAX_CONNECTIONS_PER_IP", "WS_MAX_CONNECTIONS_PER_IP"), 100
)
WS_ALLOWED_ORIGINS: tuple[str, ...] = tuple(
    part.strip()
    for part in _env_str_any(
        ("TRACKER_WS_ALLOWED_ORIGINS", "WS_ALLOWED_ORIGINS"), ""
    ).split(",")
    if part.strip()
)
# 空 swarm 且无元数据的种子条目的闲置保留（淘汰）配置
COLD_TORRENT_TIMEOUT: int = _env_int_any(("TRACKER_COLD_TORRENT_TIMEOUT",), 86400)
MAX_COLD_TORRENTS: int = _env_int_any(("TRACKER_MAX_COLD_TORRENTS",), 500_000)
# 单 peer 传输量上限：取 SQLite INTEGER 上界（2^63-1），
# 防止超大值污染统计或导致落库 OverflowError
MAX_TRANSFER_VALUE: int = (1 << 63) - 1

API_KEY: str = _env_str_any(("TRACKER_API_KEY",), "")
PROTECT_ANNOUNCE: bool = _env_bool_any(("TRACKER_PROTECT_ANNOUNCE",), False)
PROTECT_SCRAPE: bool = _env_bool_any(("TRACKER_PROTECT_SCRAPE",), False)
ALLOW_PRIVATE_IP: bool = _env_bool_any(("TRACKER_ALLOW_PRIVATE_IP",), True)
BEHIND_PROXY: bool = _env_bool_any(("TRACKER_BEHIND_PROXY",), False)
# 是否信任 HTTP announce 的 ip 查询参数（默认关闭，防止伪造他人 IP 污染 swarm）
ALLOW_IP_PARAM: bool = _env_bool_any(("TRACKER_ALLOW_IP_PARAM",), False)
# 可信代理 CIDR 白名单（逗号分隔）；解析在 http_api 完成
TRUSTED_PROXY_CIDRS: str = _env_str_any(("TRACKER_TRUSTED_PROXIES",), "127.0.0.1,::1")
# 是否对 /metrics 端点启用 API Key 保护
PROTECT_METRICS: bool = _env_bool_any(("TRACKER_PROTECT_METRICS",), False)

# 防 info_hash 洪水：单 IP 新建种子的 Token Bucket（突发容量 + 每小时补充速率）
NEW_HASH_BURST: int = _env_int_any(("TRACKER_NEW_HASH_BURST",), 20)
NEW_HASH_PER_HOUR: int = _env_int_any(("TRACKER_NEW_HASH_PER_HOUR",), 40)
NEW_HASH_RATE_PER_SEC: float = max(1, NEW_HASH_PER_HOUR) / 3600.0
NEW_HASH_MAX_ENTRIES: int = _env_int_any(("TRACKER_NEW_HASH_MAX_ENTRIES",), 100_000)

UDP_CONNECTION_TIMEOUT: int = _env_int_any(
    ("TRACKER_UDP_CONNECTION_TIMEOUT", "UDP_CONNECTION_TIMEOUT"), 120
)
UDP_CONN_CLEANUP_INTERVAL: int = _env_int_any(
    ("TRACKER_UDP_CONN_CLEANUP_INTERVAL", "UDP_CONN_CLEANUP_INTERVAL"), 30
)
MAX_UDP_CONNECTIONS: int = _env_int_any(
    ("TRACKER_MAX_UDP_CONNECTIONS", "MAX_UDP_CONNECTIONS"), 100_000
)
# UDP 处理任务（信号量外排队）的全局上限
UDP_MAX_PENDING_TASKS: int = _env_int_any(("TRACKER_UDP_MAX_PENDING_TASKS",), 2048)

MAX_UDP_PACKET_SIZE: int = _env_int_any(("TRACKER_MAX_UDP_PACKET_SIZE", "MAX_UDP_PACKET_SIZE"), 4096)
MAX_HTTP_BODY_SIZE: int = _env_int_any(("TRACKER_MAX_HTTP_BODY_SIZE", "MAX_HTTP_BODY_SIZE"), 65536)

# HTTP 速率限制
HTTP_RATE_LIMIT_ENABLED: bool = _env_bool_any(("HTTP_RATE_LIMIT_ENABLED",), True)
HTTP_RATE_LIMIT_RPS: int = max(1, _env_int_any(("HTTP_RATE_LIMIT_RPS",), 20))
HTTP_RATE_LIMIT_BURST: int = max(1, _env_int_any(("HTTP_RATE_LIMIT_BURST",), 50))
HTTP_RATE_LIMIT_MAX_ENTRIES: int = max(1, _env_int_any(("HTTP_RATE_LIMIT_MAX_ENTRIES",), 200_000))

# UDP 速率限制（双令牌桶：数据包桶 + connect 桶 + 并发上限）
UDP_RATE_LIMIT_ENABLED: bool = _env_bool_any(("UDP_RATE_LIMIT_ENABLED",), True)
UDP_RATE_LIMIT_PACKET_PER_SEC: int = max(
    1, _env_int_any(("UDP_RATE_LIMIT_PACKET_PER_SEC", "UDP_RATE_LIMIT_RPS"), 20)
)
UDP_RATE_LIMIT_CONNECT_PER_SEC: int = max(
    1, _env_int_any(("UDP_RATE_LIMIT_CONNECT_PER_SEC",), 2)
)
UDP_RATE_LIMIT_BURST: int = max(1, _env_int_any(("UDP_RATE_LIMIT_BURST",), 5))
UDP_RATE_MAX_PENDING_PER_IP: int = max(
    1, _env_int_any(("UDP_RATE_MAX_PENDING_PER_IP",), 10)
)
UDP_RATE_MAX_ENTRIES: int = max(
    1, _env_int_any(("UDP_RATE_MAX_ENTRIES", "UDP_RATE_LIMIT_MAX_ENTRIES"), 200_000)
)
# 兼容别名
UDP_RATE_LIMIT_RPS: int = UDP_RATE_LIMIT_PACKET_PER_SEC
UDP_RATE_LIMIT_MAX_ENTRIES: int = UDP_RATE_MAX_ENTRIES

UDP_MTU: int = 1400
UDP_ANNOUNCE_HDR_SIZE: int = 20

# 预编译 struct（避免热路径重复解析格式串）
COMPACT4_STRUCT = struct.Struct("!4sH")
COMPACT6_STRUCT = struct.Struct("!16sH")
UDP_CONNECT_RESPONSE = struct.Struct("!IIQ")
UDP_ANNOUNCE_HEADER = struct.Struct("!IIIII")
UDP_ERROR_HEADER = struct.Struct("!II")
UDP_SCRAPE_HEADER = struct.Struct("!II")
UDP_SCRAPE_STATS = struct.Struct("!III")
UDP_ANNOUNCE_REQUEST = struct.Struct("!20s20sQQQIIiiH")

UDP_PROTOCOL_ID: int = 0x41727101980
ACTION_CONNECT: int = 0
ACTION_ANNOUNCE: int = 1
ACTION_SCRAPE: int = 2
ACTION_ERROR: int = 3

UINT32_MAX: int = 0xFFFFFFFF
SENTINEL_HUGE: Final[int] = (1 << 63) - 1

# 配置合理性校验
if MIN_INTERVAL <= 0:
    MIN_INTERVAL = 900
if INTERVAL < MIN_INTERVAL:
    INTERVAL = MIN_INTERVAL
if MAX_UDP_CONNECTIONS <= 0:
    MAX_UDP_CONNECTIONS = 100_000
if not (1 <= PORT <= 65535):
    PORT = 6969
if not (1 <= UDP_PORT <= 65535):
    UDP_PORT = PORT

# 防止 0/负数导致忙循环或语义错误
MIN_INTERVAL = max(1, MIN_INTERVAL)
INTERVAL = max(MIN_INTERVAL, INTERVAL)
PEER_TIMEOUT = max(1, PEER_TIMEOUT)
CLEANUP_INTERVAL = max(1, CLEANUP_INTERVAL)
DB_FLUSH_INTERVAL = max(1, DB_FLUSH_INTERVAL)
DB_FLUSH_BATCH = max(100, DB_FLUSH_BATCH)
STATS_HISTORY_INTERVAL = max(10, STATS_HISTORY_INTERVAL)
STATS_HISTORY_RETENTION = max(3600, STATS_HISTORY_RETENTION)
AUTO_SAVE_INTERVAL = max(1, AUTO_SAVE_INTERVAL)
UDP_CONNECTION_TIMEOUT = max(1, UDP_CONNECTION_TIMEOUT)
UDP_CONN_CLEANUP_INTERVAL = max(1, UDP_CONN_CLEANUP_INTERVAL)
MAX_PEERS_PER_TORRENT = max(1, MAX_PEERS_PER_TORRENT)
MAX_TORRENTS = max(1, MAX_TORRENTS)
MAX_NUMWANT = max(1, MAX_NUMWANT)
MAX_SCRAPE_HASHES = max(1, MAX_SCRAPE_HASHES)
WS_MAX_OFFERS = max(1, WS_MAX_OFFERS)
WS_MAX_CONNECTIONS = max(1, WS_MAX_CONNECTIONS)
WS_MAX_MESSAGE_SIZE = max(256, WS_MAX_MESSAGE_SIZE)
WS_MAX_CONNECTIONS_PER_IP = max(1, WS_MAX_CONNECTIONS_PER_IP)
NEW_HASH_BURST = max(1, NEW_HASH_BURST)
COLD_TORRENT_TIMEOUT = max(60, COLD_TORRENT_TIMEOUT)
MAX_COLD_TORRENTS = max(1, MAX_COLD_TORRENTS)
UDP_MAX_PENDING_TASKS = max(16, UDP_MAX_PENDING_TASKS)

VALID_EVENTS: frozenset[str] = frozenset({"started", "completed", "stopped"})
UDP_EVENT_MAP: dict[int, str | None] = {0: None, 1: "completed", 2: "started", 3: "stopped"}

# compact 参数真值集合（小写）— BEP 23 仅规定 "1"，但部分客户端发送其他真值
COMPACT_TRUTHY: frozenset[bytes] = frozenset({b"1", b"true", b"yes", b"on"})


# ---------------------------------------------------------------------------
# 日志
# ---------------------------------------------------------------------------
# Windows 控制台默认编码常为 GBK/CP936，会让中文日志显示为乱码。
# 这里主动把标准输出/错误流切换为 UTF-8；不支持 reconfigure 的流
# （如被重定向到非文本对象）直接跳过，不影响其他平台。
def _force_utf8_streams() -> None:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, OSError, ValueError):
            pass


_force_utf8_streams()

logging.basicConfig(
    level=_env_log_level("LOG_LEVEL", "INFO"),
    format="%(asctime)s - %(levelname)s - %(message)s",
)
logger = logging.getLogger("tracker")

# 输出导入期记录的 TOML 加载结果（此时日志系统才刚就绪）
if _TOML_CREATED_AT:
    logger.info("未找到配置文件，已生成默认配置: %s", _TOML_CREATED_AT)
if _TOML_LOAD_ERROR:
    logger.warning("%s（已回退到默认值/环境变量）", _TOML_LOAD_ERROR)
elif _TOML_LOADED_FROM and not _TOML_CREATED_AT:
    logger.info("已加载 TOML 配置: %s", _TOML_LOADED_FROM)

# 校验 LOG_LEVEL 配置值是否有效
_log_level_raw = os.environ.get("LOG_LEVEL", "") or str(_toml_cfg.get("LOG_LEVEL", ""))
if _log_level_raw.strip() and not hasattr(logging, _log_level_raw.strip().upper()):
    logger.warning("无效的 LOG_LEVEL 配置 %r，已回退到 INFO", _log_level_raw)
