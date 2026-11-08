# -*- coding: utf-8 -*-
"""运行时：信号处理、后台循环、HTTP/UDP 服务启动与优雅关闭。"""

import asyncio
import logging
import signal
import time
from collections.abc import Callable

from aiohttp import web

from config import (
    API_KEY,
    AUTO_SAVE_INTERVAL,
    DB_STATS_HISTORY,
    IP,
    PEER_TIMEOUT,
    PORT,
    PROTECT_ANNOUNCE,
    PROTECT_SCRAPE,
    STATS_HISTORY_INTERVAL,
    STATS_HISTORY_RETENTION,
    UDP_PORT,
)
from core import Tracker
from http_api import create_app, get_shutdown_event
from metrics import MetricsCollector
from udp import setup_udp_server

logger = logging.getLogger("tracker")


# ---------------------------------------------------------------------------
# 信号处理与后台维护循环
# ---------------------------------------------------------------------------
def _setup_signal_handlers(
    loop: asyncio.AbstractEventLoop,
    shutdown_event: asyncio.Event,
    on_shutdown: Callable[[], None] | None = None,
) -> None:
    def _trigger(sig: int) -> None:
        logger.info("收到信号 %d，准备优雅关闭…", sig)
        if on_shutdown:
            on_shutdown()
        if not shutdown_event.is_set():
            shutdown_event.set()

    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, _trigger, sig)
        except (NotImplementedError, RuntimeError, ValueError):
            # Windows 等不支持 add_signal_handler 的平台：通过 call_soon_threadsafe 唤醒事件循环
            try:
                signal.signal(
                    sig,
                    lambda s, _f: loop.call_soon_threadsafe(_trigger, int(s)),
                )
            except (ValueError, OSError):
                logger.debug("无法注册信号处理器 %d（非主线程环境）", sig)


async def _auto_save_loop(
    tracker: Tracker,
    metrics: MetricsCollector,
    shutdown_event: asyncio.Event,
) -> None:
    """定期强制落库并执行 WAL checkpoint。"""
    while not shutdown_event.is_set():
        try:
            await asyncio.wait_for(shutdown_event.wait(), timeout=AUTO_SAVE_INTERVAL)
            break
        except asyncio.TimeoutError:
            pass
        try:
            await tracker.save_state(metrics)
        except Exception:
            logger.exception("自动保存失败")


async def _metrics_refresh_loop(
    tracker: Tracker,
    metrics: MetricsCollector,
    shutdown_event: asyncio.Event,
) -> None:
    """定期刷新 gauge 类指标（活跃种子数 / 活跃 peer 数）。"""
    while not shutdown_event.is_set():
        try:
            await asyncio.wait_for(shutdown_event.wait(), timeout=15)
            break
        except asyncio.TimeoutError:
            pass
        try:
            cutoff_mono = time.monotonic() - PEER_TIMEOUT
            async with tracker.lock:
                torrents = len(tracker.torrents)
                peers = sum(
                    sum(1 for p in pdict.values() if p.mono_seen >= cutoff_mono)
                    for pdict in tracker.torrents.values()
                )
            metrics.set_torrents(torrents)
            metrics.set_peers(peers)
        except Exception:
            logger.exception("指标刷新失败")


async def _stats_history_loop(
    tracker: Tracker,
    shutdown_event: asyncio.Event,
) -> None:
    """定期采样各种子的 seeders/leechers 写入 stats_history 表。"""
    if not DB_STATS_HISTORY:
        return
    while not shutdown_event.is_set():
        try:
            await asyncio.wait_for(shutdown_event.wait(), timeout=STATS_HISTORY_INTERVAL)
            break
        except asyncio.TimeoutError:
            pass
        try:
            rows = await tracker.snapshot_swarm_stats()
            if rows:
                cutoff = time.time() - STATS_HISTORY_RETENTION
                await asyncio.to_thread(
                    tracker.store.insert_stats_history_sync, rows, cutoff
                )
        except Exception:
            logger.exception("stats_history 采样失败")


# ---------------------------------------------------------------------------
# 主入口
# ---------------------------------------------------------------------------
async def _main() -> None:
    shutdown_event = get_shutdown_event()
    loop = asyncio.get_running_loop()

    tracker = Tracker()
    metrics = MetricsCollector()
    await tracker.initialize(metrics)

    # 初始化启动时的初始 gauge 值
    metrics.set_torrents(len(tracker.torrents))
    metrics.set_peers(sum(len(s) for s in tracker.torrents.values()))

    udp_protocol = await setup_udp_server(
        IP, UDP_PORT, tracker, metrics, shutdown_event
    )

    app = create_app(tracker=tracker, metrics=metrics)
    runner = web.AppRunner(app, access_log=None)
    await runner.setup()
    try:
        site = web.TCPSite(runner, IP, PORT)
        await site.start()
    except Exception:
        await runner.cleanup()
        if udp_protocol.transport is not None:
            udp_protocol.transport.close()
        await tracker.close(metrics)
        raise

    logger.info(
        "Tracker 服务端运行于 %s:%d (HTTP:%d + UDP:%d，统一 asyncio 事件循环)",
        IP,
        PORT,
        PORT,
        UDP_PORT,
    )
    if API_KEY:
        logger.info("管理端点已启用 API 密钥认证")
        if PROTECT_ANNOUNCE:
            logger.info("Announce 端点已启用 API Key 保护（私有模式）")
        if PROTECT_SCRAPE:
            logger.info("Scrape 端点已启用 API Key 保护（私有模式）")
    else:
        logger.warning(
            "API 密钥未设置：/stats、/save_state、/export_state、/shutdown、/add_torrent_info 已禁用！"
        )

    _setup_signal_handlers(loop, shutdown_event)

    try:
        async with asyncio.TaskGroup() as tg:
            background_tasks = [
                tg.create_task(udp_protocol.cleanup_connections_loop()),
                tg.create_task(tracker.cleanup_loop()),
                tg.create_task(tracker.db_flush_loop()),
                tg.create_task(_auto_save_loop(tracker, metrics, shutdown_event)),
                tg.create_task(_metrics_refresh_loop(tracker, metrics, shutdown_event)),
                tg.create_task(_stats_history_loop(tracker, shutdown_event)),
            ]
            await shutdown_event.wait()
            await tracker.stop()
            for task in background_tasks:
                task.cancel()
    except* asyncio.CancelledError:
        pass
    except* Exception as eg:
        for exc in eg.exceptions:
            logger.error("后台任务异常退出：%s", exc)

    logger.info("正在关闭…")
    await tracker.stop()

    try:
        await tracker.cleanup_once()
        await udp_protocol.cleanup_connections()
        metrics.set_udp_connections(len(udp_protocol.connections))
    except Exception:
        logger.exception("关闭前清理异常")

    await runner.cleanup()
    if udp_protocol.transport is not None:
        udp_protocol.transport.close()

    await tracker.close(metrics)
    logger.info("Tracker 已停止。")


def main() -> None:
    """同步入口，供 python tracker.py 调用。"""
    try:
        asyncio.run(_main())
    except KeyboardInterrupt:
        pass
    finally:
        logger.info("进程退出。")


if __name__ == "__main__":
    main()
