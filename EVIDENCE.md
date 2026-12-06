# EVIDENCE — WebSocket torrent 支持（执行前事实清单）

## 协议事实（bittorrent-tracker@11.2.2 服务端源码，unpkg 抓取核对）
- ✅可命令 WS 帧为 JSON 文本；action ∈ announce|scrape；失败回 {"failure reason": msg}，连接不断开。
- ✅可命令 info_hash/peer_id 为 20 字节二进制字符串（JS hex2bin/每字符一字节）；响应回传 hex2bin 形式。Python 侧 latin-1 编解码等价。
- ✅可命令 announce 响应：{action, info_hash, interval=ceil(intervalMs/1000/5), complete, incomplete, downloaded}；不含 peers 数组（发现靠 offer/answer 转发）；answer 型 announce 不回发响应。
- ✅可命令 offers[{offer,offer_id}] 显式携带才有；numwant=offers.length；MAX_ANNOUNCE_PEERS=82 截断，多余 offer 丢弃。
- ✅可命令 offer 转发：对 swarm 内同 transport peer（排除发起者）逐个单发 {action:'announce', offer, offer_id, peer_id:<发起者二进制串>, info_hash}。
- ✅可命令 answer 路由：按 to_peer_id 查目标 socket 发 {action:'announce', answer, offer_id, peer_id:<发起者>, info_hash}；目标缺失仅 warning 不回包。
- ✅可命令 scrape 响应：{action:'scrape', files:{<info_hash二进制串>: {complete, incomplete, downloaded}}}。
- ✅可命令 left：Number 且 >=0 取 floor，否则（null/缺省/NaN）Infinity → 按 leecher 计。
- ✅可命令 WS peer 生命周期 = 连接生命周期；连接关闭时按 socket.infoHashes 从所有 swarm 摘除。
- ✅可命令 WS peer 的 ip/port 取自 upgrade 请求的 remoteAddress/remotePort。
- ✅可命令 transport 隔离：WS peer 不会混入 HTTP/UDP 响应，反之亦然。

## 仓库事实（grep/读文件核对）
- ✅可命令 core.announce 签名 (core.py:509-520)，8 个位置参数 + numwant=50；返回 (stats, peers, err)。
- ✅可命令 peer 过滤在锁外 (core.py:655-659)：mono_seen>=cutoff 且 port>0 且 peer_id != 自己。
- ✅可命令 core.scrape (core.py:666-681) 返回 {ih: {b"seeders", b"completed", b"leechers"}}。
- ✅可命令 Peer frozen+slots dataclass (models.py:40-51)，尾部字段均有默认值，可安全追加默认字段。
- ✅可命令 HTTP announce 响应 interval (http_api.py:401-402) 用 config.INTERVAL/MIN_INTERVAL。
- ✅可命令 UDP 调用点 (udp.py:460) 8 个位置参数，不传 transport → 默认值须与 HTTP 一致（"p2p"），HTTP/UDP 互通、WS 隔离。
- ✅可命令 config 双处同步：_DEFAULT_CONFIG_TEMPLATE (config.py:19-138) + 模块常量区；校验钳制区在 config.py:396-418。
- ✅可命令 metrics.MetricsCollector (metrics.py:11-219)：inc_announce/inc_scrape 按 protocol dict 动态 get(protocol,0)+1；render 固定循环 ("http","udp")；observe_duration 对新 endpoint 会 KeyError，须在 __init__ 字典加键；load_snapshot_json 固定循环 ("http","udp")。
- ✅可命令 /announce 为 @routes.get (http_api.py:305)，aiohttp 同 (GET,/announce) 不能双注册 → 在 handler 首行按 Upgrade 头分流。
- ✅可命令 create_app (http_api.py:637-650) 注入 app["tracker"]/app["metrics"]/app["http_port"]；可注入自定义 tracker 便于测试。
- ✅可命令 conftest.py 仅设 sys.path；测试模式 = monkeypatch core.DB_FILE/DATA_FILE/DB_FLUSH_BATCH/ALLOW_PRIVATE_IP 后直接 core.Tracker()（test_announce.py:13-17）。
- ✅可命令 requirements-dev 仅 pytest>=8.0，无 pytest-asyncio → 异步测试用 asyncio.run 包装。
- ✅可命令 storage peers 表列 (info_hash,peer_id,ip,port,last_seen,uploaded,downloaded,left)，PK(info_hash,peer_id) (storage.py:20-22,91-100)；Peer 增加内存字段不影响持久化列。
- 🤷→✅ MAX_SCRAPE_HASHES 常量名与 UDP 调用尾部：本轮 grep 确认（见 P0-EXEC C5 前置探针）。

## 设计决策（含理由）
- transport 维度取二值："p2p"（默认，HTTP/UDP 互见互通）与 "ws"（WebTorrent 隔离）——因为 BitTorrent 经典 peer 本就跨 HTTP/UDP 同 swarm，参考实现的隔离语义只针对 WebRTC。
- WS peer 复用 core swarm（计数/洪水限速/completed 事件/空 swarm GC 免费获得），但 core.py:632-637 仅 transport != "ws" 才 storage.queue_peer（socket 生命周期短、重启无意义）；p2p peer 被同 peer_id 的 WS 连接替换时 queue_del_peer 清掉旧持久化行。关闭清理用 event="stopped" 走既有摘除路径，并用 registry owner 校验防止误删重连后的新连接。
- 注册表 app 级懒创建（app["ws_registry"]），键 (info_hash, peer_id)→conn，unbind 带 conn 身份校验防同 peer_id 重连误删。

## 3.11 语法核查与 ws_tracker 完善（第二轮实测证据）
- 语法核查：`ast.parse(src, feature_version=(3, 11))` 全仓 23 个 .py 全部通过（AST311_BAD=0，23 含核查脚本自身）；核心 8 文件（core.py/http_api.py/udp.py/ws_tracker.py/models.py/metrics.py/config.py/storage.py）py_compile 通过。仓库本就 3.11 兼容，无降级改写需求；运行时 API 维度 grep（itertools.batched / sys.monitoring / typing.override / TypeAliasType / Path.splitroot）无命中。核查脚本 scripts/_ast311_scan.py 已按计划删除；等价可复现命令：`python -c "import ast,pathlib; [ast.parse(p.read_text(encoding='utf-8'), feature_version=(3,11)) for p in pathlib.Path().rglob('*.py')]; print('AST311_OK')"`。
- ws_tracker.py 完善 4 处：:21/:36 `TYPE_CHECKING` 前向引用（Tracker/MetricsCollector 注解，避免运行时循环导入）；:178 json.JSONDecodeError 包裹 → `raise _WSFailure("Invalid JSON payload") from exc`（非法 JSON 回 failure reason 帧且不断连）；:313 offer 转发 send_str 死连保护（ConnectionResetError → logger.warning + registry.unbind（conn 身份校验防误删重绑新连接）+ set_ws_connections + break）；:356 scrape `result.get(ih, empty)`（未知 info_hash 返回全 0，不 KeyError）。
- 新增 3 用例：tests/test_ws_tracker.py:319 test_ws_invalid_json_failure_frame、:336 test_ws_forward_offer_dead_peer_skipped（DeadWS.send_str 抛 ConnectionResetError）、:366 test_ws_scrape_unknown_hash_defaults。
- 回归实测：targeted `-k "invalid_json or dead_peer or unknown_hash"` → 3 passed, 12 deselected（exit 0）；全量 `python -m pytest --basetemp=tmp-py3 -p no:cacheprovider -q` → 61 passed, 0 failed in 0.86s（4 warnings 均为 aiohttp NotAppKeyWarning：http_api.py:657 `app["ws_registry"]` 建议 AppKey，外观性遗留）；冒烟 scripts/ws_smoke_test.py → 5/5 标记（OFFER_FORWARDED/ANSWER_ROUTED/SCRAPE_OK/HTTP_SEES_0_WS_PEERS/WS_CLOSE_CLEANS）+ ALL_SMOKE_OK，exit 0。
- 环境事实：`.tmp-pytest/`、`tmp-py/`、`tmp-py2/` 为低完整性（Low IL）锁定空目录（icacls：Mandatory Label\Low，删除报 WinError 5），pytest 清 basetemp 失败根因即此 → basetemp 改用 `tmp-py3`（命中 .gitignore `tmp-py*/`）。本轮结束 tmp-py3 已删除；三个锁定目录留待用户以管理员权限手动删除（均为空且已被 gitignore 覆盖）。

## 2026-12-06 WS 第三轮完善实测证据（相对上一轮）
- offer 语义修正：改为“一 peer 一 offer”配对（zip(peers, valid_offers)），不再把每个 offer 广播给每个 peer；超过候选 peer 数或 WS_MAX_OFFERS 的 offer 丢弃。answer 型 announce 不回响应，只按 to_peer_id 路由；目标死链时静默丢弃并摘除 registry。
- 注册表/生命周期：同一 peer_id 被新连接接管时，旧连接 _cleanup / rebind 的 owner 校验避免误删新连接；WS peer 不写 storage.queue_peer（core.py:632-637），p2p→ws 时 queue_del_peer 清旧行。
- 鉴权/配置：/announce WS 分支在 TRACKER_PROTECT_ANNOUNCE=true 且无/错 key 时握手前返回 403；TRACKER_PROTECT_SCRAPE 的握手错误通过 WSSession(scrape_error=...) 回 failure 帧。默认模板含 4 个 WS 键；本地 tracker.toml 已补；已存在的旧文件不会被自动改写。
- 单元测试 tests/test_ws_tracker.py：30 passed（原 15 + 新 15；覆盖 offer 配对/上限/不广播、answer 缺 to_peer_id/死目标、left 溢出/False、cleanup/rebind 接管、响应先于 offer 转发、持久化跳过、registry 连接上限、scrape 鉴权失败）。
- 集成测试 tests/test_ws_integration.py：4 passed（真实 ws 握手 + 非法 JSON 后继续 + 关闭后 registry/gauge 归零；连接上限 503 与关闭释放；PROTECT_ANNOUNCE 403/成功；PROTECT_SCRAPE failure/成功）。
- 配置测试 tests/test_config_template.py：3 passed（模板含 WS 键、_create_default_config 写出并 tomllib 解析、已存在文件不覆盖）；本地 tracker.toml 解析 True/82/5000/65536。
- 回归：python -m pytest tests -q -p no:cacheprovider --basetemp=.test_tmp/ws_full2 => 83 passed, 20 warnings（均为 aiohttp NotAppKeyWarning）；全仓 AST feature_version=(3,11) 24 files / AST311_BAD 0；py_compile 8 文件通过；scripts/ws_smoke_test.py 5/5 标记 + ALL_SMOKE_OK。
- 注意：直接 pytest 根目录会被旧目录 .pytest_cache/.tmp-pytest/tmp-py/tmp-py2/ws_probe_h_3lytxd/ws_smoke_4fanqzlb/ws_smoke_20dp0ayf/ws_smoke_67tt0ul2 干扰（PermissionError WinError 5）；应显式 pytest tests。上述目录均为测试产物且已被 gitignore；其中 .pytest_cache/.tmp-pytest/tmp-py/tmp-py2/ws_probe_h_3lytxd/ws_smoke_4fanqzlb 为 Low IL 锁定，ws_smoke_20dp0ayf/ws_smoke_67tt0ul2 虽 ACL 显示 admin F 但 Mandatory Label Low NW 仍拒绝删除；普通权限删不掉，保留给管理员。

## 2026-12-06 WS 第四轮：工程建议对照加固实测证据
- 采纳 Origin 白名单：config.py 新增 TRACKER_WS_ALLOWED_ORIGINS（默认空=不限制，逗号分隔）；ws_tracker.py:_origin_allowed 对协议/主机大小写和末尾斜杠做归一化；handle_ws_announce 在 try_register 前对不在白名单的 Origin 返回 403 "WebSocket origin not allowed"；缺失 Origin 放行非浏览器客户端，README 建议私有 Tracker 同时启用 TRACKER_PROTECT_ANNOUNCE。
- 采纳 per-IP 连接上限：config.py 新增 TRACKER_WS_MAX_CONNECTIONS_PER_IP（默认 100）；WSRegistry 增加 _active_by_ip，try_register 先检查全局再检查单 IP，unregister 幂等递减；超限沿用 503；同一 socket 多 info_hash 仍只占一个连接名额。
- 协议收紧：WSSession.run 对 BINARY 记录 warning 后 ws.close(code=1003, message=b"Text frames only")；TEXT 行为不变，非法 JSON 仍回 failure 帧不断连（与参考实现一致）。
- 测试：tests/test_ws_tracker.py 增 test_ws_registry_per_ip_connection_limit（31 passed）；tests/test_ws_integration.py 增 test_ws_origin_allowlist、test_connection_cap_per_ip_counts_sockets_and_releases、test_binary_frame_closes_with_1003（7 passed）；tests/test_config_template.py 断言新增 2 键（3 passed）；targeted 41 passed；全量 python -m pytest tests => 87 passed, 32 warnings（均为 aiohttp NotAppKeyWarning）；AST feature_version=(3,11) 23 files / BAD 0；py_compile 8 文件通过；scripts/ws_smoke_test.py 5/5 标记 + ALL_SMOKE_OK；本地 tracker.toml 解析出 6 个 WS 键（True/82/5000/65536/100/空字符串）。
- 未采纳/延后：每连接消息令牌桶、peer TTL 宽限、待处理 offer 过期（当前为即时转发，无队列）、swarm/relay 细粒度指标、优雅 drain；这些属于生产化增强，需单独设计，避免改变 WebTorrent 参考协议行为。
- 配置/文档：默认模板与本地 tracker.toml 均补 TRACKER_WS_MAX_CONNECTIONS_PER_IP=100、TRACKER_WS_ALLOWED_ORIGINS=""；README 增配置表、Origin/per-IP/TLS 说明与二进制帧关闭语义。
