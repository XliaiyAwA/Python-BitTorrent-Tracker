# WebSocket Torrent Tracker 完善与复核计划

## 目标
在不引入新依赖、保持 Python 3.11 语法的前提下，完善 WebSocket tracker 的协议边界、连接生命周期、鉴权与抗滥用能力，修复已发现的 bug，并让默认配置、文档和测试与实现一致。

## 当前状态
- 代码、测试、文档已按上一轮批准方向落地：Origin 白名单、单 IP 连接上限、二进制帧 1003、offer 配对、answer 精确路由、owner 校验清理、鉴权失败帧、跳过 SQLite 持久化。
- 本轮只做复核与收尾；若任一验收失败，回到对应步骤修复，不改变已批准语义。

## 有序步骤
1. 审计 ws_tracker.py、config.py、http_api.py、core.py、metrics.py、tests 与文档，确认没有 Python 3.12+ 语法/API。
2. 复核协议边界：只接受 JSON 文本帧，二进制帧以 1003 关闭，非法 JSON 回 failure 帧且不断连，单帧受 WS_MAX_MESSAGE_SIZE 限制。
3. 复核 registry 与生命周期：全局/单 IP 上限、try_register 原子占位、unregister 幂等、重连接管 owner 校验、offer 一 peer 一 offer、answer 只发 to_peer_id、死链摘除。
4. 复核鉴权与 Origin：PROTECT_ANNOUNCE 缺 key 握手前 403；PROTECT_SCRAPE 缺 key 回 failure 帧；Origin 白名单不匹配 403，缺失 Origin 放行非浏览器客户端。
5. 复核配置与文档：默认模板和本地 tracker.toml 均含 6 个 WS 键；README 的配置表、迁移说明、协议与 403/503 语义一致；EVIDENCE 记录实测结果。
6. 运行单元/集成/配置测试，再跑全量回归、Python 3.11 AST、py_compile、smoke 和 TOML 解析。
7. 清理本轮测试产物，检查 git diff/status，输出最终报告。

## 验收检查（仓库根目录）

### 1. WS 定向测试
~~~bash
python -m pytest tests/test_ws_tracker.py tests/test_ws_integration.py tests/test_config_template.py -q -p no:cacheprovider --basetemp=.test_tmp/ws_origin_ip
~~~
预期：41 passed；仅有 aiohttp NotAppKeyWarning。

### 2. 全量回归
~~~bash
python -m pytest tests -q -p no:cacheprovider --basetemp=.test_tmp/ws_full5
~~~
预期：87 passed；不得出现失败。

### 3. Python 3.11 AST
~~~bash
python - <<'PY'
import ast
from pathlib import Path

skip = {
    ".git", ".test_tmp", "__pycache__", ".pytest_cache", ".tmp-pytest",
    "tmp-py", "tmp-py2", "ws_probe_h_3lytxd", "ws_smoke_4fanqzlb",
    "ws_smoke_20dp0ayf", "ws_smoke_67tt0ul2",
}
files = []
bad = []
for path in Path(".").rglob("*.py"):
    if skip.intersection(path.parts):
        continue
    if any(part.startswith(("ws_probe_", "ws_smoke_")) for part in path.parts):
        continue
    files.append(path)
    try:
        ast.parse(path.read_text(encoding="utf-8"), filename=str(path), feature_version=(3, 11))
    except SyntaxError as exc:
        bad.append((str(path), exc.lineno, exc.msg))
print("AST311_FILES", len(files))
print("AST311_BAD", len(bad))
for item in bad:
    print("BAD", item)
PY
~~~
预期：AST311_FILES 23，AST311_BAD 0。

### 4. 语法编译
~~~bash
python -m py_compile config.py ws_tracker.py http_api.py core.py metrics.py tests/test_ws_tracker.py tests/test_ws_integration.py tests/test_config_template.py
~~~
预期：exit code 0。

### 5. Smoke
~~~bash
python scripts/ws_smoke_test.py
~~~
预期：OFFER_FORWARDED、ANSWER_ROUTED、SCRAPE_OK、HTTP_SEES_0_WS_PEERS、WS_CLOSE_CLEANS、ALL_SMOKE_OK，exit code 0。

### 6. 配置解析
~~~bash
python -c "import tomllib; d=tomllib.load(open('tracker.toml','rb')); print(d['TRACKER_ENABLE_WEBSOCKET'], d['TRACKER_WS_MAX_OFFERS'], d['TRACKER_WS_MAX_CONNECTIONS'], d['TRACKER_WS_MAX_MESSAGE_SIZE'], d['TRACKER_WS_MAX_CONNECTIONS_PER_IP'], repr(d['TRACKER_WS_ALLOWED_ORIGINS']))"
~~~
预期：True 82 5000 65536 100 ''。

### 7. 代码卫生
~~~bash
git diff --check
git status --short
~~~
预期：diff check 无输出；status 只包含预期修改和新增文件。

### 8. 清理
~~~bash
rm -rf .test_tmp __pycache__ tests/__pycache__ scripts/__pycache__
~~~
不要删除因 Low IL ACL 锁定而无法删除的旧测试目录。

## 风险
- Windows 旧测试目录 .pytest_cache、.tmp-pytest、tmp-py、tmp-py2、ws_probe_h_3lytxd、ws_smoke_* 为 Low IL 锁定；裸 pytest 可能触发 PermissionError WinError 5，必须显式 pytest tests。
- 单 IP 上限默认 100 对 NAT/校园网共享出口可能过严，需要部署时调参；设为 0 在 registry 层表示不限制，但配置会被钳制为至少 1。
- Origin 只是浏览器安全边界，非浏览器客户端可伪造或省略；私有 Tracker 仍应启用 TRACKER_PROTECT_ANNOUNCE。
- 二进制帧改为 1003 关闭是行为变化；只发送二进制帧的旧客户端会被断开。
- wss 需要反向代理终止 TLS，Python 进程不管理证书。
- Python 3.11 约束要求避免 3.12+ 的 typing/async 新 API；AST 检查是硬门槛。
