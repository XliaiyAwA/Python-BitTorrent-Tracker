# Python-BitTorrent-Tracker

一个高性能、内存型的 BitTorrent Tracker 服务端，同时支持 HTTP 和 UDP 协议，严格遵循 BitTorrent 协议规范。支持 TOML 配置文件 + 环境变量双重配置方式，使用 SQLite 作为持久化存储（Write-Behind 异步批量落库）

## 目录

- [项目结构](#项目结构)
- [环境需求](#环境需求)
- [快速开始](#快速开始)
  - [1. 获取代码](#1-获取代码)
  - [2. 安装依赖](#2-安装依赖)
  - [3. 启动服务](#3-启动服务)
  - [4. 自检](#4-自检)
- [Windows 运行说明](#windows-运行说明)
  - [中文日志乱码](#中文日志乱码)
  - [其他差异](#其他差异)
- [从旧版单文件布局升级](#从旧版单文件布局升级)
- [详细部署教程](#详细部署教程)
  - [方式一：直接运行](#方式一直接运行)
    - [步骤 1：准备目录](#步骤-1准备目录)
    - [步骤 2：安装依赖](#步骤-2安装依赖)
    - [步骤 3：创建启动脚本](#步骤-3创建启动脚本)
    - [步骤 4：启动服务](#步骤-4启动服务)
  - [方式二：systemd 服务部署（推荐生产环境）](#方式二systemd-服务部署推荐生产环境)
    - [步骤 1：创建专用用户](#步骤-1创建专用用户)
    - [步骤 2：准备目录和文件](#步骤-2准备目录和文件)
    - [步骤 3：安装依赖到系统或虚拟环境](#步骤-3安装依赖到系统或虚拟环境)
    - [步骤 4：创建环境变量配置文件](#步骤-4创建环境变量配置文件)
    - [步骤 5：创建 systemd 服务文件](#步骤-5创建-systemd-服务文件)
    - [步骤 6：启动并启用服务](#步骤-6启动并启用服务)
    - [常用管理命令](#常用管理命令)
  - [方式三：Docker 部署](#方式三docker-部署)
    - [步骤 1：创建 Dockerfile](#步骤-1创建-dockerfile)
    - [步骤 2：构建镜像](#步骤-2构建镜像)
    - [步骤 3：运行容器](#步骤-3运行容器)
    - [使用 docker-compose](#使用-docker-compose)
  - [方式四：反向代理配置（Nginx）](#方式四反向代理配置nginx)
    - [Nginx 配置示例](#nginx-配置示例)
    - [重要说明](#重要说明)
- [配置详解](#配置详解)
  - [TOML 配置文件](#toml-配置文件)
    - [配置文件查找顺序](#配置文件查找顺序)
  - [监听地址与端口](#监听地址与端口)
  - [日志配置](#日志配置)
  - [时间间隔配置](#时间间隔配置)
  - [数据存储配置](#数据存储配置)
  - [容量限制配置](#容量限制配置)
  - [安全与认证配置](#安全与认证配置)
  - [UDP 协议配置](#udp-协议配置)
  - [UDP 速率限制配置（防 DDoS）](#udp-速率限制配置防-ddos)
  - [HTTP 速率限制配置](#http-速率限制配置)
  - [布尔值说明](#布尔值说明)
- [API 端点](#api-端点)
  - [公共端点（无需认证）](#公共端点无需认证)
    - [`GET /`](#get-)
    - [`GET /health`](#get-health)
    - [`GET /metrics`](#get-metrics)
    - [`GET /announce`](#get-announce)
    - [`GET /scrape` 或 `GET /scrape/<hash1>/<hash2>/...`](#get-scrape-或-get-scrapehash1hash2)
  - [管理端点（需要 `X-API-Key` 请求头）](#管理端点需要-x-api-key-请求头)
    - [`GET /export_state`](#get-export_state)
    - [`POST /add_torrent_info`](#post-add_torrent_info)
    - [`GET /stats`](#get-stats)
    - [`POST /save_state`](#post-save_state)
    - [`POST /shutdown`](#post-shutdown)
- [私有 Tracker 模式](#私有-tracker-模式)
  - [HTTP 模式启用](#http-模式启用)
  - [UDP 模式启用](#udp-模式启用)
- [协议兼容性](#协议兼容性)
  - [BEP 3 兼容细节](#bep-3-兼容细节)
  - [BEP 15 兼容细节](#bep-15-兼容细节)
  - [WebSocket tracker（WebTorrent）](#websocket-trackerwebtorrent)
- [注意事项](#注意事项)
- [开发与测试](#开发与测试)

## 项目结构

本项目由多个模块组成，**部署时必须复制全部 `.py` 文件，只复制 `tracker.py` 无法启动**。

| 文件 | 职责 |
|------|------|
| `tracker.py` | 入口（依赖预检、导出 `Tracker` / `create_app` / `MetricsCollector` / `main`） |
| `config.py` | 配置加载（TOML + 环境变量）、常量、日志、首次启动自动生成 `tracker.toml` |
| `utils.py` | 工具函数（hex 转换、IP 归一化、百分号解码、JSON、日志节流） |
| `models.py` | 数据模型（`Peer`、`TorrentInfo`、TypedDict） |
| `metrics.py` | Prometheus 风格指标收集器（不依赖 `prometheus_client`） |
| `storage.py` | SQLite 持久层（WAL + Write-Behind 异步批量落库） |
| `core.py` | Tracker 核心（announce / scrape / 清理 / 快照） |
| `http_api.py` | HTTP 路由、HTTP 速率限制、响应编码、应用工厂 |
| `udp.py` | UDP Tracker 协议（BEP 15）与双栈 Socket 启动 |
| `ws_tracker.py` | WebSocket tracker（WebTorrent/WebRTC offer/answer 中继、断连清理） |
| `runtime.py` | 信号处理、后台循环、主入口 |
| `add_torrent_info.py` | 独立辅助工具：解析 `.torrent` 并上报元数据（非服务运行所需） |
| `requirements.txt` | 依赖清单 |
| `requirements-dev.txt` | 开发/测试依赖清单 |
| `tests/` | pytest 测试套件（覆盖工具函数、bencode、指标、限流、存储、announce、UDP） |

模块间为普通同目录导入，`tracker.py` 启动时会把自身所在目录加入 `sys.path`，因此**在任意工作目录下都能运行**。

---

## 环境需求

| 项目 | 要求 |
|------|------|
| Python 版本 | **3.11 及以上**（使用 `asyncio.TaskGroup`、`except*`、`tomllib`、`typing.Self`） |
| 操作系统 | Linux（推荐）、macOS、Windows（见下方 [Windows 运行说明](#windows-运行说明)） |
| 依赖包 | `bencodepy`、`orjson`、`aiohttp`（见 `requirements.txt`） |
| 配置文件 | 可选：`tracker.toml`（见 [配置文件查找顺序](#配置文件查找顺序)） |
| 网络 | 需要开放 TCP 和 UDP 对应端口（默认 6969） |

> **为什么是 3.11 而不是更低？** 代码使用了 `tomllib`（3.11 引入）、`typing.Self`（3.11）、
> `asyncio.TaskGroup` 与 `except*` 异常组（3.11）。没有使用任何 3.12+ 专属语法，
> 因此 **3.11 / 3.12 / 3.13 均可运行**。

---

## 快速开始

### 1. 获取代码

```bash
git clone <本仓库地址> Python-BitTorrent-Tracker
cd Python-BitTorrent-Tracker
```

若不用 git，请把**整个项目目录**（所有 `.py` 文件 + `requirements.txt`）下载到同一目录。

### 2. 安装依赖

```bash
python -m venv venv
source venv/bin/activate        # Windows: venv\Scripts\activate
pip install -r requirements.txt
```

### 3. 启动服务

```bash
python tracker.py
```

默认监听 `0.0.0.0:6969`（TCP 和 UDP 同端口）。首次启动会在项目目录自动生成带注释的
`tracker.toml` 默认配置。

### 4. 自检

```bash
curl http://127.0.0.1:6969/health     # 期望: {"status":"ok", ...}
curl http://127.0.0.1:6969/metrics    # 期望: Prometheus 文本格式指标
```

---

## Windows 运行说明

### 中文日志乱码

Windows 控制台默认编码通常为 GBK，会导致中文日志显示为乱码（如 `δ�ҵ������ļ�`）。
启用 Python 的 UTF-8 模式即可解决（**推荐**）：

```powershell
# PowerShell
$env:PYTHONUTF8 = "1"
python tracker.py
```

```cmd
:: CMD
set PYTHONUTF8=1
python tracker.py
```

也可用 `chcp 65001` 切换控制台代码页，或设置 `PYTHONIOENCODING=utf-8`。

### 其他差异

- **信号处理**：Windows 不支持 `loop.add_signal_handler`，代码会自动回退到
  `signal.signal`，`Ctrl+C` 可正常优雅退出并落库。
- **UDP 双栈**：Windows 下 IPv6 双栈套接字行为与 Linux 略有差异，若只监听 IPv4，
  可在 `tracker.toml` 中将 `TRACKER_IP` 设为 `"0.0.0.0"`（默认值）。
- **文件占用**：服务退出时会显式关闭 SQLite 连接，避免 `.db` / `.db-wal` 文件被占用
  导致目录无法删除。

---

## 从旧版单文件布局升级

如果你的部署来自**早期版本**（那时全部代码都在一个 `tracker.py` 里），升级时请特别注意：
新版已拆分为多个模块，**只替换 `tracker.py` 会启动失败**。

```bash
# 错误做法：只覆盖 tracker.py
# python tracker.py
# ModuleNotFoundError: No module named 'core'

# 正确做法：备份数据后更新整个项目
cd /opt/bittorrent-tracker
cp tracker.toml tracker.toml.bak 2>/dev/null || true
cp -r data data.bak 2>/dev/null || true

git pull            # 或重新下载整个项目覆盖 .py 文件
pip install -r requirements.txt
```

升级检查清单：

1. **补齐新模块**：确认 `config.py`、`utils.py`、`models.py`、`metrics.py`、`storage.py`、
   `core.py`、`http_api.py`、`udp.py`、`runtime.py` 均存在
2. **数据自动迁移**：若只有旧的 `tracker_state.json`，启动时会自动导入 SQLite，
   成功后 JSON 会被重命名为 `tracker_state.json.migrated.<时间戳>` 归档
3. **配置兼容**：旧的环境变量名仍被识别（如 `MIN_INTERVAL`、`PEER_TIMEOUT`、
   `AUTO_SAVE_INTERVAL`），无需改名；配置项有新增，可参考自动生成的 `tracker.toml`
4. **启动验证**：`curl http://127.0.0.1:6969/health` 返回 `"status":"ok"`
5. **数据完整性**：日志中会打印「状态从 ... 加载完毕：种子元数据 N 条，活跃种子 M 个」

---

## 详细部署教程
### 方式一：直接运行

适合测试或小型站点使用。

#### 步骤 1：准备目录

```bash
# 创建工作目录
mkdir -p /opt/bittorrent-tracker
cd /opt/bittorrent-tracker

# 方式 A：git 克隆后复制整个项目（推荐）
git clone <本仓库地址> /tmp/pbt
cp -r /tmp/pbt/. /opt/bittorrent-tracker/
rm -rf /opt/bittorrent-tracker/.git

# 方式 B：从本地目录上传整个项目（注意结尾的 /. 表示复制目录内容）
# scp -r /local/path/Python-BitTorrent-Tracker/. user@server:/opt/bittorrent-tracker/

# 确认模块已就位（应看到 core.py、config.py 等）
ls /opt/bittorrent-tracker/*.py
```

> ⚠️ **只复制 `tracker.py` 会导致 `ModuleNotFoundError: No module named 'core'`**，
> 必须复制全部 `.py` 文件。

#### 步骤 2：安装依赖

```bash
# 建议使用虚拟环境
python3.11 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

#### 步骤 3：创建启动脚本

创建 `start.sh`：

```bash
#!/bin/bash
cd /opt/bittorrent-tracker
source venv/bin/activate

# 配置环境变量
export TRACKER_API_KEY="your-secret-key-change-this"
export TRACKER_PORT=6969
export TRACKER_UDP_PORT=6969
export TRACKER_DB_FILE="/opt/bittorrent-tracker/data/tracker_state.db"
export TRACKER_PEER_TIMEOUT=1800
export AUTO_SAVE_INTERVAL=300
export LOG_LEVEL="INFO"

exec python tracker.py
```

```bash
chmod +x start.sh

# 创建数据目录
mkdir -p data
```

#### 步骤 4：启动服务

```bash
./start.sh
```

---

### 方式二：systemd 服务部署（推荐生产环境）

适合长期稳定运行的生产环境。

#### 步骤 1：创建专用用户

```bash
useradd -r -s /sbin/nologin bt-tracker
```

#### 步骤 2：准备目录和文件

```bash
mkdir -p /opt/bittorrent-tracker/data
chown bt-tracker:bt-tracker /opt/bittorrent-tracker/data

# 复制整个项目到 /opt/bittorrent-tracker/（必须是全部 .py，而非只有 tracker.py）
git clone <本仓库地址> /opt/bittorrent-tracker
rm -rf /opt/bittorrent-tracker/.git
chown -R bt-tracker:bt-tracker /opt/bittorrent-tracker
```

#### 步骤 3：安装依赖到系统或虚拟环境

```bash
cd /opt/bittorrent-tracker
python3.11 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
chown -R bt-tracker:bt-tracker venv
```

#### 步骤 4：创建环境变量配置文件

创建 `/etc/bittorrent-tracker.conf`：

```ini
# 监听配置
TRACKER_IP=0.0.0.0
TRACKER_PORT=6969
TRACKER_UDP_PORT=6969

# 日志配置
LOG_LEVEL=INFO

# 间隔配置
TRACKER_MIN_INTERVAL=900
TRACKER_INTERVAL=1800
TRACKER_PEER_TIMEOUT=1800

# 存储配置
TRACKER_DB_FILE=/opt/bittorrent-tracker/data/tracker_state.db
TRACKER_DB_FLUSH_INTERVAL=3
AUTO_SAVE_INTERVAL=300
CLEANUP_INTERVAL=120

# 容量限制
MAX_PEERS_PER_TORRENT=1000
MAX_TORRENTS=1000000
# 冷种子淘汰（无 peer 且无元数据的条目）
TRACKER_COLD_TORRENT_TIMEOUT=86400
TRACKER_MAX_COLD_TORRENTS=500000

# 安全配置 - 请修改为自己的密钥
TRACKER_API_KEY=your-very-secret-api-key-here
TRACKER_PROTECT_ANNOUNCE=false
TRACKER_PROTECT_SCRAPE=false
TRACKER_ALLOW_PRIVATE_IP=false
# 仅在使用反向代理（如 Nginx）时设为 true；独立部署时设为 false，否则可被伪造 X-Forwarded-For 头欺骗
TRACKER_BEHIND_PROXY=false
# 可信反向代理来源 IP/CIDR（逗号分隔），仅在 BEHIND_PROXY=true 时信任其转发的 XFF/X-Real-IP
TRACKER_TRUSTED_PROXIES=127.0.0.1,::1
# 设为 true 后 /metrics 端点需要 X-API-Key 认证
TRACKER_PROTECT_METRICS=false

# UDP 配置
UDP_CONNECTION_TIMEOUT=120
UDP_CONN_CLEANUP_INTERVAL=30

# UDP 速率限制
UDP_RATE_LIMIT_ENABLED=true
UDP_RATE_LIMIT_PACKET_PER_SEC=20
UDP_RATE_LIMIT_CONNECT_PER_SEC=2
UDP_RATE_LIMIT_BURST=5
# 全局并发 UDP 处理任务上限
TRACKER_UDP_MAX_PENDING_TASKS=2048

# HTTP 速率限制
HTTP_RATE_LIMIT_ENABLED=true
HTTP_RATE_LIMIT_RPS=20
HTTP_RATE_LIMIT_BURST=50
```

```bash
chmod 600 /etc/bittorrent-tracker.conf
chown bt-tracker:bt-tracker /etc/bittorrent-tracker.conf
```

#### 步骤 5：创建 systemd 服务文件

创建 `/etc/systemd/system/bittorrent-tracker.service`：

```ini
[Unit]
Description=BitTorrent Tracker Service
After=network.target
Wants=network.target

[Service]
Type=simple
User=bt-tracker
Group=bt-tracker
WorkingDirectory=/opt/bittorrent-tracker
EnvironmentFile=/etc/bittorrent-tracker.conf
ExecStart=/opt/bittorrent-tracker/venv/bin/python /opt/bittorrent-tracker/tracker.py
Restart=always
RestartSec=5
StandardOutput=journal
StandardError=journal
SyslogIdentifier=bittorrent-tracker

# 资源限制
LimitNOFILE=65536
LimitNPROC=4096

# 安全加固
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=/opt/bittorrent-tracker/data

[Install]
WantedBy=multi-user.target
```

#### 步骤 6：启动并启用服务

```bash
# 重新加载 systemd 配置
systemctl daemon-reload

# 启动服务
systemctl start bittorrent-tracker

# 设置开机自启
systemctl enable bittorrent-tracker

# 查看状态
systemctl status bittorrent-tracker

# 查看日志
journalctl -u bittorrent-tracker -f
```

#### 常用管理命令

```bash
# 重启服务
systemctl restart bittorrent-tracker

# 停止服务
systemctl stop bittorrent-tracker

# 查看最近 100 行日志
journalctl -u bittorrent-tracker -n 100
```

---

### 方式三：Docker 部署

#### 步骤 1：创建 Dockerfile

在项目根目录（含 `tracker.py`、`core.py` 等全部模块）创建 `Dockerfile`：

```dockerfile
FROM python:3.11-slim

WORKDIR /app

# 先复制依赖清单以利用 Docker 层缓存
COPY requirements.txt .

# 安装依赖
RUN pip install --no-cache-dir -r requirements.txt

# 复制全部源码（必须包含所有 .py 模块，不能只复制 tracker.py）
COPY . .

# 创建数据目录
RUN mkdir -p /data

# 环境变量默认值
ENV PYTHONUNBUFFERED=1 \
    PYTHONUTF8=1 \
    TRACKER_IP=0.0.0.0 \
    TRACKER_PORT=6969 \
    TRACKER_UDP_PORT=6969 \
    TRACKER_DB_FILE=/data/tracker_state.db \
    LOG_LEVEL=INFO \
    TRACKER_ALLOW_PRIVATE_IP=false \
    TRACKER_BEHIND_PROXY=false \
    TRACKER_TRUSTED_PROXIES=127.0.0.1,::1 \
    TRACKER_PROTECT_METRICS=false

# 暴露端口（TCP 和 UDP）
EXPOSE 6969/tcp
EXPOSE 6969/udp

# 数据卷
VOLUME ["/data"]

# 启动命令
CMD ["python", "tracker.py"]
```

同时建议在项目根目录新增 `.dockerignore`，避免把本地数据与缓存打进镜像：

```
.git
__pycache__/
*.py[cod]
venv/
tracker.toml
tracker_state.db*
*.migrated.*
```

#### 步骤 2：构建镜像

```bash
docker build -t bittorrent-tracker .
```

#### 步骤 3：运行容器

```bash
docker run -d \
  --name bittorrent-tracker \
  --restart always \
  -p 6969:6969/tcp \
  -p 6969:6969/udp \
  -v /opt/bittorrent-tracker/data:/data \
  -e TRACKER_API_KEY="your-secret-key" \
  -e TRACKER_ALLOW_PRIVATE_IP=false \
  -e LOG_LEVEL=INFO \
  bittorrent-tracker
```

#### 使用 docker-compose

创建 `docker-compose.yml`：

```yaml
version: '3.8'

services:
  tracker:
    build: .
    container_name: bittorrent-tracker
    restart: always
    ports:
      - "6969:6969/tcp"
      - "6969:6969/udp"
    volumes:
      - ./data:/data
    environment:
      - TRACKER_API_KEY=your-secret-key-change-this
      - TRACKER_ALLOW_PRIVATE_IP=false
      - TRACKER_BEHIND_PROXY=true
      - LOG_LEVEL=INFO
      - TRACKER_PEER_TIMEOUT=1800
      - AUTO_SAVE_INTERVAL=300
    ulimits:
      nofile:
        soft: 65536
        hard: 65536
```

启动：

```bash
docker-compose up -d
```

---

### 方式四：反向代理配置（Nginx）

如果需要通过 HTTPS 访问管理 API，或者需要在同一服务器部署多个服务，可以使用 Nginx 反向代理。

#### Nginx 配置示例

```nginx
server {
    listen 80;
    server_name tracker.example.com;

    # 重定向到 HTTPS
    return 301 https://$host$request_uri;
}

server {
    listen 443 ssl http2;
    server_name tracker.example.com;

    # SSL 证书配置
    ssl_certificate /etc/letsencrypt/live/tracker.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/tracker.example.com/privkey.pem;

    # 日志
    access_log /var/log/nginx/tracker.access.log;
    error_log /var/log/nginx/tracker.error.log;

    # 注意：Tracker 的 announce/scrape 端点通常不建议走 HTTPS，
    # 因为很多 BT 客户端不支持 HTTPS Tracker，建议 HTTP 和 HTTPS 分开
    # 这里只代理管理 API 和监控端点走 HTTPS

    location /health {
        proxy_pass http://127.0.0.1:6969;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    }

    location /metrics {
        proxy_pass http://127.0.0.1:6969;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    }

    location /stats {
        proxy_pass http://127.0.0.1:6969;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    }

    location /add_torrent_info {
        proxy_pass http://127.0.0.1:6969;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    }

    location /save_state {
        proxy_pass http://127.0.0.1:6969;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    }

    location /shutdown {
        proxy_pass http://127.0.0.1:6969;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    }
}
```

#### 重要说明

BitTorrent 客户端对 HTTPS Tracker 的支持并不统一，**建议 announce 和 scrape 端点直接暴露 HTTP（端口 6969）**，不要走反向代理 HTTPS，否则可能导致部分客户端无法连接。管理 API 和 `/metrics` 端点可以走 HTTPS 反向代理。

配置反向代理后，需要设置环境变量 `TRACKER_BEHIND_PROXY=true`，否则服务端获取到的是 Nginx 的 IP 而不是真实客户端 IP。

同时需要把 Nginx 的来源 IP 加入 `TRACKER_TRUSTED_PROXIES`（默认 `127.0.0.1,::1`）。若 Nginx 与 Tracker 部署在同一台机器（本地回环），默认值即可；若 Nginx 在其他机器，需将其 IP/CIDR 加入白名单，否则 Tracker 会忽略 `X-Forwarded-For` / `X-Real-IP` 头、直接使用 Nginx 的 IP。

---

## 配置详解

所有配置均通过 TOML 配置文件（`tracker.toml`）或环境变量设置，环境变量优先级更高。无需修改源码。

### TOML 配置文件

所有配置项均可在 TOML 中设置，键名与环境变量名一致。示例：

#### 配置文件查找顺序

服务启动时按以下优先级查找 `tracker.toml`，**找到第一个即停止**：

1. 环境变量 `TRACKER_CONFIG` 指定的路径（显式指定，唯一候选）
2. 当前工作目录下的 `tracker.toml`
3. 项目目录（`config.py` 所在目录）下的 `tracker.toml`

如果三处都不存在，程序会**自动生成**一份带完整注释的默认 `tracker.toml`，
按上述顺序在第一个可写位置写入。

> 本轮起默认模板包含 `TRACKER_ENABLE_WEBSOCKET`、`TRACKER_WS_MAX_OFFERS`、
> `TRACKER_WS_MAX_CONNECTIONS`、`TRACKER_WS_MAX_MESSAGE_SIZE`、
> `TRACKER_WS_MAX_CONNECTIONS_PER_IP`、`TRACKER_WS_ALLOWED_ORIGINS` 六个 WebSocket 键。
> 已存在的旧 `tracker.toml` 不会被自动改写（避免覆盖用户配置）；升级后请删除旧文件让程序
> 重新生成，或手动补上这些键，否则 WS 相关配置将使用代码内默认值。

```toml
# tracker.toml
TRACKER_IP = "0.0.0.0"
TRACKER_PORT = 6969
TRACKER_API_KEY = "your-secret-key"
LOG_LEVEL = "INFO"
TRACKER_PEER_TIMEOUT = 1800
TRACKER_DB_FILE = "tracker_state.db"
TRACKER_DB_FLUSH_INTERVAL = 3
```

若 TOML 文件不存在或解析失败，服务会回退到默认值/环境变量并记录警告日志。

### 监听地址与端口

| 环境变量 | 默认值 | 说明 |
|---------|--------|------|
| `TRACKER_IP` | `0.0.0.0` | 监听 IP 地址。设为 `::` 启用 IPv6 双栈；设为具体 IPv4/IPv6 地址只监听对应地址 |
| `TRACKER_PORT` | `6969` | HTTP 监听端口（TCP） |
| `TRACKER_UDP_PORT` | 同 `TRACKER_PORT` | UDP 监听端口，默认与 HTTP 端口一致 |

### 日志配置

| 环境变量 | 默认值 | 说明 |
|---------|--------|------|
| `LOG_LEVEL` | `INFO` | 日志级别，可选值：`DEBUG`、`INFO`、`WARNING`、`ERROR`、`CRITICAL` |

### 时间间隔配置

| 环境变量 | 默认值 | 说明 |
|---------|--------|------|
| `TRACKER_MIN_INTERVAL` / `MIN_INTERVAL` | `900` | 最小 announce 间隔（秒），客户端不得低于此频率重新 announce。BEP 3 规定为 900 秒（15 分钟） |
| `TRACKER_INTERVAL` | 同 `MIN_INTERVAL` | 普通重 announce 间隔（秒），客户端建议按此间隔刷新 |
| `TRACKER_PEER_TIMEOUT` / `PEER_TIMEOUT` | `1800` | Peer 过期时间（秒），超时未更新的 peer 将被自动清理。默认 30 分钟 |

### 数据存储配置

Tracker 使用 SQLite 作为主存储（WAL 模式，Write-Behind 异步批量落库），内存读写、SQLite 持久化。启动时若 SQLite 为空，会自动从旧版 `tracker_state.json` 一次性迁移。

| 环境变量 | 默认值 | 说明 |
|---------|--------|------|
| `TRACKER_DB_FILE` | `tracker_state.db` | SQLite 数据库文件路径，建议使用绝对路径 |
| `TRACKER_DATA_FILE` / `DATA_FILE` | `tracker_state.json` | 旧版 JSON 状态文件路径（仅用于一次性迁移，不再作为主存储） |
| `TRACKER_DB_FLUSH_INTERVAL` | `3` | SQLite 异步批量落库间隔（秒），默认 3 秒 |
| `TRACKER_DB_FLUSH_BATCH` | `5000` | SQLite 单次批量落库最大行数 |
| `TRACKER_AUTO_SAVE_INTERVAL` / `AUTO_SAVE_INTERVAL` | `300` | 强制落库 + WAL checkpoint 间隔（秒），默认 5 分钟 |
| `TRACKER_CLEANUP_INTERVAL` / `CLEANUP_INTERVAL` | `120` | 过期 peer 清理间隔（秒），默认 2 分钟 |
| `TRACKER_DB_STATS_HISTORY` | `true` | 是否启用 stats_history 表（定期采样种子计数，用于事后趋势分析） |
| `TRACKER_STATS_HISTORY_INTERVAL` | `60` | stats_history 采样间隔（秒），默认 60 秒 |
| `TRACKER_STATS_HISTORY_RETENTION` | `604800` | stats_history 数据保留时间（秒），默认 7 天 |

### 容量限制配置

| 环境变量 | 默认值 | 说明 |
|---------|--------|------|
| `TRACKER_MAX_PEERS_PER_TORRENT` / `MAX_PEERS_PER_TORRENT` | `1000` | 每个种子最大 peer 数量，达到上限后拒绝新 peer 加入（已存在的 peer 仍可更新） |
| `TRACKER_MAX_TORRENTS` / `MAX_TORRENTS` | `1000000` | 全局最大种子数量，达到上限后拒绝新 info_hash 的 announce |
| `TRACKER_MAX_NUMWANT` / `MAX_NUMWANT` | `200` | 单次 announce 返回 peer 数量的上限，对应客户端如 `numwant=-1`（尽可能多）的情况 |
| `TRACKER_MAX_UDP_CONNECTIONS` / `MAX_UDP_CONNECTIONS` | `100000` | UDP 连接表最大条目数，采用 LRU 策略自动淘汰最久未使用的连接 |
| `TRACKER_MAX_UDP_PACKET_SIZE` / `MAX_UDP_PACKET_SIZE` | `4096` | UDP 单个数据包最大字节数，超过此大小的包直接丢弃 |
| `TRACKER_MAX_HTTP_BODY_SIZE` / `MAX_HTTP_BODY_SIZE` | `65536` | HTTP 请求体最大字节数（64KB），用于 `/add_torrent_info` 等 POST 接口 |
| `TRACKER_MAX_SCRAPE_HASHES` | `74` | 单次 scrape 请求最多查询的 info_hash 数量 |
| `TRACKER_COLD_TORRENT_TIMEOUT` | `86400` | 无 peer 且无元数据的冷种子条目保留时间（秒），超过后自动清理。最小 60 秒 |
| `TRACKER_MAX_COLD_TORRENTS` | `500000` | 无 peer 且无元数据的冷种子条目最大数量，超过后优先淘汰最久未活跃条目。最小 1 |

### 防 info_hash 洪水配置

基于 per-IP Token Bucket 限制新种子的创建频率，防止恶意客户端通过大量随机 info_hash 耗尽内存。

| 环境变量 | 默认值 | 说明 |
|---------|--------|------|
| `TRACKER_NEW_HASH_BURST` | `20` | 突发允许的新种子创建数（burst 容量） |
| `TRACKER_NEW_HASH_PER_HOUR` | `40` | 每小时允许的新种子创建数（补充速率） |
| `TRACKER_NEW_HASH_MAX_ENTRIES` | `100000` | 洪水表最大条目数，超过时自动淘汰最旧条目 |

### 安全与认证配置

| 环境变量 | 默认值 | 说明 |
|---------|--------|------|
| `TRACKER_API_KEY` | `""`（空） | API 密钥，用于管理端点认证和私有 Tracker 模式。**生产环境必须设置** |
| `TRACKER_PROTECT_ANNOUNCE` | `false` | 是否对 announce 端点启用密钥保护（即私有 Tracker 模式） |
| `TRACKER_PROTECT_SCRAPE` | `false` | 是否对 scrape 端点启用密钥保护 |
| `TRACKER_ALLOW_PRIVATE_IP` | `true` | 是否接受来自私有 IP 地址（如 192.168.x.x、10.x.x.x、127.0.0.1 等）的 announce。公网部署建议设为 `false` |
| `TRACKER_BEHIND_PROXY` | `false` | 是否部署在反向代理之后。设为 `true` 后，仅当直连来源 IP 命中 `TRACKER_TRUSTED_PROXIES` 白名单时才信任 `X-Forwarded-For` / `X-Real-IP` 头，否则使用 socket 直连 IP，防止伪造 |
| `TRACKER_TRUSTED_PROXIES` | `127.0.0.1,::1` | 可信反向代理来源 IP/CIDR 列表（逗号分隔），仅在 `TRACKER_BEHIND_PROXY=true` 时生效 |
| `TRACKER_PROTECT_METRICS` | `false` | 是否对 `/metrics` 端点启用 API Key 认证。设为 `true` 后需携带 `X-API-Key` 请求头访问 |
| `TRACKER_ALLOW_IP_PARAM` | `false` | 是否信任 HTTP announce 的 `ip` 查询参数。默认关闭以防止伪造 IP 污染 swarm |

### UDP 协议配置

| 环境变量 | 默认值 | 说明 |
|---------|--------|------|
| `TRACKER_UDP_CONNECTION_TIMEOUT` / `UDP_CONNECTION_TIMEOUT` | `120` | UDP 连接 ID 有效期（秒），不建议修改 |
| `TRACKER_UDP_CONN_CLEANUP_INTERVAL` / `UDP_CONN_CLEANUP_INTERVAL` | `30` | UDP 过期连接清理间隔（秒） |

### UDP 速率限制配置（防 DDoS）

Tracker 内置双 Token Bucket 速率限制机制，基于源 IP 地址进行流量控制，被限速的数据包会被静默丢弃（不返回任何响应），有效防止 UDP 反射放大攻击。速率限制条目也会在清理循环中自动回收，防止内存泄漏。

| 环境变量 | 默认值 | 说明 |
|---------|--------|------|
| `UDP_RATE_LIMIT_ENABLED` | `true` | 是否启用 UDP 速率限制 |
| `UDP_RATE_LIMIT_PACKET_PER_SEC` | `20` | 每个 IP 每秒允许的最大 UDP 数据包数 |
| `UDP_RATE_LIMIT_CONNECT_PER_SEC` | `2` | 每个 IP 每秒允许的最大 connect 请求数 |
| `UDP_RATE_LIMIT_BURST` | `5` | 突发流量允许的最大包数（burst 容量） |
| `UDP_RATE_MAX_PENDING_PER_IP` | `10` | 每个 IP 最大并发处理任务数，防止慢客户端耗尽资源 |
| `UDP_RATE_MAX_ENTRIES` | `200000` | 速率限制表最大条目数，超过时自动淘汰最旧条目，防止内存溢出 |
| `TRACKER_UDP_MAX_PENDING_TASKS` | `2048` | 全局最大并发 UDP 处理任务数，超过后直接丢弃新数据包，防止伪造多源 IP 造成任务无限堆积。最小 16 |

### HTTP 速率限制配置

HTTP 层面同样内置 Token Bucket 速率限制，对 `/announce` 和 `/scrape` 端点进行 per-IP 流量控制。被限速的请求会返回 bencode 格式的 "Rate limit exceeded" 错误。

| 环境变量 | 默认值 | 说明 |
|---------|--------|------|
| `HTTP_RATE_LIMIT_ENABLED` | `true` | 是否启用 HTTP 速率限制 |
| `HTTP_RATE_LIMIT_RPS` | `20` | 每个 IP 每秒允许的最大 HTTP 请求数 |
| `HTTP_RATE_LIMIT_BURST` | `50` | 突发流量允许的最大请求数（burst 容量） |
| `HTTP_RATE_LIMIT_MAX_ENTRIES` | `200000` | 速率限制表最大条目数，超过时自动淘汰最旧条目 |

### WebSocket tracker 配置

WS tracker（WebTorrent）挂载在 `/announce` 同一端口，通过 HTTP Upgrade 升级，无需额外监听端口。

| 环境变量 | 默认值 | 说明 |
|---------|--------|------|
| `TRACKER_ENABLE_WEBSOCKET` | `true` | 是否启用 WS tracker；关闭后带 Upgrade 头的请求按普通 HTTP announce 处理 |
| `TRACKER_WS_MAX_OFFERS` | `82` | 单次 WS announce 最多接受的 offer 数（参考实现上限 82） |
| `TRACKER_WS_MAX_CONNECTIONS` | `5000` | WS 全局并发连接数上限，超限的新连接返回 503 |
| `TRACKER_WS_MAX_MESSAGE_SIZE` | `65536` | 单条 WS 文本消息的最大字节数 |
| `TRACKER_WS_MAX_CONNECTIONS_PER_IP` | `100` | 单个 IP 的 WS 并发连接上限，超限的新连接返回 503；同一 socket 注册多个 info_hash 仍只占一个名额 |
| `TRACKER_WS_ALLOWED_ORIGINS` | 空 | 浏览器 Origin 白名单，逗号分隔（如 `https://example.com`）；留空表示不限制 |

> WS 升级同样受 `TRACKER_PROTECT_ANNOUNCE` / `TRACKER_PROTECT_SCRAPE` 约束：启用保护时，客户端必须在 `ws://.../announce?key=...` 的 query string 中携带 key。announce 缺 key 会在握手阶段返回 403；scrape 缺 key 则在 WS 内回 `{"failure reason": ...}` 帧，连接保持。
>
> Origin 白名单只校验浏览器发送的 `Origin` 头；非浏览器客户端可以不带 Origin，因此私有 Tracker 建议同时启用 `TRACKER_PROTECT_ANNOUNCE`。单 IP 上限默认 100，NAT/校园网等共享出口场景请按用户规模调整。生产环境建议由反向代理终止 TLS，对外暴露 `wss://`。

### 布尔值说明

布尔类型环境变量不区分大小写，接受以下值表示 `true`：`1`、`true`、`yes`、`on`。其他任意值均视为 `false`！

---

## API 端点

### 公共端点（无需认证）

#### `GET /`
服务信息端点，返回服务状态、运行时间、可用端点列表。

**响应示例：**
```json
{
  "status": "ok",
  "service": "BitTorrent Tracker",
  "uptime": 12345.678,
  "endpoints": {
    "announce": "/announce",
    "scrape": "/scrape",
    "health": "/health",
    "stats": "/stats (requires API key)",
    "metrics": "/metrics"
  }
}
```

#### `GET /health`
健康检查端点，用于监控系统检测服务是否存活。

**响应示例：**
```json
{
  "status": "ok",
  "uptime": 12345.678,
  "torrents": 42,
  "udp_port": 6969,
  "http_port": 6969
}
```

#### `GET /metrics`
Prometheus 格式指标端点，返回当前 Tracker 的运行指标，可直接接入 Prometheus 或兼容的监控系统。默认无需认证；设置 `TRACKER_PROTECT_METRICS=true` 后需携带 `X-API-Key` 请求头访问。

**返回的指标包括：**
- `tracker_torrents`（gauge）：活跃种子总数
- `tracker_peers`（gauge）：活跃 peer 总数
- `tracker_udp_connections`（gauge）：当前 UDP 连接数
- `tracker_db_pending_ops`（gauge）：等待 SQLite 落库的变更数
- `tracker_announce_requests_total`（counter，按 protocol=http/udp）：announce 请求总数
- `tracker_scrape_requests_total`（counter，按 protocol=http/udp）：scrape 请求总数
- `tracker_announce_failures_total`（counter，按 protocol=http/udp）：announce 失败次数
- `tracker_scrape_failures_total`（counter，按 protocol=http/udp）：scrape 失败次数
- `tracker_udp_connect_requests_total`（counter）：UDP connect 成功请求总数
- `tracker_udp_errors_total`（counter）：UDP 协议错误总数
- `tracker_rate_limit_hits_total`（counter）：速率限制命中次数
- `tracker_request_duration_seconds_sum`（counter，按 endpoint）：请求耗时累计
- `tracker_request_duration_seconds_count`（counter，按 endpoint）：请求计数
- `tracker_db_flush_total`（counter）：SQLite 落库操作总次数
- `tracker_db_flush_errors_total`（counter）：SQLite 落库失败总次数
- `tracker_db_flush_seconds_sum`（counter）：SQLite 落库累计耗时（秒）

#### `GET /announce`
BitTorrent HTTP announce 端点（BEP 3），这是 BT 客户端通信的核心端点。

**支持参数：**
- `info_hash`：20 字节种子 info_hash（支持原始二进制或 40 字符十六进制）
- `peer_id`：20 字节 peer ID（支持原始二进制或 40 字符十六进制）
- `port`：客户端监听端口（1-65535）
- `uploaded`：已上传字节数
- `downloaded`：已下载字节数
- `left`：剩余字节数
- `event`：事件类型，可选值：`started`、`stopped`、`completed`
- `numwant`：请求返回的 peer 数量，默认 50，`-1` 表示尽可能多（受 `MAX_NUMWANT` 限制）
- `compact`：设为 `1` 启用 compact 响应格式（BEP 23），推荐使用
- `ip`：客户端声明自己的 IP（BEP 7），默认不信任（需设置 `TRACKER_ALLOW_IP_PARAM=true` 才启用）
- `key`：私有 Tracker 模式下的认证密钥

响应为 bencode 编码格式。

#### `GET /scrape` 或 `GET /scrape/<hash1>/<hash2>/...`
BitTorrent scrape 端点，用于批量查询种子统计信息。

- `info_hash` 参数可重复指定，查询多个种子
- URL 路径支持直接写十六进制 info_hash，多个用 `/` 分隔
- 单次最多查询 `TRACKER_MAX_SCRAPE_HASHES` 个 info_hash（默认 74），可通过环境变量或 TOML 配置

响应为 bencode 编码格式，包含每个种子的 `complete`（做种数）、`downloaded`（完成数）、`incomplete`（下载数）。

---

### 管理端点（需要 `X-API-Key` 请求头）

以下端点需要在 HTTP 请求头中携带 `X-API-Key: your-api-key`，值与 `TRACKER_API_KEY` 一致。

#### `POST /add_torrent_info`
注册或更新种子的元数据信息。

**请求体（JSON）：**
```json
{
  "info_hash": "0123456789abcdef0123456789abcdef01234567",
  "name": "Example File Name",
  "size": 1073741824,
  "piece_length": 524288,
  "comment": "This is an example torrent",
  "created_by": "Tracker Admin"
}
```

字段说明：
- `info_hash`：必填，40 字符十六进制 info_hash
- `name`：种子名称
- `size`：种子总大小（字节）
- `piece_length`：分片大小（字节）
- `comment`：备注信息
- `created_by`：创建者信息

#### `GET /stats`
查询所有种子的详细统计信息，通过 SQLite 聚合查询返回 JSON 格式。

**响应示例结构：**
```json
{
  "0123456789abcdef0123456789abcdef01234567": {
    "name": "Example File",
    "size": 1073741824,
    "creation_date": 1700000000.0,
    "complete": 10,
    "incomplete": 5,
    "downloaded": 123,
    "uploaded_bytes": 1099511627776,
    "downloaded_bytes": 549755813888,
    "peers": 15
  }
}
```

字段说明：
- `complete`：做种者数量（seeders，已完成下载）
- `incomplete`：下载者数量（leechers，未完成下载）
- `downloaded`：累计完成下载次数（BEP 3 语义）
- `uploaded_bytes`：所有 peer 累计上传字节数
- `downloaded_bytes`：所有 peer 累计下载字节数
- `peers`：当前活跃 peer 总数

#### `POST /save_state`
手动触发状态落库（强制 flush + WAL checkpoint），正常情况下不需要调用，服务会自动定期落库。

#### `GET /export_state`
导出与旧版 JSON 状态格式兼容的全量快照，用于备份或迁移。返回 JSON 格式。

#### `POST /shutdown`
优雅关闭 Tracker 服务，关闭前会自动保存状态。

---

## 私有 Tracker 模式

启用私有 Tracker 模式后，客户端必须在请求中携带正确的 key 才能进行 announce 和 scrape，适合内部站点使用。

### HTTP 模式启用

```bash
export TRACKER_API_KEY="your-private-key"
export TRACKER_PROTECT_ANNOUNCE=true
export TRACKER_PROTECT_SCRAPE=true
```

客户端需要在 announce/scrape 的 query string 中添加 `key=your-private-key` 参数。

### UDP 模式启用

UDP 模式下的 key 是 4 字节整数，服务端按以下优先级从 `TRACKER_API_KEY` 派生：
1. 如果 API key 是纯整数，直接作为 UDP key
2. 其他任意字符串，取 SHA-256 哈希的前 4 字节作为 key

客户端需要在 UDP announce 请求的 key 字段填入对应的 4 字节整数。

**注意：** 启用 `TRACKER_PROTECT_SCRAPE` 后，UDP scrape 将被禁用，这是因为 UDP scrape 协议没有携带 key 字段的位置。

---

## 协议兼容性

本 Tracker 严格遵循以下 BitTorrent 增强协议（BEP）：

| BEP 编号 | 协议名称 | 支持情况 |
|---------|---------|---------|
| BEP 3 | BitTorrent Protocol Specification（HTTP Tracker） | 完整支持 |
| BEP 7 | IPv6 Tracker Extension | 完整支持，`peers` 为 IPv4，`peers6` 为 IPv6 |
| BEP 15 | UDP Tracker Protocol | 完整支持，基于 asyncio 实现 |
| BEP 23 | Tracker Returns Compact Peer Lists | 完整支持，`compact=1` 启用 |
| BEP 48 | Tracker Protocol Extension: Scrape | 完整支持，最多 `TRACKER_MAX_SCRAPE_HASHES` 个 info_hash |

### BEP 3 兼容细节
- 完整返回 `interval`、`min interval`、`complete`、`incomplete`、`downloaded` 字段
- `completed` 事件正确递增下载完成计数，强制将 `left` 视为 0
- `left` 字段为负数时视为极大值（标记为 leecher），不会误判为 seeder
- 错误响应始终返回 HTTP 200 + bencode 格式的 `failure reason`（符合 BEP 3 规范）

### BEP 15 兼容细节
- Connect / Announce / Scrape / Error 四种 action 完整实现
- Announce 响应按客户端地址族（IPv4/IPv6）返回对应格式的 peer 列表
- 响应大小严格限制在 1400 字节 MTU 内，避免 IP 分片
- 连接 ID 使用 `secrets.randbits(64)` 加密安全生成，有效期 2 分钟，不刷新过期时间，防止连接劫持
- `numwant=-1` 正确映射到 `MAX_NUMWANT`

### WebSocket tracker（WebTorrent）

Tracker 在同一端口为 `/announce` 提供 WebSocket 升级（`Upgrade: websocket`），实现 WebTorrent 的 WS tracker 协议，可与 webtorrent 等兼容客户端互通：

- 客户端通过 WebSocket 连接 `/announce`，仅以 JSON 文本帧交互（`action: announce` / `scrape`）；二进制帧以 1003（Unsupported Data）关闭
- WebRTC offer/answer 由 Tracker 在同一 swarm 的 WS peer 之间中继，完成浏览器 P2P 连接建立
- WS peer 与经典 HTTP/UDP peer 相互隔离：双方各自的 swarm 视图中看不到对方（`transport` 通道隔离）
- 连接断开或同连接更换 `peer_id` 时，自动向所有已注册 swarm 发送 `stopped`，避免僵尸 peer；若同一 `peer_id` 已被新连接接管，旧连接的清理不会误删新连接
- offer 采用“一 peer 一 offer”配对：第 i 个有效 offer 只转发给第 i 个候选 peer，绝不向同一 peer 广播多个 offer；超过候选 peer 数或 `TRACKER_WS_MAX_OFFERS` 的 offer 丢弃
- answer 型 announce 只按 `to_peer_id` 路由给目标 peer，不回发响应；目标已断开时静默丢弃并清理注册表
- 非法 JSON、非法 `info_hash` / `peer_id` / `to_peer_id` 回 `{"failure reason": ...}` 帧，连接不断开
- WS peer 仅存在于内存和连接生命周期内，不写入 SQLite peer 表；服务重启后由客户端重新 announce
- 连接数超过 `TRACKER_WS_MAX_CONNECTIONS` 或单 IP 超过 `TRACKER_WS_MAX_CONNECTIONS_PER_IP` 时，新握手在升级前返回 503；同一 socket 注册多个 info_hash 只占一个连接名额
- 配置 `TRACKER_WS_ALLOWED_ORIGINS` 后，浏览器带 Origin 且不在白名单内时握手返回 403；未带 Origin 的非浏览器客户端放行，建议配合 `TRACKER_PROTECT_ANNOUNCE` 使用
- 可观测性：`/metrics` 新增 `tracker_ws_connections` gauge，以及 `ws` 协议的 announce/scrape 计数与耗时

客户端接入示例（webtorrent 生态）：

```js
const client = new WebTorrent({ tracker: { announce: ["ws://tracker.example.com:6969/announce"] } })
```

---

## 注意事项

1. **数据持久化**：本 Tracker 是内存型服务，所有运行时数据都在内存中，通过 SQLite（WAL 模式，Write-Behind 异步批量落库）持久化。服务意外重启最多丢失最近 `DB_FLUSH_INTERVAL`（默认 3 秒）内的数据。

2. **数据库文件安全**：SQLite 使用 WAL 模式，默认每 300 秒执行 WAL checkpoint 确保数据落盘。启动时若 SQLite 为空，会自动从旧版 `tracker_state.json` 一次性迁移数据到 SQLite，迁移成功后将 JSON 文件重命名为 `.migrated.<timestamp>` 归档。

3. **API 密钥安全**：未设置 `TRACKER_API_KEY` 时，所有管理端点（`/stats`、`/save_state`、`/shutdown`、`/add_torrent_info`、`/export_state`）将被禁用，日志中会记录警告。公网部署前必须设置强密钥。

4. **私有 IP 过滤**：默认 `TRACKER_ALLOW_PRIVATE_IP=true`，适合内网测试使用；公网部署建议设为 `false`，防止无效的内网 IP 污染 peer 列表。

5. **防火墙配置**：部署时需要同时开放 TCP 和 UDP 的对应端口（默认 6969），只开放 TCP 会导致 UDP Tracker 无法使用。

6. **文件描述符限制**：高并发场景下需要调大系统的文件描述符限制（systemd 配置中已设置 `LimitNOFILE=65536`），否则可能出现 "too many open files" 错误。

7. **NTP 时间同步**：虽然本服务不依赖时间戳认证，但建议服务器开启 NTP 时间同步，保证日志时间和统计数据准确。

8. **HTTPS 不推荐用于 announce**：绝大多数 BT 客户端对 HTTPS Tracker 支持不好，建议 announce 和 scrape 端点直接使用 HTTP，管理 API 和 `/metrics` 端点可以走 HTTPS 反向代理。

9. **数据库备份**：`tracker_state.db`（SQLite）是唯一的数据文件，建议定期备份。可使用 `GET /export_state` 端点导出 JSON 格式快照作为额外备份。

10. **速率限制**：HTTP 和 UDP 均默认启用速率限制。如果作为内网 Tracker 使用且流量较大，可根据需要调整 `HTTP_RATE_LIMIT_RPS`、`HTTP_RATE_LIMIT_BURST`、`UDP_RATE_LIMIT_PACKET_PER_SEC` 等参数或关闭限制。

11. **种子数量上限**：默认 `MAX_TORRENTS=1000000`，达到上限后新的 info_hash 的 announce 请求会返回空结果（不会崩溃），日志中会记录警告。

12. **冷种子淘汰**：Tracker 会自动清理“无活跃 peer 且无元数据”（`name`、`size` 等均为空）的种子条目——超过 `TRACKER_COLD_TORRENT_TIMEOUT`（默认 86400 秒）或数量超过 `TRACKER_MAX_COLD_TORRENTS`（默认 500000）时淘汰，防止内存中积累无用条目。带元数据的种子条目不会被清理。

---

## 测试

项目附带 pytest 测试套件（`tests/` 目录），覆盖工具函数、bencode 编解码、指标收集、速率限制、SQLite 持久层、announce 流程与 UDP 协议。测试均为隔离运行：SQLite 使用临时数据库文件、UDP 协议使用内存传输，不依赖真实端口或外部服务。

### 安装测试依赖

```bash
pip install -r requirements-dev.txt
```

> `requirements-dev.txt` 通过 `-r requirements.txt` 引入运行时依赖，并额外声明 `pytest`，一条命令即可完成安装。

### 运行测试

```bash
python -m pytest tests/ -q
```

代码面向 Python 3.11 编写（不使用 3.12+ 专属语法），测试套件在 3.11 及以上版本均可运行。