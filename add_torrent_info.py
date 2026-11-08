# -*- coding: utf-8 -*-
"""辅助客户端工具：解析本地 .torrent 文件并将元数据注册到 Tracker 的 /add_torrent_info 端点。

用法示例：
  python add_torrent_info.py example.torrent --api-key your-secret-key
  TRACKER_API_KEY=your-secret-key python add_torrent_info.py *.torrent --tracker http://127.0.0.1:6969
"""

import argparse
import hashlib
import json
import os
import sys
import time
import urllib.error
import urllib.request
from typing import Any

import bencodepy

TRACKER_DEFAULT_URL = "http://127.0.0.1:6969"
TRACKER_ENDPOINT = "/add_torrent_info"
ENCODING = "utf-8"
DEFAULT_CREATED_BY = "Torrent Tracker Script"

MAX_RETRIES = 3
RETRY_DELAY = 2
SUPPORTED_EXTENSIONS = (".torrent",)
REQUEST_TIMEOUT = 30


def read_torrent_file(torrent_path: str) -> dict[bytes, Any]:
    """读取并解析 .torrent 文件。"""
    try:
        with open(torrent_path, "rb") as f:
            torrent_data = bencodepy.decode(f.read())
    except OSError as exc:
        raise OSError(f"读取种子文件失败: {exc}") from exc
    except bencodepy.DecodingError as exc:
        raise ValueError(f"无效的种子文件格式: {exc}") from exc
    if not isinstance(torrent_data, dict):
        raise ValueError("无效的种子文件根结构（应为字典）")
    return torrent_data


def calculate_info_hash(torrent_data: dict[bytes, Any]) -> str:
    """计算种子的 40 字符十六进制 info_hash。"""
    info_dict = torrent_data.get(b"info")
    if not isinstance(info_dict, dict) or not info_dict:
        raise ValueError("种子文件缺少有效的 info 字典")
    bencode_encoded_info = bencodepy.encode(info_dict)
    return hashlib.sha1(bencode_encoded_info).hexdigest()


def get_torrent_name(torrent_data: dict[bytes, Any]) -> str:
    """提取种子名称。"""
    info_dict = torrent_data.get(b"info", {})
    raw_name = info_dict.get(b"name.utf-8") or info_dict.get(b"name", b"")
    if isinstance(raw_name, bytes):
        return raw_name.decode(ENCODING, errors="replace")
    return str(raw_name)


def get_torrent_size(torrent_data: dict[bytes, Any]) -> int:
    """计算种子总字节大小（兼容单文件与多文件模式）。"""
    info_dict = torrent_data.get(b"info", {})
    if b"length" in info_dict:
        return int(info_dict[b"length"])
    if b"files" in info_dict:
        return sum(int(file_entry[b"length"]) for file_entry in info_dict[b"files"])
    return 0


def extract_torrent_payload(torrent_path: str) -> dict[str, Any]:
    """从 .torrent 文件提取符合 /add_torrent_info 接口规范的 JSON 负载。"""
    torrent_data = read_torrent_file(torrent_path)
    info_dict = torrent_data.get(b"info", {})

    info_hash = calculate_info_hash(torrent_data)
    name = get_torrent_name(torrent_data)
    size = get_torrent_size(torrent_data)
    piece_length = int(info_dict.get(b"piece length", 0))

    raw_comment = torrent_data.get(b"comment.utf-8") or torrent_data.get(b"comment", b"")
    comment = (
        raw_comment.decode(ENCODING, errors="replace")
        if isinstance(raw_comment, bytes)
        else str(raw_comment)
    )

    raw_created_by = torrent_data.get(b"created by")
    if isinstance(raw_created_by, bytes):
        created_by = raw_created_by.decode(ENCODING, errors="replace")
    elif raw_created_by is not None:
        created_by = str(raw_created_by)
    else:
        created_by = DEFAULT_CREATED_BY

    creation_date = int(torrent_data.get(b"creation date", int(time.time())))

    return {
        "info_hash": info_hash,
        "name": name,
        "size": size,
        "piece_length": piece_length,
        "comment": comment,
        "created_by": created_by,
        "creation_date": creation_date,
    }


def add_torrent_to_tracker(
    tracker_url: str,
    torrent_path: str,
    api_key: str = "",
) -> bool:
    """将种子元数据上传至 Tracker（带自动重试）。返回是否成功。"""
    try:
        payload = extract_torrent_payload(torrent_path)
    except Exception as exc:
        print(f"解析种子失败 ({torrent_path}): {exc}", file=sys.stderr)
        return False

    body = json.dumps(payload).encode(ENCODING)
    url = f"{tracker_url.rstrip('/')}{TRACKER_ENDPOINT}"
    headers = {
        "User-Agent": "Torrent-Tracker-Client/1.0",
        "Content-Type": "application/json",
    }
    if api_key:
        headers["X-API-Key"] = api_key

    for attempt in range(MAX_RETRIES):
        req = urllib.request.Request(url, data=body, headers=headers, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=REQUEST_TIMEOUT) as resp:
                if 200 <= resp.status < 300:
                    print(
                        f"已成功上传种子元数据: {payload['name']} ({payload['info_hash']})"
                    )
                    return True
        except urllib.error.HTTPError as exc:
            err_body = exc.read().decode(ENCODING, errors="replace")
            # 401/403/400 等客户端错误无需重试
            if 400 <= exc.code < 500:
                print(
                    f"上传被拒绝 (HTTP {exc.code}): {err_body}",
                    file=sys.stderr,
                )
                return False
            if attempt < MAX_RETRIES - 1:
                print(f"第 {attempt + 1} 次尝试失败 (HTTP {exc.code})，{RETRY_DELAY} 秒后重试...")
                time.sleep(RETRY_DELAY)
            else:
                print(f"重试 {MAX_RETRIES} 次后仍失败: HTTP {exc.code} {err_body}", file=sys.stderr)
        except urllib.error.URLError as exc:
            if attempt < MAX_RETRIES - 1:
                print(f"第 {attempt + 1} 次连接失败 ({exc.reason})，{RETRY_DELAY} 秒后重试...")
                time.sleep(RETRY_DELAY)
            else:
                print(f"重试 {MAX_RETRIES} 次后仍无法连接: {exc}", file=sys.stderr)
    return False


def validate_torrent_file(torrent_path: str) -> bool:
    """校验文件路径与扩展名。"""
    if not os.path.exists(torrent_path):
        print(f"错误: 文件不存在: {torrent_path}", file=sys.stderr)
        return False
    _, ext = os.path.splitext(torrent_path)
    if ext.lower() not in SUPPORTED_EXTENSIONS:
        print(f"错误: 不支持的文件扩展名: {ext}", file=sys.stderr)
        return False
    return True


def main() -> int:
    parser = argparse.ArgumentParser(description="解析 .torrent 文件并上传元数据到 Tracker")
    parser.add_argument("torrent_files", nargs="+", help=".torrent 文件路径（可指定多个）")
    parser.add_argument(
        "--tracker",
        default=os.environ.get("TRACKER_URL", TRACKER_DEFAULT_URL),
        help=f"Tracker 服务地址（默认: {TRACKER_DEFAULT_URL}，或环境变量 TRACKER_URL）",
    )
    parser.add_argument(
        "--api-key",
        default=os.environ.get("TRACKER_API_KEY", ""),
        help="管理 API 密钥（默认读取环境变量 TRACKER_API_KEY）",
    )

    args = parser.parse_args()
    if not args.api_key:
        print(
            "提示: 未指定 --api-key 且未设置环境变量 TRACKER_API_KEY，管理接口可能会返回 401/403。",
            file=sys.stderr,
        )

    ok_all = True
    for torrent_file in args.torrent_files:
        if validate_torrent_file(torrent_file):
            print(f"正在处理: {torrent_file}")
            if not add_torrent_to_tracker(args.tracker, torrent_file, api_key=args.api_key):
                ok_all = False
        else:
            ok_all = False
    return 0 if ok_all else 1


if __name__ == "__main__":
    sys.exit(main())
