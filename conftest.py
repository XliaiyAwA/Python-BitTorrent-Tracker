# -*- coding: utf-8 -*-
"""pytest 配置：确保仓库根目录在 sys.path 中，顶层模块可直接 import。"""
import os
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))


def pytest_configure(config):
    # Windows + 受限令牌环境:pytest 的 TempPathFactory 硬编码 mode=0o700,
    # Python 3.14 在 Windows 上会把它变成 owner-only ACL,令牌 owner 与
    # 文件 owner 不匹配时后续子目录创建/目录删除全部 PermissionError。
    # 归一为 0o777 让 ACL 从父目录继承(仅 Windows 生效;POSIX 下 umask
    # 会把 0o777 收敛回常规权限,行为不变)。
    if sys.platform == "win32":
        # 临时根也放进仓库内（.gitignore 已忽略 .test_tmp/），避免依赖系统
        # 临时目录里可能残留的低完整性级别目录（低 IL 令牌删不掉）。
        temproot = REPO_ROOT / ".test_tmp"
        temproot.mkdir(exist_ok=True)
        os.environ["PYTEST_DEBUG_TEMPROOT"] = str(temproot)
        _orig_mkdir = Path.mkdir

        def _mkdir_inherit(self, mode=0o777, parents=False, exist_ok=False):
            return _orig_mkdir(self, 0o777, parents=parents, exist_ok=exist_ok)

        Path.mkdir = _mkdir_inherit
