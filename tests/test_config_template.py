# -*- coding: utf-8 -*-
"""默认配置模板 / 自动生成 tracker.toml 的 WebSocket 键测试（Python 3.11 tomllib）。"""

import tomllib

from config import _DEFAULT_CONFIG_TEMPLATE, _create_default_config


def test_default_template_has_ws_keys():
    data = tomllib.loads(_DEFAULT_CONFIG_TEMPLATE)
    assert data["TRACKER_ENABLE_WEBSOCKET"] is True
    assert data["TRACKER_WS_MAX_OFFERS"] == 82
    assert data["TRACKER_WS_MAX_CONNECTIONS"] == 5000
    assert data["TRACKER_WS_MAX_MESSAGE_SIZE"] == 65536
    assert data["TRACKER_WS_MAX_CONNECTIONS_PER_IP"] == 100
    assert data["TRACKER_WS_ALLOWED_ORIGINS"] == ""


def test_create_default_config_writes_ws_keys(tmp_path):
    target = tmp_path / "tracker.toml"
    generated = _create_default_config([str(target)])
    assert generated is not None
    text = target.read_text(encoding="utf-8")
    assert text == _DEFAULT_CONFIG_TEMPLATE
    data = tomllib.loads(text)
    assert data["TRACKER_ENABLE_WEBSOCKET"] is True
    assert data["TRACKER_WS_MAX_OFFERS"] == 82
    assert data["TRACKER_WS_MAX_CONNECTIONS"] == 5000
    assert data["TRACKER_WS_MAX_MESSAGE_SIZE"] == 65536
    assert data["TRACKER_WS_MAX_CONNECTIONS_PER_IP"] == 100
    assert data["TRACKER_WS_ALLOWED_ORIGINS"] == ""


def test_create_default_config_does_not_overwrite_existing(tmp_path):
    target = tmp_path / "tracker.toml"
    target.write_text("# custom config\n", encoding="utf-8")
    generated = _create_default_config([str(target)])
    assert generated == str(target)
    assert target.read_text(encoding="utf-8") == "# custom config\n"
