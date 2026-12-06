# -*- coding: utf-8 -*-
"""utils 模块纯函数测试。"""
import pytest

from config import SENTINEL_HUGE
from utils import (
    bytes_to_hex,
    constant_time_compare,
    constant_time_compare_int,
    get_all,
    get_first,
    get_int,
    hex_to_bytes,
    is_private_ip,
    is_truthy,
    is_valid_ip,
    maybe_hex_to_bytes,
    normalize_ip,
    parse_query_string_raw,
    percent_decode_bytes,
    udp_key_from_api_key,
)


def test_hex_roundtrip():
    b = b"\x00\x01\xfe\xff" + b"x" * 16
    assert hex_to_bytes(bytes_to_hex(b)) == b


def test_hex_to_bytes_odd_length_raises():
    with pytest.raises(ValueError):
        hex_to_bytes("abc")


def test_constant_time_compare():
    assert constant_time_compare(b"abc", b"abc")
    assert not constant_time_compare(b"abc", b"abd")
    assert not constant_time_compare(b"abc", b"abcd")
    assert constant_time_compare("abc", b"abc")


def test_constant_time_compare_int():
    assert constant_time_compare_int(12345, 12345)
    assert not constant_time_compare_int(12345, 12346)
    assert constant_time_compare_int(-1, (1 << 64) - 1)


def test_percent_decode():
    assert percent_decode_bytes(b"") == b""
    assert percent_decode_bytes(b"a+b") == b"a b"
    assert percent_decode_bytes(b"a%20b") == b"a b"
    assert percent_decode_bytes(b"%41") == b"A"
    assert percent_decode_bytes(b"plain") == b"plain"
    assert percent_decode_bytes(b"bad%zz") == b"bad%zz"


def test_parse_query():
    assert parse_query_string_raw(b"") == {}
    assert parse_query_string_raw(b"a=1&b=2&a=3") == {b"a": [b"1", b"3"], b"b": [b"2"]}
    assert parse_query_string_raw(b"flag") == {b"flag": [b""]}


def test_get_first_all_int():
    qs = {b"n": [b"5"], b"neg": [b"-3"], b"multi": [b"1", b"2"]}
    assert get_first(qs, "n") == b"5"
    assert get_first(qs, "missing") is None
    assert get_all(qs, "multi") == [b"1", b"2"]
    assert get_int(qs, "n") == 5
    assert get_int(qs, "neg") == 0
    assert get_int(qs, "neg", negative_as_huge=True) == SENTINEL_HUGE
    assert get_int(qs, "missing", default=7) == 7
    assert get_int(qs, "multi") == 1


def test_is_truthy():
    for t in (b"1", b"true", b"TRUE", b"yes", b"on", b"On"):
        assert is_truthy(t)
    for f in (b"0", b"false", b"no", b"off", b"", None):
        assert not is_truthy(f)


def test_ip_helpers():
    assert is_private_ip("127.0.0.1")
    assert is_private_ip("10.0.0.1")
    assert is_private_ip("192.168.1.1")
    assert is_private_ip("::1")
    assert not is_private_ip("8.8.8.8")
    assert not is_private_ip("2001:4860:4860::8888")
    assert is_private_ip("not-an-ip")
    assert is_valid_ip("8.8.8.8")
    assert is_valid_ip("::1")
    assert not is_valid_ip("999.999.999.999")
    assert normalize_ip("::ffff:8.8.8.8") == "8.8.8.8"
    assert normalize_ip("8.8.8.8") == "8.8.8.8"
    assert normalize_ip("2001:0db8:0000::0001") == "2001:db8::1"


def test_maybe_hex_to_bytes():
    assert maybe_hex_to_bytes(None) is None
    assert maybe_hex_to_bytes(b"ab" * 20) == bytes.fromhex("ab" * 20)
    assert maybe_hex_to_bytes(b"z" * 40) == b"z" * 40
    assert maybe_hex_to_bytes(b"short") == b"short"


def test_udp_key_from_api_key():
    assert udp_key_from_api_key("") is None
    assert udp_key_from_api_key("12345") == 12345
    derived = udp_key_from_api_key("some-secret")
    assert isinstance(derived, int)
    assert -(2 ** 31) <= derived < 2 ** 31
    assert derived != 0
    assert udp_key_from_api_key("some-secret") == derived
    assert udp_key_from_api_key("0") is not None
    assert udp_key_from_api_key("0") != 0
