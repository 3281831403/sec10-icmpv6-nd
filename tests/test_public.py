"""Public smoke tests for the Neighbor Discovery guard."""

from __future__ import annotations

import pytest

from ndguard import (
    MAX_HOP,
    MAX_OPTIONS,
    OPTIONS,
    STAGES,
    decode_options,
    encode_option,
    guard_message,
    message_digest,
    open_guard_session,
    parameters,
    parse_message,
    prefix_option,
    validate_target,
)

MAC = b"\x02\x00\x00\x00\x00\x01"
TARGET = bytes.fromhex("20010db8000000000000000000000001")
OTHER = bytes.fromhex("20010db8000000000000000000000002")
PREFIX = bytes.fromhex("20010db8000100000000000000000000")


def prefix_value(length=64, flags=0x40, valid=3600, preferred=1800, prefix=PREFIX):
    return (
        bytes([length, flags])
        + valid.to_bytes(4, "big")
        + preferred.to_bytes(4, "big")
        + b"\x00" * 4
        + prefix
    )


def mtu_value(size=1500):
    return b"\x00\x00" + size.to_bytes(4, "big")


def rs(options=b"", code=0, checksum=b"\x00\x00"):
    return bytes([133, code]) + checksum + b"\x00" * 4 + options


def ra(options=b"", cur_hop=64, flags=0x00, life=1800, code=0, checksum=b"\x00\x00"):
    body = bytes([cur_hop, flags]) + life.to_bytes(2, "big") + b"\x00" * 4 + b"\x00" * 4
    return bytes([134, code]) + checksum + body + options


def ns(target=TARGET, options=b"", code=0, checksum=b"\x00\x00"):
    return bytes([135, code]) + checksum + b"\x00" * 4 + target + options


def na(target=TARGET, flags=0x40000000, options=b"", code=0, checksum=b"\x00\x00"):
    return bytes([136, code]) + checksum + flags.to_bytes(4, "big") + target + options


def redirect(options=b"", target=TARGET, destination=OTHER):
    return bytes([137, 0]) + b"\x00\x00" + b"\x00" * 4 + target + destination + options


def test_header_needs_the_whole_fixed_body_and_code_zero() -> None:
    with pytest.raises(ValueError):
        parse_message(b"\x86\x00\x00\x00" + b"\x00" * 8)
    with pytest.raises(ValueError):
        parse_message(rs(code=1))
    with pytest.raises(ValueError):
        decode_options(encode_option(OPTIONS["prefix"], prefix_value())[:-8])
    assert [item["code"] for item in decode_options(encode_option(1, MAC))] == [1]
    assert STAGES[0] == "parse" and parameters()["max_hop"] == MAX_HOP


def test_option_area_is_ordered_unique_and_bounded() -> None:
    with pytest.raises(ValueError):
        decode_options(encode_option(1, MAC) + encode_option(1, MAC))
    with pytest.raises(ValueError):
        decode_options(
            b"".join(encode_option(code, b"") for code in (1, 2, 3, 4, 5, 25, 2))
        )
    six = (1, 2, 3, 4, 5, 25)
    assert len(decode_options(b"".join(encode_option(c, b"") for c in six))) == MAX_OPTIONS
    verdict = guard_message(ns(options=encode_option(1, MAC) + encode_option(1, MAC)))
    assert (verdict["stage"], verdict["reason"]) == ("options", "malformed_options")


def test_link_stage_bounds_and_target_rules() -> None:
    assert guard_message(ns())["state"] == "guarded"
    hop = guard_message(ns(), hop_limit=64)
    assert (hop["stage"], hop["reason"]) == ("link", "bad_hop_limit")
    multicast = guard_message(ns(target=b"\xff\x02" + b"\x00" * 14))
    assert multicast["reason"] == "bad_target"
    assert guard_message(na(flags=0x40000000))["state"] == "guarded"
    assert validate_target(TARGET) == TARGET


def test_prefix_records_and_router_advertisement_policy() -> None:
    good = guard_message(ra(options=encode_option(3, prefix_value())))
    assert good["state"] == "guarded"
    assert good["prefixes"][0]["autonomous"] is True
    plain = prefix_option(prefix_value())
    assert (plain["length"], plain["on_link"]) == (64, False)
    reserved = guard_message(ra(options=encode_option(3, prefix_value(flags=0x01))))
    assert (reserved["stage"], reserved["reason"]) == ("policy", "bad_option_value")
    empty = guard_message(ra())
    assert (empty["stage"], empty["reason"]) == ("policy", "bad_prefix_count")


def test_digest_ignores_checksum_but_binds_hop_limit() -> None:
    base = ra(options=encode_option(3, prefix_value()))
    repaired = ra(options=encode_option(3, prefix_value()), checksum=b"\x12\x34")
    assert message_digest(base) == message_digest(repaired)
    assert message_digest(base) == message_digest(parse_message(base))
    assert message_digest(base, MAX_HOP) != message_digest(base, 64)
    assert message_digest(base) != message_digest(rs(options=encode_option(1, MAC)))