"""Neighbor Discovery message guard.

An access router hands every inbound ICMPv6 Neighbor Discovery packet to the
guard.  The guard walks the packet through six ordered stages -- parse, link,
options, target, policy, verdict -- and stops at the first stage that refuses
it, so a refused packet keeps only the stage names it reached and no digest.

Wire shape: one type byte, one code byte, a two byte checksum, a fixed body
whose size depends on the type, then a run of eight octet option records.  An
option record carries a type byte and a length byte counted in eight octet
units, so the option area is always a multiple of eight and a length byte of
zero is meaningless.  Option types are in non-descending order; only prefix
information records may repeat.

The checksum is not part of the verdict digest: a retransmission that repairs
the checksum must keep the same digest.  The hop limit and the source address
are metadata of the capture, not part of the wire image: the hop limit enters
through the link stage and is also bound into the digest.
"""

from __future__ import annotations

import hashlib

ERROR = "invalid neighbor discovery message"

MAX_HOP = 255
MAX_OPTIONS = 6
MAX_PREFIXES = 3
MIN_MTU = 1280
MAX_MTU = 65535

STAGES = ["parse", "link", "options", "target", "policy", "verdict"]

TYPES = {133: "RS", 134: "RA", 135: "NS", 136: "NA", 137: "REDIRECT"}

OPTIONS = {
    "source_ll": 1,
    "target_ll": 2,
    "prefix": 3,
    "redirect_ll": 4,
    "mtu": 5,
    "rdnss": 25,
}

FIXED = {133: 4, 134: 12, 135: 20, 136: 20, 137: 36}

PERMITTED = {
    133: (1,),
    134: (1, 3, 5, 25),
    135: (1,),
    136: (2,),
    137: (2, 4),
}

RA_RESERVED = 0x07
NA_RESERVED = 0x1FFFFFFF
NA_SOLICITED = 0x40000000
PREFIX_RESERVED = 0x3F
PREFIX_AUTONOMOUS = 0x40


def parameters():
    """Tables and limits the guard works with."""
    return {
        "max_hop": MAX_HOP,
        "max_options": MAX_OPTIONS,
        "max_prefixes": MAX_PREFIXES,
        "min_mtu": MIN_MTU,
        "max_mtu": MAX_MTU,
        "message_types": dict(TYPES),
        "options": dict(OPTIONS),
        "permitted": {key: list(value) for key, value in PERMITTED.items()},
        "stages": list(STAGES),
    }


def encode_option(code, value):
    """Build one option record, padding its value to a whole number of units."""
    if not isinstance(code, int) or code not in OPTIONS.values():
        raise ValueError(ERROR)
    data = bytes(value)
    units = (len(data) + 9) // 8
    if units < 1 or units > 255:
        raise ValueError(ERROR)
    return bytes([code, units]) + data + b"\x00" * (units * 8 - 2 - len(data))


def _scan(blob):
    """Split an option stream into records without judging their order."""
    data = bytes(blob)
    items = []
    pos = 0
    while pos < len(data):
        if pos + 2 > len(data):
            raise ValueError(ERROR)
        code = data[pos]
        units = data[pos + 1]
        end = pos + units * 8
        if units == 0 or end > len(data):
            raise ValueError(ERROR)
        items.append({"code": code, "value": data[pos + 2 : end]})
        pos = end
    return items


def decode_options(blob):
    """Option records in wire order; only the prefix record may repeat."""
    data = bytes(blob)
    if len(data) % 8:
        raise ValueError(ERROR)
    items = _scan(data)
    last = 0
    seen = set()
    for item in items:
        code = item["code"]
        if code not in OPTIONS.values():
            raise ValueError(ERROR)
        if code < last:
            raise ValueError(ERROR)
        if code in seen and code != OPTIONS["prefix"]:
            raise ValueError(ERROR)
        seen.add(code)
        last = code
    if len(items) > MAX_OPTIONS:
        raise ValueError(ERROR)
    return items


def parse_message(raw):
    """Header, fixed body and a lenient option scan; order is judged later."""
    data = bytes(raw)
    if len(data) < 4:
        raise ValueError(ERROR)
    kind = data[0]
    if kind not in TYPES:
        raise ValueError(ERROR)
    if data[1] != 0:
        raise ValueError(ERROR)
    if len(data) < 4 + FIXED[kind]:
        raise ValueError(ERROR)
    fixed = data[4 : 4 + FIXED[kind]]
    tail = data[4 + FIXED[kind] :]
    message = {
        "type": kind,
        "code": data[1],
        "checksum": data[2:4],
        "fixed": fixed,
        "tail": tail,
        "options": [],
        "target": None,
        "flags": 0,
        "cur_hop": None,
        "life": None,
    }
    try:
        message["options"] = _scan(tail)
    except ValueError:
        # A malformed option stream is refused at the options stage.
        message["options"] = []
    if kind in (135, 136):
        message["target"] = fixed[4:20]
        if kind == 136:
            message["flags"] = int.from_bytes(fixed[0:4], "big")
    elif kind == 137:
        message["target"] = fixed[4:20]
    elif kind == 134:
        message["cur_hop"] = fixed[0]
        message["flags"] = fixed[1]
        message["life"] = int.from_bytes(fixed[2:4], "big")
    return message


def validate_target(raw, kind=136):
    """Return the target address of a solicitation, advertisement or redirect.

    The target is a sixteen byte unicast address; an advertisement must not
    carry the unspecified address.
    """
    data = bytes(raw)
    if len(data) != 16:
        raise ValueError(ERROR)
    if kind not in (135, 136, 137):
        raise ValueError(ERROR)
    if data[0] == 0xFF:
        raise ValueError(ERROR)
    if kind == 136 and data == b"\x00" * 16:
        raise ValueError(ERROR)
    return data


def prefix_option(value):
    """Decode one prefix information record."""
    data = bytes(value)
    if len(data) != 30:
        raise ValueError(ERROR)
    length = data[0]
    flags = data[1]
    if length > 128:
        raise ValueError(ERROR)
    if flags & PREFIX_RESERVED:
        raise ValueError(ERROR)
    valid = int.from_bytes(data[2:6], "big")
    preferred = int.from_bytes(data[6:10], "big")
    if preferred > valid:
        raise ValueError(ERROR)
    prefix = data[14:30]
    if prefix[0] == 0xFF:
        raise ValueError(ERROR)
    if flags & PREFIX_AUTONOMOUS:
        if length != 64:
            raise ValueError(ERROR)
        if prefix[0] == 0xFE and (prefix[1] & 0xC0) == 0x80:
            raise ValueError(ERROR)
    return {
        "length": length,
        "on_link": bool(flags & 0x80),
        "autonomous": bool(flags & PREFIX_AUTONOMOUS),
        "valid": valid,
        "preferred": preferred,
        "prefix": prefix,
    }


def message_digest(message, hop_limit=MAX_HOP):
    """Digest over the wire image without checksum or padding.

    The checksum is deliberately absent so a retransmission that repairs it
    keeps the same digest; the capture hop limit is bound into the digest.
    """
    parsed = message if isinstance(message, dict) else parse_message(message)
    blob = bytearray([parsed["type"], parsed["code"], hop_limit & 0xFF])
    blob.extend(parsed["fixed"])
    for item in parsed["options"]:
        blob.append(item["code"])
        blob.append((len(item["value"]) + 9) // 8)
        blob.extend(item["value"])
    return hashlib.sha256(bytes(blob)).digest()


def guard_message(raw, hop_limit=MAX_HOP, policy=None):
    """Verdict for one packet, without the stage trace."""
    result = open_guard_session(raw, hop_limit, policy)
    return {
        "state": result["state"],
        "stage": result["stage"],
        "reason": result["reason"],
        "msg_type": result["msg_type"],
        "prefixes": result["prefixes"],
        "mtu": result["mtu"],
        "digest": result["digest"],
        "accepted": result["state"] == "guarded",
    }


def open_guard_session(raw, hop_limit=MAX_HOP, policy=None):
    """Every stage in order; a refusal keeps only the stages it reached."""
    stages = list(STAGES)
    result = {
        "state": "rejected",
        "stage": "parse",
        "reason": "",
        "stages": ["parse"],
        "msg_type": None,
        "hop_limit": hop_limit,
        "target": None,
        "prefixes": (),
        "mtu": None,
        "digest": None,
    }
    try:
        message = parse_message(raw)
    except ValueError:
        result["reason"] = "malformed"
        return result
    result["msg_type"] = message["type"]

    result["stage"] = "link"
    if hop_limit != MAX_HOP:
        result["stages"] = stages[:2]
        result["reason"] = "bad_hop_limit"
        return result

    result["stage"] = "options"
    try:
        options = decode_options(message["tail"])
    except ValueError:
        result["stages"] = stages[:3]
        result["reason"] = "malformed_options"
        return result
    allowed = PERMITTED[message["type"]]
    for item in options:
        if item["code"] not in allowed:
            result["stages"] = stages[:3]
            result["reason"] = "option_not_permitted"
            return result
    message["options"] = options

    result["stage"] = "target"
    try:
        if message["target"] is not None:
            result["target"] = validate_target(message["target"], message["type"])
        if message["type"] == 136:
            if message["flags"] & NA_RESERVED:
                raise ValueError(ERROR)
            if not message["flags"] & NA_SOLICITED:
                raise ValueError(ERROR)
        if message["type"] == 137:
            destination = message["fixed"][20:36]
            if destination[0] == 0xFF:
                raise ValueError(ERROR)
    except ValueError:
        result["stages"] = stages[:4]
        result["reason"] = "bad_target"
        return result

    result["stage"] = "policy"
    allowed_types = None
    if isinstance(policy, dict):
        allowed_types = policy.get("allowed_types")
    if allowed_types is not None and message["type"] not in tuple(allowed_types):
        result["stages"] = stages[:5]
        result["reason"] = "type_not_allowed"
        return result
    prefixes = []
    mtu = None
    try:
        for item in options:
            if item["code"] == OPTIONS["prefix"]:
                prefixes.append(prefix_option(item["value"]))
            elif item["code"] == OPTIONS["mtu"]:
                value = bytes(item["value"])
                if len(value) != 6:
                    raise ValueError(ERROR)
                size = int.from_bytes(value[2:6], "big")
                if size < MIN_MTU or size > MAX_MTU:
                    raise ValueError(ERROR)
                mtu = size
            elif item["code"] == OPTIONS["rdnss"]:
                value = bytes(item["value"])
                if len(value) < 22 or (len(value) - 6) % 16:
                    raise ValueError(ERROR)
                for pos in range(6, len(value), 16):
                    if value[pos] == 0xFF:
                        raise ValueError(ERROR)
    except ValueError:
        result["stages"] = stages[:5]
        result["reason"] = "bad_option_value"
        return result

    if message["type"] == 134:
        if not 1 <= len(prefixes) <= MAX_PREFIXES:
            result["stages"] = stages[:5]
            result["reason"] = "bad_prefix_count"
            return result
        if message["cur_hop"] != 0 and message["cur_hop"] < 64:
            result["stages"] = stages[:5]
            result["reason"] = "bad_cur_hop"
            return result
        if message["flags"] & RA_RESERVED:
            result["stages"] = stages[:5]
            result["reason"] = "bad_ra_flags"
            return result

    if message["type"] == 137:
        if not any(item["code"] == OPTIONS["target_ll"] for item in options):
            result["stages"] = stages[:5]
            result["reason"] = "missing_target_ll"
            return result

    result["state"] = "guarded"
    result["stage"] = "verdict"
    result["stages"] = stages
    result["prefixes"] = tuple(prefixes)
    result["mtu"] = mtu
    result["digest"] = message_digest(message, hop_limit)
    return result