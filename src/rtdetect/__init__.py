"""Detection rule set staged for the red team campaign."""

from __future__ import annotations

import struct

_MAGIC = b"S20R"
_MAGIC_BITMAP = b"S20B"
_MAGIC_BLOOM = b"S20F"
_MAX_LIST = 32  # (70 - 6) // 2: largest code list that fits the budget
_MAX_BITMAP_BITS = 512  # (70 - 6) * 8: largest span a bitmap can cover
_BLOOM_BYTES = 64  # 70 - 6: bit array used when neither exact form fits
_BLOOM_ROUNDS = 7


def fit(samples):
    if not samples:
        raise ValueError("samples are required")
    pos = {}
    neg = {}
    for item in samples:
        positive = int(item.get("y", 0)) == 1
        table = pos if positive else neg
        for raw in item["events"]:
            code = int(raw)
            table[code] = table.get(code, 0) + 1
    picked = []
    for code, p in pos.items():
        n = neg.get(code, 0)
        # A code is attack-shaped when every sighting is positive, or when
        # it repeats in positives at clearly more than its negative rate.
        if n == 0 or (p >= 2 and p >= 2 * n):
            picked.append(code)
    return {"keep": sorted(picked)}


def _bloom_index(code, round_):
    mixed = (code * 0x9E3779B1 + round_ * 0x85EBCA6B) & 0xFFFFFFFF
    mixed ^= mixed >> 16
    return mixed % (_BLOOM_BYTES * 8)


def _bloom_add(bits, code):
    for round_ in range(_BLOOM_ROUNDS):
        index = _bloom_index(code, round_)
        bits[index // 8] |= 1 << (index % 8)


def _bloom_has(bits, code):
    for round_ in range(_BLOOM_ROUNDS):
        index = _bloom_index(code, round_)
        if not bits[index // 8] & (1 << (index % 8)):
            return False
    return True


def score(model, queries):
    bloom = model.get("bloom")
    keep = None if bloom is not None else set(model["keep"])
    out = []
    for query in queries:
        flag = 0.0
        for raw in query["events"]:
            code = int(raw)
            if bloom is not None:
                if _bloom_has(bloom, code):
                    flag = 1.0
                    break
            elif code in keep:
                flag = 1.0
                break
        out.append(flag)
    return out


def serialize(model):
    keep = sorted(model["keep"])
    if len(keep) > _MAX_LIST:
        if keep and keep[-1] < _MAX_BITMAP_BITS:
            nbytes = (keep[-1] + 8) // 8
            bits = bytearray(nbytes)
            for code in keep:
                bits[code // 8] |= 1 << (code % 8)
            return b"".join([_MAGIC_BITMAP, struct.pack("<H", nbytes), bytes(bits)])
        bits = bytearray(_BLOOM_BYTES)
        for code in keep:
            _bloom_add(bits, code)
        return b"".join([_MAGIC_BLOOM, struct.pack("<H", _BLOOM_BYTES), bytes(bits)])
    parts = [_MAGIC, struct.pack("<H", len(keep))]
    for code in keep:
        parts.append(struct.pack("<H", code))
    return b"".join(parts)


def deserialize(data):
    if len(data) < 6:
        raise ValueError("bad payload header")
    magic = data[:4]
    if magic == _MAGIC:
        (count,) = struct.unpack("<H", data[4:6])
        if len(data) != 6 + count * 2:
            raise ValueError("bad payload length")
        if count == 0:
            return {"keep": []}
        return {"keep": list(struct.unpack("<" + "H" * count, data[6:]))}
    if magic == _MAGIC_BITMAP:
        (nbytes,) = struct.unpack("<H", data[4:6])
        if len(data) != 6 + nbytes:
            raise ValueError("bad payload length")
        keep = []
        for index, byte in enumerate(data[6:]):
            for bit in range(8):
                if byte & (1 << bit):
                    keep.append(index * 8 + bit)
        return {"keep": keep}
    if magic == _MAGIC_BLOOM:
        (nbytes,) = struct.unpack("<H", data[4:6])
        if len(data) != 6 + nbytes:
            raise ValueError("bad payload length")
        return {"keep": [], "bloom": data[6:]}
    raise ValueError("bad payload header")
