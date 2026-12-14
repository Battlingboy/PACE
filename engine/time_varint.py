"""Lossless sorted timestamp blocks: int64 first value and unsigned LEB128 adjacent deltas."""
import struct


FIRST = struct.Struct("<q")


def encode(values, low, high):
    values = iter(values)
    first = next(values, None)
    if first is None:
        return b""
    if first != low:
        raise ValueError("timestamp column does not start at the block minimum")
    encoded = bytearray(FIRST.pack(first))
    previous = first
    for value in values:
        if not previous <= value <= high:
            raise ValueError("timestamp column is unordered or outside the block range")
        delta = value - previous
        while delta >= 128:
            encoded.append((delta & 127) | 128)
            delta >>= 7
        encoded.append(delta)
        previous = value
    if previous != high:
        raise ValueError("timestamp column does not end at the block maximum")
    return bytes(encoded)


def decode(blob, low, high, count):
    if count == 0 and not blob:
        return []
    if count < 1 or len(blob) < FIRST.size or FIRST.unpack_from(blob)[0] != low:
        raise ValueError("invalid first timestamp or count")
    values = [low]
    delta = shift = 0
    for octet in blob[FIRST.size:]:
        if len(values) == count or (shift == 63 and octet > 1):
            raise ValueError("invalid timestamp varint length")
        delta |= (octet & 127) << shift
        if octet & 128:
            shift += 7
            continue
        value = values[-1] + delta
        if value > high or (shift and octet == 0):
            raise ValueError("invalid timestamp delta")
        values.append(value)
        delta = shift = 0
    if shift or len(values) != count or values[-1] != high:
        raise ValueError("timestamp column is truncated or outside the block range")
    return values
