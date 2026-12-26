#!/usr/bin/env python3
"""Replace the fixed OBB endpoint and expected size in the signed public APK.

After the equal-length byte patch, only the string_ids table is re-sorted and the
DEX header checksum / SHA-1 signature are recomputed. No external tools needed:
ART requires string_ids to be ordered by UTF-16 code unit values, and the
in-place byte replacement can break that ordering.
"""

from __future__ import annotations

import argparse
import hashlib
import struct
import zipfile
import zlib
from pathlib import Path


OLD_URL = (
    b"http://www.bgcol.cn:23323/obb/main.675.com.ea.game.pvz2_rfl.obb"
    b"?private=0000000000000000000000000000000"
)
OLD_SIZE = struct.pack("<I", 0x4FFA7000)
NEW_SIZE = struct.pack("<I", 0x4FFFD000)
DEX_ENTRY = "classes2.dex"


def _read_uleb128(data: bytes | bytearray, offset: int) -> tuple[int, int]:
    result = 0
    shift = 0
    while True:
        if offset >= len(data):
            raise ValueError("truncated ULEB128 in dex string_data")
        byte = data[offset]
        offset += 1
        result |= (byte & 0x7F) << shift
        if not (byte & 0x80):
            return result, offset
        shift += 7
        if shift > 35:
            raise ValueError("ULEB128 too large in dex string_data")


def _string_key(data: bytes | bytearray, string_data_off: int) -> bytes:
    """Return the DEX string sort key: UTF-16 code units in big-endian order."""
    utf16_len, pos = _read_uleb128(data, string_data_off)
    terminator = data.find(b"\x00", pos)
    if terminator < 0:
        raise ValueError("unterminated MUTF-8 string in dex")

    raw = data[pos:terminator]
    units: list[int] = []
    i = 0
    while i < len(raw):
        b = raw[i]
        if 0x01 <= b <= 0x7F:
            units.append(b)
            i += 1
        elif 0xC0 <= b <= 0xDF and i + 1 < len(raw):
            units.append(((b & 0x1F) << 6) | (raw[i + 1] & 0x3F))
            i += 2
        elif 0xE0 <= b <= 0xEF and i + 2 < len(raw):
            units.append(
                ((b & 0x0F) << 12)
                | ((raw[i + 1] & 0x3F) << 6)
                | (raw[i + 2] & 0x3F)
            )
            i += 3
        else:
            raise ValueError("invalid MUTF-8 byte in dex string_data")
    if len(units) != utf16_len:
        raise ValueError("utf16_length does not match dex string_data")
    return struct.pack(f">{len(units)}H", *units)


def _header_fmt(data: bytes | bytearray) -> str:
    if data[:4] != b"dex\n":
        raise ValueError("not a dex file")
    endian_tag = struct.unpack_from("<I", data, 40)[0]
    if endian_tag == 0x12345678:
        return "<"
    if endian_tag == 0x78563412:
        return ">"
    raise ValueError(f"unsupported dex endian_tag: {endian_tag:#x}")


def verify_dex(data: bytes | bytearray) -> None:
    """Check header integrity and string_ids ordering (ART's verifier rules)."""
    fmt = _header_fmt(data)
    file_size = struct.unpack_from(fmt + "I", data, 32)[0]
    header_size = struct.unpack_from(fmt + "I", data, 36)[0]
    string_ids_size, string_ids_off = struct.unpack_from(fmt + "II", data, 56)
    if file_size != len(data):
        raise ValueError("dex file_size does not match actual length")
    checksum = struct.unpack_from(fmt + "I", data, 8)[0]
    if checksum != (zlib.adler32(data[12:]) & 0xFFFFFFFF):
        raise ValueError("dex Adler32 checksum mismatch")
    if bytes(data[12:32]) != hashlib.sha1(data[32:]).digest():
        raise ValueError("dex SHA-1 signature mismatch")
    if string_ids_off < header_size or string_ids_off + 4 * string_ids_size > len(data):
        raise ValueError("dex string_ids range out of bounds")

    keys = [
        _string_key(data, struct.unpack_from(fmt + "I", data, string_ids_off + 4 * i)[0])
        for i in range(string_ids_size)
    ]
    for i in range(1, len(keys)):
        if keys[i - 1] >= keys[i]:
            raise ValueError(f"out-of-order string_ids at index {i}")


def fix_string_ids(data: bytearray) -> None:
    """Sort string_ids in place and recompute the DEX header checksum / SHA-1."""
    fmt = _header_fmt(data)
    string_ids_size, string_ids_off = struct.unpack_from(fmt + "II", data, 56)
    if string_ids_off + 4 * string_ids_size > len(data):
        raise ValueError("dex string_ids range out of bounds")

    entries = [
        struct.unpack_from(fmt + "I", data, string_ids_off + 4 * i)[0]
        for i in range(string_ids_size)
    ]
    entries.sort(key=lambda off: _string_key(data, off))
    for i, off in enumerate(entries):
        struct.pack_into(fmt + "I", data, string_ids_off + 4 * i, off)

    data[12:32] = hashlib.sha1(data[32:]).digest()
    struct.pack_into(fmt + "I", data, 8, zlib.adler32(data[12:]) & 0xFFFFFFFF)
    verify_dex(data)


def patch_dex(data: bytes, new_url: bytes) -> bytes:
    if len(new_url) != len(OLD_URL):
        raise ValueError(f"new URL must be exactly {len(OLD_URL)} bytes")
    if data.count(OLD_URL) != 1:
        raise RuntimeError(f"expected one old URL occurrence, found {data.count(OLD_URL)}")
    if data.count(OLD_SIZE) != 1:
        raise RuntimeError(f"expected one old size occurrence, found {data.count(OLD_SIZE)}")
    if data.count(NEW_SIZE):
        raise RuntimeError("new OBB size is unexpectedly already present")

    patched = bytearray(data.replace(OLD_URL, new_url, 1).replace(OLD_SIZE, NEW_SIZE, 1))
    fix_string_ids(patched)

    if patched.count(new_url) != 1 or patched.count(NEW_SIZE) != 1:
        raise RuntimeError("patched dex failed endpoint or size validation")
    return bytes(patched)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("source", type=Path)
    parser.add_argument("destination", type=Path)
    parser.add_argument("url")
    args = parser.parse_args()
    new_url = args.url.encode("ascii")

    with zipfile.ZipFile(args.source) as source, zipfile.ZipFile(args.destination, "w") as destination:
        for info in source.infolist():
            # These are regenerated by apksigner after the APK is zipaligned.
            if info.filename.upper().startswith("META-INF/"):
                continue
            payload = source.read(info.filename)
            if info.filename == DEX_ENTRY:
                payload = patch_dex(payload, new_url)
            destination.writestr(info, payload)

    with zipfile.ZipFile(args.destination) as output:
        dex = output.read(DEX_ENTRY)
        verify_dex(dex)
        if dex.count(new_url) != 1 or dex.count(NEW_SIZE) != 1:
            raise RuntimeError("output APK failed endpoint or size validation")
    print(f"built {args.destination} sha256={hashlib.sha256(args.destination.read_bytes()).hexdigest()}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
