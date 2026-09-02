#!/usr/bin/env python3
"""Patch the Packages font RTON and rebuild its OBB subgroup deterministically."""

from __future__ import annotations

import argparse
import hashlib
import json
import struct
import sys
import zlib
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR / "vendor"))

import zstandard  # type: ignore

from rton_tool import decode_bytes, encode_value


FONT_RESOURCE_INDEX = 18
CHINESE_FONT = "fbUsv8C5eI Regular"


def u32(data: bytes | bytearray, offset: int) -> int:
    return struct.unpack_from("<I", data, offset)[0]


def set_u32(data: bytearray, offset: int, value: int) -> None:
    struct.pack_into("<I", data, offset, value)


def align(value: int, boundary: int = 4096) -> int:
    return (value + boundary - 1) & -boundary


def pad(data: bytes | bytearray, boundary: int = 4096) -> bytes:
    return bytes(data) + bytes(align(len(data), boundary) - len(data))


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def iter_subgroups(obb: bytes | bytearray):
    count = u32(obb, 40)
    table_offset = u32(obb, 44)
    entry_size = u32(obb, 48)
    for index in range(count):
        entry = table_offset + index * entry_size
        yield {
            "index": index,
            "entry": entry,
            "name": bytes(obb[entry:entry + 128]).split(b"\0", 1)[0].decode("utf-8"),
            "offset": u32(obb, entry + 128),
            "size": u32(obb, entry + 132),
        }


def parse_resources(packet: bytes | bytearray):
    info_size = u32(packet, 72)
    info_offset = u32(packet, 76)
    cursor = info_offset
    limit = info_offset + info_size
    cached_names: dict[bytes, int] = {}
    resources = []
    resource_index = 0
    while cursor < limit:
        name = b""
        for cached_name in list(cached_names):
            if cached_names[cached_name] + info_offset <= cursor:
                cached_names.pop(cached_name)
            else:
                name = cached_name
        byte = b""
        while byte != b"\0":
            name += byte
            byte = bytes(packet[cursor:cursor + 1])
            cursor += 1
            length = int.from_bytes(bytes(packet[cursor:cursor + 3]) + b"\0", "little") * 4
            cursor += 3
            if length:
                cached_names[name] = length
        is_image = u32(packet, cursor) == 1
        offset_position = cursor + 4
        size_position = cursor + 8
        file_offset = u32(packet, offset_position)
        file_size = u32(packet, size_position)
        cursor += 12
        if is_image:
            cursor += 20
            continue
        resources.append(
            {
                "index": resource_index,
                "name": name.decode("utf-8", errors="replace"),
                "offset": file_offset,
                "size": file_size,
                "offset_position": offset_position,
                "size_position": size_position,
            }
        )
        resource_index += 1
    return resources


def decompress(data: bytes, expected_size: int) -> bytes:
    if data.startswith(b"\x28\xb5\x2f\xfd"):
        result = zstandard.ZstdDecompressor().decompress(data, max_output_size=expected_size)
    else:
        result = zlib.decompress(data)
    if len(result) != expected_size:
        raise RuntimeError(f"decompressed size mismatch: {len(result)} != {expected_size}")
    return result


def recompress(data: bytes, original: bytes) -> bytes:
    if original.startswith(b"\x28\xb5\x2f\xfd"):
        return zstandard.ZstdCompressor(level=15, threads=0).compress(data)
    return zlib.compress(data, 9)


def build_font_rton(original_rton: bytes, json_output: Path) -> tuple[bytes, list[str]]:
    document = decode_bytes(original_rton)
    changed = []
    for item in document.get("objects", []):
        details = item.get("objdata", {})
        font = details.get("Font")
        if font and font != CHINESE_FONT:
            changed.append(details.get("TypeName", "<unnamed>"))
            details["Font"] = CHINESE_FONT
    if not changed:
        raise RuntimeError("font RTON did not contain any non-Chinese typefaces")
    json_output.parent.mkdir(parents=True, exist_ok=True)
    json_output.write_text(json.dumps(document, ensure_ascii=False, indent=2), encoding="utf-8")
    rebuilt = encode_value(document)
    if decode_bytes(rebuilt) != document:
        raise RuntimeError("font RTON semantic round-trip mismatch")
    return rebuilt, changed


def patch_packet(packet_bytes: bytes, replacement_rton: bytes):
    packet = bytearray(packet_bytes)
    if packet[:4] != b"pgsr":
        raise RuntimeError("Packages subgroup is not an RSG packet")
    flags = u32(packet, 16)
    data_offset = u32(packet, 24)
    compressed_size = u32(packet, 28)
    decompressed_size = u32(packet, 32)
    image_offset = u32(packet, 40)
    compressed_image_size = u32(packet, 44)
    compressed = bytes(packet[data_offset:data_offset + compressed_size])
    data = bytearray(compressed if flags & 2 == 0 else decompress(compressed, decompressed_size))
    resources = parse_resources(packet)
    target = next(item for item in resources if item["index"] == FONT_RESOURCE_INDEX)
    ordered_offsets = sorted({item["offset"] for item in resources} | {len(data)})
    next_offset = next(value for value in ordered_offsets if value > target["offset"])
    old_allocation = next_offset - target["offset"]
    new_allocation = align(len(replacement_rton))
    replacement_block = replacement_rton + bytes(new_allocation - len(replacement_rton))
    data[target["offset"]:target["offset"] + old_allocation] = replacement_block
    delta = new_allocation - old_allocation

    set_u32(packet, target["size_position"], len(replacement_rton))
    for item in resources:
        if item["offset"] > target["offset"]:
            set_u32(packet, item["offset_position"], item["offset"] + delta)

    data = bytearray(pad(data))
    if flags & 2:
        new_compressed = pad(recompress(bytes(data), compressed))
    else:
        new_compressed = bytes(data)
    image_data = bytes(packet[image_offset:image_offset + compressed_image_size])
    prefix = packet[:data_offset]
    rebuilt = bytearray(prefix + new_compressed + image_data)
    set_u32(rebuilt, 28, len(new_compressed))
    set_u32(rebuilt, 32, len(data))
    set_u32(rebuilt, 40, data_offset + len(new_compressed))
    return pad(rebuilt), {
        "resource_name": target["name"],
        "old_rton_size": target["size"],
        "new_rton_size": len(replacement_rton),
        "old_allocation": old_allocation,
        "new_allocation": new_allocation,
        "decompressed_delta": delta,
        "old_packet_size": len(packet_bytes),
        "new_packet_size": align(len(rebuilt)),
    }


def patch_obb(obb_bytes: bytes, replacement_rton: bytes):
    obb = bytearray(obb_bytes)
    groups = list(iter_subgroups(obb))
    packages = [item for item in groups if item["name"].casefold() == "packages"]
    if len(packages) != 1:
        raise RuntimeError(f"expected one Packages subgroup, found {len(packages)}")
    target = packages[0]
    old_packet = bytes(obb[target["offset"]:target["offset"] + target["size"]])
    new_packet, report = patch_packet(old_packet, replacement_rton)
    delta = len(new_packet) - target["size"]
    obb[target["offset"]:target["offset"] + target["size"]] = new_packet

    for item in groups:
        if item["offset"] > target["offset"]:
            set_u32(obb, item["entry"] + 128, item["offset"] + delta)
    set_u32(obb, target["entry"] + 132, len(new_packet))
    mirror = new_packet[16:36] + new_packet[32:36] + new_packet[40:52]
    obb[target["entry"] + 140:target["entry"] + 176] = mirror
    report.update(
        {
            "packages_offset": target["offset"],
            "outer_delta": delta,
            "old_obb_size": len(obb_bytes),
            "new_obb_size": len(obb),
        }
    )
    return bytes(obb), report


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("input_obb", type=Path)
    parser.add_argument("output_obb", type=Path)
    parser.add_argument("--font-json", type=Path, required=True)
    parser.add_argument("--font-rton", type=Path, required=True)
    args = parser.parse_args()

    original = args.input_obb.read_bytes()
    groups = list(iter_subgroups(original))
    packages = next(item for item in groups if item["name"].casefold() == "packages")
    packet = original[packages["offset"]:packages["offset"] + packages["size"]]
    data_offset = u32(packet, 24)
    compressed_size = u32(packet, 28)
    decompressed_size = u32(packet, 32)
    compressed = packet[data_offset:data_offset + compressed_size]
    data = compressed if u32(packet, 16) & 2 == 0 else decompress(compressed, decompressed_size)
    target = next(item for item in parse_resources(packet) if item["index"] == FONT_RESOURCE_INDEX)
    original_rton = data[target["offset"]:target["offset"] + target["size"]]

    replacement_rton, changed = build_font_rton(original_rton, args.font_json)
    args.font_rton.parent.mkdir(parents=True, exist_ok=True)
    args.font_rton.write_bytes(replacement_rton)
    rebuilt, report = patch_obb(original, replacement_rton)
    args.output_obb.parent.mkdir(parents=True, exist_ok=True)
    args.output_obb.write_bytes(rebuilt)
    report.update(
        {
            "changed_typefaces": len(changed),
            "typefaces": changed,
            "input_sha256": sha256(original),
            "output_sha256": sha256(rebuilt),
            "font_rton_sha256": sha256(replacement_rton),
        }
    )
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
