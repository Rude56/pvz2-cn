#!/usr/bin/env python3
"""Replace the Chinese TTF in LoadingFonts and rebuild the containing OBB."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path

from patch_obb_fonts import (
    align,
    decompress,
    iter_subgroups,
    pad,
    parse_resources,
    recompress,
    set_u32,
    u32,
)


FONT_RESOURCE = "FBUSV8C5EI.TTF"


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def patch_packet(packet_bytes: bytes, replacement: bytes) -> tuple[bytes, dict]:
    packet = bytearray(packet_bytes)
    if packet[:4] != b"pgsr":
        raise RuntimeError("LoadingFonts subgroup is not an RSG packet")
    flags = u32(packet, 16)
    data_offset = u32(packet, 24)
    compressed_size = u32(packet, 28)
    decompressed_size = u32(packet, 32)
    image_offset = u32(packet, 40)
    compressed_image_size = u32(packet, 44)
    compressed = bytes(packet[data_offset : data_offset + compressed_size])
    data = bytearray(compressed if flags & 2 == 0 else decompress(compressed, decompressed_size))
    resources = parse_resources(packet)
    matches = [
        item
        for item in resources
        if item["name"].replace("\\", "/").rsplit("/", 1)[-1].casefold()
        == FONT_RESOURCE.casefold()
    ]
    if len(matches) != 1:
        raise RuntimeError(f"expected one {FONT_RESOURCE!r}, found {len(matches)}")
    target = matches[0]
    original_font = bytes(data[target["offset"] : target["offset"] + target["size"]])

    ordered_offsets = sorted({item["offset"] for item in resources} | {len(data)})
    next_offset = next(value for value in ordered_offsets if value > target["offset"])
    old_allocation = next_offset - target["offset"]
    new_allocation = align(len(replacement))
    replacement_block = replacement + bytes(new_allocation - len(replacement))
    data[target["offset"] : target["offset"] + old_allocation] = replacement_block
    delta = new_allocation - old_allocation

    set_u32(packet, target["size_position"], len(replacement))
    for item in resources:
        if item["offset"] > target["offset"]:
            set_u32(packet, item["offset_position"], item["offset"] + delta)

    data = bytearray(pad(data))
    new_compressed = pad(recompress(bytes(data), compressed)) if flags & 2 else bytes(data)
    image_data = bytes(packet[image_offset : image_offset + compressed_image_size])
    rebuilt = bytearray(packet[:data_offset] + new_compressed + image_data)
    set_u32(rebuilt, 28, len(new_compressed))
    set_u32(rebuilt, 32, len(data))
    set_u32(rebuilt, 40, data_offset + len(new_compressed))
    return pad(rebuilt), {
        "resource": target["name"],
        "old_font_size": target["size"],
        "new_font_size": len(replacement),
        "old_font_sha256": sha256(original_font),
        "new_font_sha256": sha256(replacement),
        "old_allocation": old_allocation,
        "new_allocation": new_allocation,
        "decompressed_delta": delta,
        "old_packet_size": len(packet_bytes),
        "new_packet_size": align(len(rebuilt)),
    }


def patch_obb(original: bytes, replacement: bytes) -> tuple[bytes, dict]:
    obb = bytearray(original)
    groups = list(iter_subgroups(obb))
    matches = [item for item in groups if item["name"].casefold() == "loadingfonts"]
    if len(matches) != 1:
        raise RuntimeError(f"expected one LoadingFonts subgroup, found {len(matches)}")
    target = matches[0]
    old_packet = bytes(obb[target["offset"] : target["offset"] + target["size"]])
    new_packet, report = patch_packet(old_packet, replacement)
    outer_delta = len(new_packet) - target["size"]
    obb[target["offset"] : target["offset"] + target["size"]] = new_packet

    for item in groups:
        if item["offset"] > target["offset"]:
            set_u32(obb, item["entry"] + 128, item["offset"] + outer_delta)
    set_u32(obb, target["entry"] + 132, len(new_packet))
    mirror = new_packet[16:36] + new_packet[32:36] + new_packet[40:52]
    obb[target["entry"] + 140 : target["entry"] + 176] = mirror
    report.update(
        {
            "loading_fonts_offset": target["offset"],
            "outer_delta": outer_delta,
            "old_obb_size": len(original),
            "new_obb_size": len(obb),
        }
    )
    return bytes(obb), report


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("input_obb", type=Path)
    parser.add_argument("replacement_font", type=Path)
    parser.add_argument("output_obb", type=Path)
    parser.add_argument("report", type=Path)
    args = parser.parse_args()

    original = args.input_obb.read_bytes()
    replacement = args.replacement_font.read_bytes()
    rebuilt, report = patch_obb(original, replacement)
    args.output_obb.parent.mkdir(parents=True, exist_ok=True)
    args.output_obb.write_bytes(rebuilt)
    report.update({"input_sha256": sha256(original), "output_sha256": sha256(rebuilt)})
    args.report.parent.mkdir(parents=True, exist_ok=True)
    args.report.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
