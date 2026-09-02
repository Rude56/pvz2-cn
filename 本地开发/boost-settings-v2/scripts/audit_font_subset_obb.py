#!/usr/bin/env python3
"""Verify that an OBB rebuild changes only the LoadingFonts TTF resource."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path

from patch_obb_fonts import decompress, iter_subgroups, parse_resources, u32


TARGET_GROUP = "LoadingFonts"
TARGET_FONT = "FBUSV8C5EI.TTF"


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def packets(obb: bytes) -> list[tuple[str, bytes]]:
    return [
        (item["name"], obb[item["offset"] : item["offset"] + item["size"]])
        for item in iter_subgroups(obb)
    ]


def packet_resources(packet: bytes) -> dict[str, bytes]:
    data_offset = u32(packet, 24)
    compressed_size = u32(packet, 28)
    decompressed_size = u32(packet, 32)
    compressed = packet[data_offset : data_offset + compressed_size]
    data = compressed if u32(packet, 16) & 2 == 0 else decompress(compressed, decompressed_size)
    return {
        item["name"].replace("\\", "/"): data[item["offset"] : item["offset"] + item["size"]]
        for item in parse_resources(packet)
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("original_obb", type=Path)
    parser.add_argument("candidate_obb", type=Path)
    parser.add_argument("expected_font", type=Path)
    parser.add_argument("report", type=Path)
    args = parser.parse_args()

    original = args.original_obb.read_bytes()
    candidate = args.candidate_obb.read_bytes()
    original_packets = packets(original)
    candidate_packets = packets(candidate)
    original_names = [name for name, _ in original_packets]
    candidate_names = [name for name, _ in candidate_packets]
    if original_names != candidate_names:
        raise RuntimeError("OBB subgroup names or order changed")

    changed_groups = [
        name
        for (name, old_packet), (_, new_packet) in zip(original_packets, candidate_packets)
        if old_packet != new_packet
    ]
    if changed_groups != [TARGET_GROUP]:
        raise RuntimeError(f"unexpected changed subgroups: {changed_groups}")

    old_loading = next(packet for name, packet in original_packets if name == TARGET_GROUP)
    new_loading = next(packet for name, packet in candidate_packets if name == TARGET_GROUP)
    old_resources = packet_resources(old_loading)
    new_resources = packet_resources(new_loading)
    if old_resources.keys() != new_resources.keys():
        raise RuntimeError("LoadingFonts resource names changed")
    changed_resources = [
        name for name in old_resources if old_resources[name] != new_resources[name]
    ]
    font_matches = [
        name for name in new_resources if name.rsplit("/", 1)[-1].casefold() == TARGET_FONT.casefold()
    ]
    if len(font_matches) != 1:
        raise RuntimeError(f"expected one {TARGET_FONT}, found {len(font_matches)}")
    font_name = font_matches[0]
    if changed_resources != [font_name]:
        raise RuntimeError(f"unexpected changed LoadingFonts resources: {changed_resources}")
    expected_font = args.expected_font.read_bytes()
    if new_resources[font_name] != expected_font:
        raise RuntimeError("rebuilt OBB font does not match expected font")

    report = {
        "subgroup_count": len(original_packets),
        "changed_subgroups": changed_groups,
        "loading_fonts_resource_count": len(old_resources),
        "changed_loading_fonts_resources": changed_resources,
        "font_sha256": sha256(expected_font),
        "original_obb_sha256": sha256(original),
        "candidate_obb_sha256": sha256(candidate),
    }
    args.report.parent.mkdir(parents=True, exist_ok=True)
    args.report.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
