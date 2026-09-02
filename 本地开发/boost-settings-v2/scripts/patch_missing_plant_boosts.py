#!/usr/bin/env python3
"""Add one safe Boost definition to selectable plants that have none."""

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
from rton_tool import decode_bytes, encode_value


PLANT_PROPERTIES_INDEX = 4439
FAST_RECHARGE = "RTID(BoostFastRecharge@PropertySheets)"
EXTRA_TOUGHNESS = "RTID(BoostExtraToughness@PropertySheets)"
DEFAULT_DURATION_SECONDS = 28800

# These are real seed packets with no native Boost record. Fast recharge is
# useful for all of them and does not invoke plant-specific combat behavior.
SAFE_FALLBACK_ALIASES = {
    "MarigoldDefault",
    "SunGunDefault",
    "FilamintDefault",
    "PeppermintDefault",
    "WintermintDefault",
    "EnlightenmintDefault",
    "ReinforcemintDefault",
    "BombardmintDefault",
    "AilmintDefault",
    "EnchantmintDefault",
    "ContainmintDefault",
    "EnforcemintDefault",
    "ArmamintDefault",
    "ConcealmintDefault",
    "SpearmintDefault",
    "AppeasemintDefault",
}

# Imitater has no packet-cooldown property of its own, so a recharge modifier
# would only add an icon. Toughness remains meaningful after it transforms.
SPECIAL_FALLBACKS = {
    "ImitaterDefault": {
        "PlantBoostProps": EXTRA_TOUGHNESS,
        "Value": 3,
        "CooldownDurationSeconds": DEFAULT_DURATION_SECONDS,
    }
}

# Preserve the established effect of the corresponding normal plant.
CLONE_SOURCES = {
    "HMZombossSnapdragonDefault": "SnapdragonDefault",
    "DevSnapPeaDefault": "SnapPeaDefault",
    "DevPuffballDefault": "PuffballDefault",
    "DevKernelpultDefault": "KernelpultDefault",
    "CarnieMinigameCoconutCannon": "CoconutCannonDefault",
}


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def find_packages(obb: bytes | bytearray) -> dict:
    matches = [item for item in iter_subgroups(obb) if item["name"].casefold() == "packages"]
    if len(matches) != 1:
        raise RuntimeError(f"expected one Packages subgroup, found {len(matches)}")
    return matches[0]


def read_packet_data(packet: bytes | bytearray) -> bytes:
    flags = u32(packet, 16)
    data_offset = u32(packet, 24)
    compressed_size = u32(packet, 28)
    decompressed_size = u32(packet, 32)
    compressed = bytes(packet[data_offset : data_offset + compressed_size])
    return compressed if flags & 2 == 0 else decompress(compressed, decompressed_size)


def build_replacement(original_rton: bytes) -> tuple[bytes, dict]:
    document = decode_bytes(original_rton)
    aliases = {
        alias: item
        for item in document.get("objects", [])
        for alias in item.get("aliases", [])
    }
    expected = SAFE_FALLBACK_ALIASES | set(SPECIAL_FALLBACKS) | set(CLONE_SOURCES)
    missing = sorted(alias for alias in expected if alias not in aliases)
    if missing:
        raise RuntimeError(f"plant property aliases are missing: {missing}")

    changed: dict[str, dict] = {}
    fallback_record = {
        "PlantBoostProps": FAST_RECHARGE,
        "Value": -1 / 3,
        "CooldownDurationSeconds": DEFAULT_DURATION_SECONDS,
    }
    for alias in sorted(SAFE_FALLBACK_ALIASES):
        data = aliases[alias].get("objdata", {})
        if data.get("Boosts"):
            raise RuntimeError(f"refusing to replace an existing Boost definition: {alias}")
        data["Boosts"] = [dict(fallback_record)]
        changed[alias] = dict(fallback_record)

    for alias, record in sorted(SPECIAL_FALLBACKS.items()):
        data = aliases[alias].get("objdata", {})
        if data.get("Boosts"):
            raise RuntimeError(f"refusing to replace an existing Boost definition: {alias}")
        data["Boosts"] = [dict(record)]
        changed[alias] = dict(record)

    for alias, source_alias in sorted(CLONE_SOURCES.items()):
        data = aliases[alias].get("objdata", {})
        source_boosts = aliases[source_alias].get("objdata", {}).get("Boosts") or []
        if data.get("Boosts"):
            raise RuntimeError(f"refusing to replace an existing Boost definition: {alias}")
        if len(source_boosts) != 1:
            raise RuntimeError(f"expected one source Boost definition: {source_alias}")
        record = dict(source_boosts[0])
        data["Boosts"] = [record]
        changed[alias] = record

    rebuilt = encode_value(document)
    if decode_bytes(rebuilt) != document:
        raise RuntimeError("plant properties RTON semantic round-trip mismatch")
    return rebuilt, {"changed_aliases": changed, "changed_count": len(changed)}


def patch_packet(packet_bytes: bytes, replacement: bytes) -> tuple[bytes, dict]:
    packet = bytearray(packet_bytes)
    if packet[:4] != b"pgsr":
        raise RuntimeError("Packages subgroup is not an RSG packet")
    flags = u32(packet, 16)
    data_offset = u32(packet, 24)
    compressed_size = u32(packet, 28)
    decompressed_size = u32(packet, 32)
    image_offset = u32(packet, 40)
    compressed_image_size = u32(packet, 44)
    compressed = bytes(packet[data_offset : data_offset + compressed_size])
    data = bytearray(compressed if flags & 2 == 0 else decompress(compressed, decompressed_size))
    resources = parse_resources(packet)
    target = next(item for item in resources if item["index"] == PLANT_PROPERTIES_INDEX)

    ordered_offsets = sorted({item["offset"] for item in resources} | {len(data)})
    next_offset = next(value for value in ordered_offsets if value > target["offset"])
    old_allocation = next_offset - target["offset"]
    new_allocation = align(len(replacement))
    data[target["offset"] : target["offset"] + old_allocation] = replacement + bytes(
        new_allocation - len(replacement)
    )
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
        "resource_index": PLANT_PROPERTIES_INDEX,
        "resource_name": target["name"],
        "old_rton_size": target["size"],
        "new_rton_size": len(replacement),
        "old_allocation": old_allocation,
        "new_allocation": new_allocation,
        "decompressed_delta": delta,
        "old_packet_size": len(packet_bytes),
        "new_packet_size": align(len(rebuilt)),
    }


def patch_obb(original: bytes, replacement: bytes) -> tuple[bytes, dict]:
    obb = bytearray(original)
    groups = list(iter_subgroups(obb))
    target = find_packages(obb)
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
            "packages_offset": target["offset"],
            "outer_delta": outer_delta,
            "old_obb_size": len(original),
            "new_obb_size": len(obb),
        }
    )
    return bytes(obb), report


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("input_obb", type=Path)
    parser.add_argument("output_obb", type=Path)
    parser.add_argument("report", type=Path)
    parser.add_argument("--rton-output", type=Path)
    args = parser.parse_args()

    original = args.input_obb.read_bytes()
    packages = find_packages(original)
    packet = original[packages["offset"] : packages["offset"] + packages["size"]]
    data = read_packet_data(packet)
    target = next(
        item for item in parse_resources(packet) if item["index"] == PLANT_PROPERTIES_INDEX
    )
    original_rton = data[target["offset"] : target["offset"] + target["size"]]
    replacement, change_report = build_replacement(original_rton)
    rebuilt, container_report = patch_obb(original, replacement)

    args.output_obb.parent.mkdir(parents=True, exist_ok=True)
    args.output_obb.write_bytes(rebuilt)
    if args.rton_output:
        args.rton_output.parent.mkdir(parents=True, exist_ok=True)
        args.rton_output.write_bytes(replacement)
    report = {
        **change_report,
        **container_report,
        "input_sha256": sha256(original),
        "output_sha256": sha256(rebuilt),
        "plant_properties_rton_sha256": sha256(replacement),
    }
    args.report.parent.mkdir(parents=True, exist_ok=True)
    args.report.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
