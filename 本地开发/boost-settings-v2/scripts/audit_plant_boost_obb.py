#!/usr/bin/env python3
"""Audit the plant Boost coverage OBB at resource and semantic levels."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path

from patch_missing_plant_boosts import (
    CLONE_SOURCES,
    DEFAULT_DURATION_SECONDS,
    FAST_RECHARGE,
    PLANT_PROPERTIES_INDEX,
    SAFE_FALLBACK_ALIASES,
    SPECIAL_FALLBACKS,
    find_packages,
    read_packet_data,
)
from patch_obb_fonts import iter_subgroups, parse_resources
from rton_tool import decode_bytes


PLANT_TYPES_INDEX = 4440
EXPECTED_INTERNAL_WITHOUT_BOOST = {
    "hollybarrierleaf2",
    "hollybarrierleafplantfood2",
    "noctarinecloud",
    "holiday_present_randomizer",
    "sprout",
    "servant_girl_besom_trap",
    "servant_girl_bell_trap",
    "servant_girl_tea_trap",
}


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def subgroup_map(obb: bytes) -> dict[str, bytes]:
    return {
        item["name"]: obb[item["offset"] : item["offset"] + item["size"]]
        for item in iter_subgroups(obb)
    }


def resources(obb: bytes) -> tuple[list[dict], bytes]:
    packages = find_packages(obb)
    packet = obb[packages["offset"] : packages["offset"] + packages["size"]]
    return parse_resources(packet), read_packet_data(packet)


def resource_bytes(items: list[dict], data: bytes, index: int) -> bytes:
    item = next(value for value in items if value["index"] == index)
    return data[item["offset"] : item["offset"] + item["size"]]


def property_map(document: dict) -> dict[str, dict]:
    return {
        alias: item
        for item in document.get("objects", [])
        for alias in item.get("aliases", [])
    }


def boost_coverage(properties: dict, plant_types: dict) -> tuple[list[str], list[str]]:
    aliases = property_map(properties)
    with_boost = []
    without_boost = []
    for item in plant_types.get("objects", []):
        data = item.get("objdata", {})
        plant = data.get("TypeName")
        reference = data.get("Properties", "")
        if not plant:
            continue
        alias = reference.removeprefix("RTID(").split("@", 1)[0]
        boosts = aliases.get(alias, {}).get("objdata", {}).get("Boosts") or []
        (with_boost if boosts else without_boost).append(plant)
    return with_boost, without_boost


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("input_obb", type=Path)
    parser.add_argument("output_obb", type=Path)
    parser.add_argument("report", type=Path)
    args = parser.parse_args()

    original = args.input_obb.read_bytes()
    patched = args.output_obb.read_bytes()
    original_groups = subgroup_map(original)
    patched_groups = subgroup_map(patched)
    if set(original_groups) != set(patched_groups):
        raise RuntimeError("OBB subgroup names changed")
    changed_groups = sorted(
        name for name in original_groups if original_groups[name] != patched_groups[name]
    )
    if changed_groups != ["Packages"]:
        raise RuntimeError(f"unexpected changed OBB subgroups: {changed_groups}")

    original_items, original_data = resources(original)
    patched_items, patched_data = resources(patched)
    if len(original_items) != len(patched_items):
        raise RuntimeError("Packages resource count changed")
    changed_resources = []
    for original_item, patched_item in zip(original_items, patched_items):
        if original_item["index"] != patched_item["index"]:
            raise RuntimeError("Packages resource order changed")
        original_bytes = resource_bytes(original_items, original_data, original_item["index"])
        patched_bytes = resource_bytes(patched_items, patched_data, patched_item["index"])
        if original_bytes != patched_bytes:
            changed_resources.append(patched_item["index"])
    if changed_resources != [PLANT_PROPERTIES_INDEX]:
        raise RuntimeError(f"unexpected changed Packages resources: {changed_resources}")

    original_rton = resource_bytes(original_items, original_data, PLANT_PROPERTIES_INDEX)
    patched_rton = resource_bytes(patched_items, patched_data, PLANT_PROPERTIES_INDEX)
    plant_types_rton = resource_bytes(patched_items, patched_data, PLANT_TYPES_INDEX)
    original_document = decode_bytes(original_rton)
    patched_document = decode_bytes(patched_rton)
    original_aliases = property_map(original_document)
    patched_aliases = property_map(patched_document)
    if set(original_aliases) != set(patched_aliases):
        raise RuntimeError("plant property aliases changed")

    expected_changed = SAFE_FALLBACK_ALIASES | set(SPECIAL_FALLBACKS) | set(CLONE_SOURCES)
    actual_changed = set()
    for alias in original_aliases:
        if original_aliases[alias] != patched_aliases[alias]:
            actual_changed.add(alias)
    if actual_changed != expected_changed:
        raise RuntimeError(
            f"unexpected semantically changed plant properties: {sorted(actual_changed)}"
        )

    for alias in SAFE_FALLBACK_ALIASES:
        boosts = patched_aliases[alias]["objdata"].get("Boosts") or []
        expected = [
            {
                "PlantBoostProps": FAST_RECHARGE,
                "Value": -1 / 3,
                "CooldownDurationSeconds": DEFAULT_DURATION_SECONDS,
            }
        ]
        if boosts != expected:
            raise RuntimeError(f"wrong safe fallback Boost definition: {alias}")
    for alias, record in SPECIAL_FALLBACKS.items():
        if patched_aliases[alias]["objdata"].get("Boosts") != [record]:
            raise RuntimeError(f"wrong special fallback Boost definition: {alias}")
    for alias, source_alias in CLONE_SOURCES.items():
        if patched_aliases[alias]["objdata"].get("Boosts") != original_aliases[source_alias][
            "objdata"
        ].get("Boosts"):
            raise RuntimeError(f"clone Boost definition differs from source: {alias}")

    plant_types = decode_bytes(plant_types_rton)
    with_boost, without_boost = boost_coverage(patched_document, plant_types)
    if set(without_boost) != EXPECTED_INTERNAL_WITHOUT_BOOST:
        raise RuntimeError(f"unexpected plant types without Boost definitions: {without_boost}")

    report = {
        "obb_subgroups": len(original_groups),
        "changed_subgroups": changed_groups,
        "packages_resources": len(original_items),
        "changed_packages_resource_indices": changed_resources,
        "semantically_changed_property_aliases": sorted(actual_changed),
        "plant_boost_coverage": {
            "plant_types": len(with_boost) + len(without_boost),
            "with_boost_definition": len(with_boost),
            "without_boost_definition": len(without_boost),
            "internal_types_without_boost": without_boost,
        },
        "loading_fonts_preserved": original_groups["LoadingFonts"]
        == patched_groups["LoadingFonts"],
        "input_sha256": sha256(original),
        "output_sha256": sha256(patched),
    }
    args.report.parent.mkdir(parents=True, exist_ok=True)
    args.report.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
