#!/usr/bin/env python3
"""Audit the v3 settings crash fix and report plant Boost coverage."""

from __future__ import annotations

import hashlib
import json
import sys
import zipfile
from pathlib import Path

VENDOR = Path(__file__).with_name("vendor")
sys.path.insert(0, str(VENDOR))

import capstone

from patch_native_v2 import ElfImage
from rton_tool import decode_bytes


ROOT = Path(__file__).resolve().parents[1]
PACKAGE_ROOT = ROOT.parents[1]
OUTPUT = ROOT / "output" / "candidate-v3"
NATIVE = ROOT / "output" / "native-v3"
INDEX = ROOT / "analysis" / "obb-indexed" / "_index"
APK = OUTPUT / "APK" / "PvZ2-Reflourished-1.4.2-中文Boost设置-v3-unsigned.apk"
SIGNED_APK = OUTPUT / "APK" / "PvZ2-Reflourished-1.4.2-中文Boost设置候选-v3.apk"
BASE_APK = PACKAGE_ROOT / "APK" / "PvZ2-Reflourished-1.4.2-中文Boost完整版.apk"
EXPECTED_APK_CHANGES = {"lib/arm64-v8a/libPVZ2.so", "lib/arm64-v8a/libRFLib.so"}


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def instructions(image: ElfImage, address: int, size: int):
    engine = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
    return list(engine.disasm(image.read(address, size), address))


def zip_payloads(path: Path) -> dict[str, bytes]:
    with zipfile.ZipFile(path) as archive:
        return {
            item.filename: archive.read(item)
            for item in archive.infolist()
            if not item.is_dir() and not item.filename.upper().startswith("META-INF/")
        }


def plant_boost_coverage() -> dict:
    properties = decode_bytes((INDEX / "04439.rton").read_bytes())["objects"]
    plant_types = decode_bytes((INDEX / "04440.rton").read_bytes())["objects"]
    property_map = {
        alias: item
        for item in properties
        for alias in item.get("aliases", [])
        if alias
    }
    with_boost = []
    without_boost = []
    missing_properties = []
    for item in plant_types:
        data = item.get("objdata", {})
        plant = data.get("TypeName", "")
        if not plant:
            continue
        reference = data.get("Properties", "")
        alias = reference.removeprefix("RTID(").split("@", 1)[0] if reference.startswith("RTID(") else ""
        properties_item = property_map.get(alias)
        if properties_item is None:
            missing_properties.append(plant)
            without_boost.append(plant)
            continue
        boosts = properties_item.get("objdata", {}).get("Boosts") or []
        (with_boost if boosts else without_boost).append(plant)
    return {
        "plant_types": len(with_boost) + len(without_boost),
        "with_native_boost_definition": len(with_boost),
        "without_native_boost_definition": len(without_boost),
        "missing_property_sheet": missing_properties,
        "plants_without_native_boost_definition": without_boost,
    }


def main() -> int:
    rfl = ElfImage((NATIVE / "libRFLib.so").read_bytes())
    current_rfl = ElfImage((ROOT / "analysis" / "current" / "libRFLib.so").read_bytes())
    pvz = ElfImage((NATIVE / "libPVZ2.so").read_bytes())
    original_pvz = ElfImage(
        (ROOT / "analysis" / "original" / "lib" / "arm64-v8a" / "libPVZ2.so").read_bytes()
    )

    if rfl.read(0x300B30, 4) != current_rfl.read(0x300B30, 4):
        raise RuntimeError("reserved settings event 0x33 is still patched")
    if rfl.read(0x1232E8, 16) != current_rfl.read(0x1232E8, 16):
        raise RuntimeError("original settings jump table was modified")

    create = instructions(rfl, 0x4F5000, 0x100)
    created_ids = [
        int(item.op_str.split("#", 1)[1], 0)
        for item in create
        if item.mnemonic == "mov" and item.op_str.startswith("w1, #")
    ]
    if 0x38 not in created_ids or 0x39 not in created_ids:
        raise RuntimeError(f"new settings IDs are missing: {created_ids}")
    if 0x33 in created_ids or 0x34 in created_ids:
        raise RuntimeError(f"reserved settings IDs are reused: {created_ids}")

    dispatch = instructions(rfl, 0x4F5480, 0x20)
    dispatch_text = [f"{item.mnemonic} {item.op_str}" for item in dispatch]
    if not any("#0x38" in value for value in dispatch_text) or not any(
        "#0x39" in value for value in dispatch_text
    ):
        raise RuntimeError("v3 settings event dispatcher is incomplete")

    for address, size in ((0x10CCC18, 12), (0x1137478, 8), (0x11374B8, 12)):
        if pvz.read(address, size) != original_pvz.read(address, size):
            raise RuntimeError(f"Boost type mapping is not restored at {address:#x}")

    base_payloads = zip_payloads(BASE_APK)
    apk_changes = {}
    for apk in (APK, SIGNED_APK):
        payloads = zip_payloads(apk)
        if set(payloads) != set(base_payloads):
            raise RuntimeError(f"{apk.name} payload entry set differs from the base APK")
        changed = sorted(name for name in payloads if payloads[name] != base_payloads[name])
        if set(changed) != EXPECTED_APK_CHANGES:
            raise RuntimeError(f"unexpected payload changes in {apk.name}: {changed}")
        if payloads["lib/arm64-v8a/libPVZ2.so"] != (NATIVE / "libPVZ2.so").read_bytes():
            raise RuntimeError(f"{apk.name} does not contain the v3 libPVZ2.so")
        if payloads["lib/arm64-v8a/libRFLib.so"] != (NATIVE / "libRFLib.so").read_bytes():
            raise RuntimeError(f"{apk.name} does not contain the v3 libRFLib.so")
        apk_changes[apk.name] = changed

    report = {
        "settings_crash_fix": {
            "reserved_ids_preserved": ["0x33", "0x34"],
            "new_ids": ["0x38", "0x39"],
            "original_jump_table_preserved": True,
            "event_entry_dispatch_hook": "0x300910",
        },
        "boost_type_mappings_restored": True,
        "apk_payload_changes": apk_changes,
        "plant_boost_coverage": plant_boost_coverage(),
        "artifacts": {
            "unsigned_apk_sha256": sha256(APK),
            "signed_apk_sha256": sha256(SIGNED_APK),
            "libPVZ2_sha256": sha256(NATIVE / "libPVZ2.so"),
            "libRFLib_sha256": sha256(NATIVE / "libRFLib.so"),
        },
    }
    audit_dir = OUTPUT / "audit"
    audit_dir.mkdir(parents=True, exist_ok=True)
    (audit_dir / "REPORT.json").write_text(
        json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    print(json.dumps(report, ensure_ascii=True, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
