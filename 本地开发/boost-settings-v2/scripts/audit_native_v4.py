#!/usr/bin/env python3
"""Audit the fixed-range v4 settings implementation."""

from __future__ import annotations

import hashlib
import json
import sys
import zipfile
from pathlib import Path

VENDOR = Path(__file__).with_name("vendor")
sys.path.insert(0, str(VENDOR))

import capstone

from patch_native_v2 import ElfImage, small_string


ROOT = Path(__file__).resolve().parents[1]
NATIVE = ROOT / "output" / "native-v4-final"
OUTPUT = ROOT / "output" / "candidate-v4-final"
BASE_APK = ROOT.parents[1] / "APK" / "PvZ2-Reflourished-1.4.2-中文Boost完整版.apk"
SIGNED_APK = OUTPUT / "APK" / "PvZ2-Reflourished-1.4.2-中文Boost设置修复-v4.apk"
EXPECTED_APK_CHANGES = {"lib/arm64-v8a/libPVZ2.so", "lib/arm64-v8a/libRFLib.so"}


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def instruction(image: ElfImage, address: int):
    engine = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
    return next(engine.disasm(image.read(address, 4), address))


def zip_payloads(path: Path) -> dict[str, bytes]:
    with zipfile.ZipFile(path) as archive:
        return {
            item.filename: archive.read(item)
            for item in archive.infolist()
            if not item.is_dir() and not item.filename.upper().startswith("META-INF/")
        }


def require_branch(image: ElfImage, address: int, target: int) -> None:
    item = instruction(image, address)
    if item.mnemonic != "b" or int(item.op_str.lstrip("#"), 0) != target:
        raise RuntimeError(f"unexpected branch at {address:#x}: {item.mnemonic} {item.op_str}")


def main() -> int:
    rfl = ElfImage((NATIVE / "libRFLib.so").read_bytes())
    current_rfl = ElfImage((ROOT / "analysis" / "current" / "libRFLib.so").read_bytes())
    pvz = ElfImage((NATIVE / "libPVZ2.so").read_bytes())
    original_pvz = ElfImage(
        (ROOT / "analysis" / "original" / "lib" / "arm64-v8a" / "libPVZ2.so").read_bytes()
    )

    # v4 keeps the original list size, append sequence, dispatcher and eight-entry jump table.
    for address, size in ((0x3005C8, 0x74), (0x300910, 0x24), (0x1232E8, 0x10)):
        if rfl.read(address, size) != current_rfl.read(address, size):
            raise RuntimeError(f"fixed-range settings structure changed at {address:#x}")

    require_branch(rfl, 0x3002FC, 0x4F5000)
    require_branch(rfl, 0x3003B0, 0x4F5140)
    require_branch(rfl, 0x300BB8, 0x4F5280)
    require_branch(rfl, 0x300C54, 0x4F5280)

    for address, value in (
        (0x4F5400, "全局永久 Boost"),
        (0x4F5418, "AlwaysBoost"),
        (0x4F5430, "关卡 Boost 解禁"),
        (0x4F5448, "AllowRestrictedBoost"),
    ):
        if rfl.read(address, 24) != small_string(value):
            raise RuntimeError(f"incorrect injected string at {address:#x}: {value}")

    translated = (
        "禁止购买能量道具和能量豆",
        "最大草坪缩放模式",
        "目标60帧",
        "草坪镜头居中",
        "始终重播关卡对话",
    )
    raw_rfl = bytes(rfl.data)
    for value in translated:
        if value.encode("utf-8") not in raw_rfl:
            raise RuntimeError(f"missing native translation: {value}")

    for address, size in ((0x10CCC18, 12), (0x1137478, 8), (0x11374B8, 12)):
        if pvz.read(address, size) != original_pvz.read(address, size):
            raise RuntimeError(f"Boost type mapping is not restored at {address:#x}")

    apk_changes = None
    if SIGNED_APK.exists():
        base_payloads = zip_payloads(BASE_APK)
        payloads = zip_payloads(SIGNED_APK)
        if set(payloads) != set(base_payloads):
            raise RuntimeError("signed APK payload entry set differs from the base APK")
        apk_changes = sorted(name for name in payloads if payloads[name] != base_payloads[name])
        if set(apk_changes) != EXPECTED_APK_CHANGES:
            raise RuntimeError(f"unexpected APK payload changes: {apk_changes}")
        if payloads["lib/arm64-v8a/libPVZ2.so"] != (NATIVE / "libPVZ2.so").read_bytes():
            raise RuntimeError("signed APK contains the wrong libPVZ2.so")
        if payloads["lib/arm64-v8a/libRFLib.so"] != (NATIVE / "libRFLib.so").read_bytes():
            raise RuntimeError("signed APK contains the wrong libRFLib.so")

    report = {
        "settings": {
            "native_control_count_unchanged": True,
            "native_event_range_unchanged": "0x30-0x37",
            "reused_ids": ["0x36", "0x37"],
            "replaced_options": [
                "Disable Power-Up and Plant Food Purchases",
                "EnablePerfOverlay",
            ],
            "defaults": {"AlwaysBoost": False, "AllowRestrictedBoost": True},
        },
        "boost_type_mappings_restored": True,
        "native_translations_present": True,
        "apk_payload_changes": apk_changes,
        "artifacts": {
            "libPVZ2_sha256": sha256(NATIVE / "libPVZ2.so"),
            "libRFLib_sha256": sha256(NATIVE / "libRFLib.so"),
            "signed_apk_sha256": sha256(SIGNED_APK) if SIGNED_APK.exists() else None,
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
