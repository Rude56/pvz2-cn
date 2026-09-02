#!/usr/bin/env python3
"""Audit the low-risk in-game Boost selector and its public-server APK."""

from __future__ import annotations

import hashlib
import json
import zipfile
from pathlib import Path

from patch_native_v2 import ElfImage


ROOT = Path(__file__).resolve().parents[1]
PACKAGE_ROOT = ROOT.parents[1]
OUTPUT = ROOT / "output" / "ingame-boost-selector"
NATIVE = OUTPUT / "native"
BASE_APK = PACKAGE_ROOT / "本机部署服务" / "release" / "PvZ2-Reflourished-1.4.2-public-server.apk"
APK = PACKAGE_ROOT / "APK" / "PvZ2-Reflourished-1.4.2-游戏内Boost切换.apk"
CURRENT = ROOT / "analysis" / "current"
BASELINE = ROOT / "analysis" / "original" / "lib" / "arm64-v8a"
NATIVE_ENTRIES = {"lib/arm64-v8a/libPVZ2.so", "lib/arm64-v8a/libRFLib.so"}
TYPE_MAPPING_RANGES = ((0x10CCC18, 12), (0x1137478, 8), (0x11374B8, 12))
DESCRIPTION_SITES = (0x10CD030, 0x10CD210, 0x10CD3F0)
NATIVE_BOOST_TYPE_RANGE = (0x10CD5B8, 0x17C)
RUNTIME_TYPE_LOOKUP_SITE = 0x1137238
RUNTIME_TYPE_WRAPPER = 0x00CCC610
STORED_BOOST_TYPE_RANGE = (0x10CC830, 0x80)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256(path: Path) -> str:
    return sha256_bytes(path.read_bytes())


def branch_target(image: ElfImage, address: int) -> int:
    word = int.from_bytes(image.read(address, 4), "little")
    if word >> 26 not in {0b000101, 0b100101}:
        raise RuntimeError(f"expected a direct branch at {address:#x}")
    immediate = word & 0x03FFFFFF
    if immediate & 0x02000000:
        immediate -= 0x04000000
    return address + immediate * 4


def payloads(path: Path) -> dict[str, bytes]:
    with zipfile.ZipFile(path) as archive:
        return {name: archive.read(name) for name in NATIVE_ENTRIES}


def content_hashes(path: Path) -> dict[str, str]:
    with zipfile.ZipFile(path) as archive:
        return {
            info.filename: sha256_bytes(archive.read(info))
            for info in archive.infolist()
            if not info.filename.upper().startswith("META-INF/")
        }


def main() -> int:
    current_rfl = ElfImage((CURRENT / "libRFLib.so").read_bytes())
    rfl = ElfImage((NATIVE / "libRFLib.so").read_bytes())
    pvz = ElfImage((NATIVE / "libPVZ2.so").read_bytes())
    baseline = ElfImage((BASELINE / "libPVZ2.so").read_bytes())

    if rfl.read(0x2FFFC8, 0xDC8) != current_rfl.read(0x2FFFC8, 0xDC8):
        raise RuntimeError("settings construction or event code changed")

    rfl_data = bytes(rfl.data)
    labels = [
        "草坪最大缩放",
        "目标60帧",
        "重播关卡对话",
        "草坪镜头居中",
        "全局永久 Boost",
    ]
    for label in labels:
        if rfl_data.count(label.encode("utf-8")) != 1:
            raise RuntimeError(f"UTF-8 settings label is missing or duplicated: {label}")
    utf32_label = "保留关卡 Boost 限制".encode("utf-32-le")
    if rfl_data.count(utf32_label) != 1:
        raise RuntimeError("UTF-32 restriction label is missing or duplicated")
    for key in (b"DisablePowerups", b"EnablePerfOverlay"):
        if rfl_data.count(key) != 1:
            raise RuntimeError(f"original settings key changed: {key!r}")

    for address, size in TYPE_MAPPING_RANGES:
        if pvz.read(address, size) != baseline.read(address, size):
            raise RuntimeError(f"Boost type mapping differs at {address:#x}")
    resolver_address, resolver_size = NATIVE_BOOST_TYPE_RANGE
    if pvz.read(resolver_address, resolver_size) != baseline.read(resolver_address, resolver_size):
        raise RuntimeError("native per-plant Boost type resolver changed")
    stored_address, stored_size = STORED_BOOST_TYPE_RANGE
    if pvz.read(stored_address, stored_size) != baseline.read(stored_address, stored_size):
        raise RuntimeError("stored Boost type lookup changed")

    expected_hooks = {
        0x10CC5B8: 0x00CCC0D0,
        0x10CCAC4: 0x00CCC1D0,
        0x10CCB34: 0x00CCC2D0,
        0x10CD030: 0x00CCC3D0,
        0x10CD210: 0x00CCC450,
        0x10CD3F0: 0x00CCC4D0,
        RUNTIME_TYPE_LOOKUP_SITE: 0x00CCC610,
    }
    for source, target in expected_hooks.items():
        actual = branch_target(pvz, source)
        if actual != target:
            raise RuntimeError(f"unexpected hook target at {source:#x}: {actual:#x}")
        opcode = int.from_bytes(pvz.read(source, 4), "little") >> 26
        expected_opcode = 0b100101 if source == RUNTIME_TYPE_LOOKUP_SITE else 0b000101
        if opcode != expected_opcode:
            raise RuntimeError(f"unexpected hook branch kind at {source:#x}: {opcode:#08b}")

    runtime_calls = {
        RUNTIME_TYPE_WRAPPER + 0x0C: 0x10CC830,
        RUNTIME_TYPE_WRAPPER + 0x34: 0x67E7C4,
        RUNTIME_TYPE_WRAPPER + 0x40: 0x10CD5B8,
    }
    for source, target in runtime_calls.items():
        if branch_target(pvz, source) != target:
            raise RuntimeError(f"runtime type wrapper has a wrong call at {source:#x}")
        if int.from_bytes(pvz.read(source, 4), "little") >> 26 != 0b100101:
            raise RuntimeError(f"runtime type wrapper call is not linked at {source:#x}")

    apk_payloads = payloads(APK)
    for archive_name, local_name in {
        "lib/arm64-v8a/libPVZ2.so": "libPVZ2.so",
        "lib/arm64-v8a/libRFLib.so": "libRFLib.so",
    }.items():
        if apk_payloads[archive_name] != (NATIVE / local_name).read_bytes():
            raise RuntimeError(f"APK contains the wrong native payload: {archive_name}")

    base_hashes = content_hashes(BASE_APK)
    apk_hashes = content_hashes(APK)
    changed = sorted(
        name
        for name in set(base_hashes) | set(apk_hashes)
        if base_hashes.get(name) != apk_hashes.get(name)
    )
    if set(changed) != NATIVE_ENTRIES:
        raise RuntimeError(f"unexpected APK payload changes: {changed}")

    report = {
        "entry": "游戏设置 > 扩展设置",
        "settings_ui": {
            "control_count_unchanged": True,
            "control_ids_unchanged": ["0x30", "0x31", "0x32", "0x35", "0x36", "0x37"],
            "construction_and_event_code_unchanged": True,
            "global_toggle": "全局永久 Boost",
            "restriction_toggle": "保留关卡 Boost 限制",
            "defaults": {"global": False, "preserve_restriction": False},
        },
        "mode_mapping": {
            "平衡模式": {"全局永久 Boost": False, "保留关卡 Boost 限制": False},
            "原版限制模式": {"全局永久 Boost": False, "保留关卡 Boost 限制": True},
            "全局强化模式": {"全局永久 Boost": True, "保留关卡 Boost 限制": "任意"},
        },
        "boost_type_mappings_restored": True,
        "native_boost_type_resolver_unchanged": True,
        "stored_boost_type_lookup_unchanged": True,
        "global_description_uses_native_boost_type": True,
        "global_runtime_type_fallback": True,
        "stored_runtime_type_has_priority": True,
        "description_hook_sites": [f"{site:#x}" for site in DESCRIPTION_SITES],
        "apk_payload_changes": changed,
        "public_server_base_preserved": True,
        "artifacts": {
            "apk": str(APK),
            "apk_sha256": sha256(APK),
            "libPVZ2_sha256": sha256(NATIVE / "libPVZ2.so"),
            "libRFLib_sha256": sha256(NATIVE / "libRFLib.so"),
        },
    }
    (OUTPUT / "AUDIT-REPORT.json").write_text(
        json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    print(json.dumps(report, ensure_ascii=True, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
