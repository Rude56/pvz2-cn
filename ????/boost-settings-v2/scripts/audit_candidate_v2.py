#!/usr/bin/env python3
"""Audit the local v2 APK/OBB/CDN candidate and emit reproducible reports."""

from __future__ import annotations

import hashlib
import json
import zipfile
from pathlib import Path

from patch_native_v2 import ElfImage


ROOT = Path(__file__).resolve().parents[1]
PACKAGE_ROOT = ROOT.parents[1]
CANDIDATE = ROOT / "output" / "candidate-v2"
BASE_APK = PACKAGE_ROOT / "APK" / "PvZ2-Reflourished-1.4.2-中文Boost完整版.apk"
APK = CANDIDATE / "APK" / "PvZ2-Reflourished-1.4.2-中文Boost设置候选.apk"
OBB = CANDIDATE / "OBB" / "com.ea.game.pvz2_rfl" / "main.675.com.ea.game.pvz2_rfl.obb"
EXPECTED_NATIVE_CHANGES = {
    "lib/arm64-v8a/libPVZ2.so",
    "lib/arm64-v8a/libRFLib.so",
}


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def file_digest(path: Path) -> str:
    hasher = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(4 * 1024 * 1024), b""):
            hasher.update(block)
    return hasher.hexdigest()


def zip_payloads(path: Path):
    with zipfile.ZipFile(path) as archive:
        return {
            info.filename: archive.read(info)
            for info in archive.infolist()
            if not info.is_dir() and not info.filename.upper().startswith("META-INF/")
        }


def compare_directories(first: Path, second: Path):
    first_files = {item.relative_to(first).as_posix(): item for item in first.rglob("*") if item.is_file()}
    second_files = {item.relative_to(second).as_posix(): item for item in second.rglob("*") if item.is_file()}
    missing = sorted(set(first_files) - set(second_files))
    extra = sorted(set(second_files) - set(first_files))
    changed = sorted(
        name
        for name in set(first_files) & set(second_files)
        if file_digest(first_files[name]) != file_digest(second_files[name])
    )
    return {"files": len(first_files), "missing": missing, "extra": extra, "changed": changed}


def main() -> int:
    report: dict[str, object] = {}

    base_payloads = zip_payloads(BASE_APK)
    candidate_payloads = zip_payloads(APK)
    if set(base_payloads) != set(candidate_payloads):
        raise RuntimeError("candidate APK payload entry set differs from the base APK")
    changed_entries = sorted(
        name for name in base_payloads if digest(base_payloads[name]) != digest(candidate_payloads[name])
    )
    if set(changed_entries) != EXPECTED_NATIVE_CHANGES:
        raise RuntimeError(f"unexpected APK payload changes: {changed_entries}")
    for archive_name, filename in (
        ("lib/arm64-v8a/libPVZ2.so", "libPVZ2.so"),
        ("lib/arm64-v8a/libRFLib.so", "libRFLib.so"),
    ):
        expected = (ROOT / "output" / "native-v2" / filename).read_bytes()
        if candidate_payloads[archive_name] != expected:
            raise RuntimeError(f"APK does not contain audited {filename}")
    report["apk_payload"] = {"entries": len(candidate_payloads), "changed": changed_entries}

    pvz = ElfImage(candidate_payloads["lib/arm64-v8a/libPVZ2.so"])
    original_pvz = ElfImage((ROOT / "analysis" / "original" / "lib" / "arm64-v8a" / "libPVZ2.so").read_bytes())
    current_pvz = ElfImage((ROOT / "analysis" / "current" / "libPVZ2.so").read_bytes())
    mappings = {}
    for address, size in ((0x10CCC18, 12), (0x1137478, 8), (0x11374B8, 12)):
        restored = pvz.read(address, size) == original_pvz.read(address, size)
        if not restored:
            raise RuntimeError(f"Boost type mapping was not restored at {address:#x}")
        mappings[f"{address:#x}"] = restored
    if pvz.read(0x1225654, 4) != current_pvz.read(0x1225654, 4):
        raise RuntimeError("garden persistence patch was not retained")
    report["boost_native"] = {
        "type_mappings_restored": mappings,
        "garden_persistence_retained": True,
        "always_boost_default": False,
        "allow_restricted_boost_default": True,
    }

    rflib_bytes = candidate_payloads["lib/arm64-v8a/libRFLib.so"]
    required_strings = [
        "全局永久 Boost",
        "关卡 Boost 解禁",
        "禁止购买能量道具和能量豆",
        "最大草坪缩放模式",
        "目标60帧",
        "草坪镜头居中",
        "始终重播关卡对话",
    ]
    missing_strings = [value for value in required_strings if value.encode("utf-8") not in rflib_bytes]
    if missing_strings:
        raise RuntimeError(f"RFLib translations missing: {missing_strings}")
    report["settings_text"] = {"required": required_strings, "all_present": True}

    font_json = json.loads((CANDIDATE / "audit" / "FONTS.zh-Hans.json").read_text(encoding="utf-8"))
    fonts = {
        item.get("objdata", {}).get("TypeName"): item.get("objdata", {}).get("Font")
        for item in font_json.get("objects", [])
        if item.get("objdata", {}).get("Font")
    }
    invalid_fonts = {name: font for name, font in fonts.items() if font != "fbUsv8C5eI Regular"}
    required_typefaces = {"BRIANNE_CONVERSATION_32", "BRIANNE_CONVERSATION_36", "TERROR_50"}
    if invalid_fonts or not required_typefaces.issubset(fonts):
        raise RuntimeError(f"font replacement audit failed: invalid={invalid_fonts}")
    report["fonts"] = {"typefaces": len(fonts), "all_use_chinese_font": True}

    original_index = ROOT / "analysis" / "obb-indexed" / "_index"
    rebuilt_index = ROOT / "output" / "verify-obb-v2" / "_index"
    resource_comparison = compare_directories(original_index, rebuilt_index)
    resource_comparison["changed"] = [
        name for name in resource_comparison["changed"] if name != "manifest.json"
    ]
    if resource_comparison["missing"] or resource_comparison["extra"] or resource_comparison["changed"] != ["00018.rton"]:
        raise RuntimeError(f"unexpected OBB resource changes: {resource_comparison}")
    report["obb_resources"] = resource_comparison

    cdn_comparison = compare_directories(PACKAGE_ROOT / "CDN" / "CDN.1.4.2", CANDIDATE / "CDN" / "CDN.1.4.2")
    if cdn_comparison["missing"] or cdn_comparison["extra"] or cdn_comparison["changed"]:
        raise RuntimeError(f"candidate CDN copy differs: {cdn_comparison}")
    report["cdn"] = cdn_comparison

    artifacts = [APK, OBB, CANDIDATE / "CDN" / "CDN.1.4.2" / "LawnStrings-en-us.rton"]
    report["artifacts"] = {
        item.relative_to(CANDIDATE).as_posix(): {"size": item.stat().st_size, "sha256": file_digest(item)}
        for item in artifacts
    }
    audit_dir = CANDIDATE / "audit"
    audit_dir.mkdir(parents=True, exist_ok=True)
    (audit_dir / "REPORT.json").write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    checksums = "\n".join(
        f"{details['sha256']}  {name}" for name, details in report["artifacts"].items()
    ) + "\n"
    (CANDIDATE / "SHA256SUMS.txt").write_text(checksums, encoding="utf-8")
    print(json.dumps(report, ensure_ascii=True, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
