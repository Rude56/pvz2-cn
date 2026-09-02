#!/usr/bin/env python3
"""Build deterministic Boost modes without modifying the settings UI."""

from __future__ import annotations

import hashlib
import json
import shutil
import sys
from pathlib import Path

VENDOR = Path(__file__).with_name("vendor")
sys.path.insert(0, str(VENDOR))

from patch_native_v2 import ElfImage, NOP, assemble


ROOT = Path(__file__).resolve().parents[1]
CURRENT = ROOT / "analysis" / "current"
BASELINE = ROOT / "analysis" / "original" / "lib" / "arm64-v8a"
OUTPUT = ROOT / "output" / "boost-modes"
TYPE_MAPPING_RANGES = ((0x10CCC18, 12), (0x1137478, 8), (0x11374B8, 12))
ELIGIBILITY_RANGES = ((0x10CC5B8, 8), (0x10CCAC4, 8))
RESTRICTION_SITE = 0x10CCB34
RESTRICTION_CAVE = 0x00CCC0D0

MODES = {
    "balanced": {
        "name": "平衡模式",
        "always_boost": False,
        "allow_restricted_boost": True,
    },
    "original_rules": {
        "name": "原版限制模式",
        "always_boost": False,
        "allow_restricted_boost": False,
    },
    "global_boost": {
        "name": "全局强化模式",
        "always_boost": True,
        "allow_restricted_boost": True,
    },
}


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def build_mode(mode: str, destination: Path) -> dict:
    config = MODES[mode]
    image = ElfImage((CURRENT / "libPVZ2.so").read_bytes())
    baseline = ElfImage((BASELINE / "libPVZ2.so").read_bytes())

    # Restore the game's per-plant Boost mapping in every mode.
    for address, size in TYPE_MAPPING_RANGES:
        image.patch(address, baseline.read(address, size))

    if config["always_boost"]:
        always_return = assemble("mov w0, #1\nret", ELIGIBILITY_RANGES[0][0])
        for address, _ in ELIGIBILITY_RANGES:
            image.patch(address, always_return)
    else:
        for address, size in ELIGIBILITY_RANGES:
            image.patch(address, baseline.read(address, size))

    if config["allow_restricted_boost"]:
        if image.read(RESTRICTION_CAVE, 0x40).strip(b"\0"):
            raise RuntimeError(f"restriction code cave is not empty: {RESTRICTION_CAVE:#x}")
        restriction = assemble(
            "tbnz w21, #0, 0x10ccb38\n"
            "b 0x10ccb84",
            RESTRICTION_CAVE,
        )
        image.patch(RESTRICTION_CAVE, restriction)
        image.patch(
            RESTRICTION_SITE,
            assemble(f"b {RESTRICTION_CAVE:#x}", RESTRICTION_SITE),
        )
    else:
        image.patch(RESTRICTION_SITE, baseline.read(RESTRICTION_SITE, 4))

    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_bytes(image.data)
    return {
        **config,
        "libPVZ2_sha256": sha256(destination),
        "eligibility_entries": {
            f"{address:#x}": image.read(address, size).hex()
            for address, size in ELIGIBILITY_RANGES
        },
        "restriction_entry": image.read(RESTRICTION_SITE, 4).hex(),
    }


def main() -> int:
    report = {}
    for mode in MODES:
        native = OUTPUT / "native" / mode
        report[mode] = build_mode(mode, native / "libPVZ2.so")
        shutil.copy2(CURRENT / "libRFLib.so", native / "libRFLib.so")
        report[mode]["libRFLib_sha256"] = sha256(native / "libRFLib.so")

    OUTPUT.mkdir(parents=True, exist_ok=True)
    (OUTPUT / "BUILD-REPORT.json").write_text(
        json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    print(json.dumps(report, ensure_ascii=True, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
