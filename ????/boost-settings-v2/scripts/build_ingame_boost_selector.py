#!/usr/bin/env python3
"""Build the low-risk in-game Boost selector without adding settings controls."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from patch_native_v2 import (
    ElfImage,
    NOP,
    PVZ_CODE_CAVE,
    assemble,
    copy_small_string,
    small_string,
)


ROOT = Path(__file__).resolve().parents[1]
CURRENT = ROOT / "analysis" / "current"
BASELINE = ROOT / "analysis" / "original" / "lib" / "arm64-v8a"
OUTPUT = ROOT / "output" / "ingame-boost-selector"
NATIVE = OUTPUT / "native"

TYPE_MAPPING_RANGES = ((0x10CCC18, 12), (0x1137478, 8), (0x11374B8, 12))
ELIGIBILITY_RANGES = ((0x10CC5B8, 8), (0x10CCAC4, 8))
RESTRICTION_SITE = 0x10CCB34
DESCRIPTION_SITES = (
    (0x10CD030, 0x10CD038, 0x10CD044),
    (0x10CD210, 0x10CD218, 0x10CD224),
    (0x10CD3F0, 0x10CD3F8, 0x10CD404),
)
NATIVE_BOOST_TYPE = 0x10CD5B8
RUNTIME_TYPE_LOOKUP_SITE = 0x1137238
STORED_BOOST_TYPE = 0x10CC830

GLOBAL_KEY = "DisablePowerups"
PRESERVE_RESTRICTION_KEY = "EnablePerfOverlay"


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def patch_c_string(image: ElfImage, original: str, translated: str) -> None:
    source = original.encode("ascii") + b"\0"
    replacement = translated.encode("utf-8")
    if len(replacement) > len(source) - 1:
        raise ValueError(f"replacement is too long for {original!r}: {translated!r}")
    data = bytes(image.data)
    offset = data.find(source)
    if offset < 0 or data.find(source, offset + 1) >= 0:
        raise RuntimeError(f"expected exactly one native C string: {original!r}")
    image.data[offset:offset + len(source)] = replacement + bytes(len(source) - len(replacement))


def patch_utf32_string(image: ElfImage, original: str, translated: str) -> None:
    source = original.encode("utf-32-le") + bytes(4)
    replacement = translated.encode("utf-32-le")
    if len(replacement) > len(source) - 4:
        raise ValueError(f"replacement is too long for {original!r}: {translated!r}")
    data = bytes(image.data)
    offset = data.find(source)
    if offset < 0 or data.find(source, offset + 1) >= 0:
        raise RuntimeError(f"expected exactly one native UTF-32 string: {original!r}")
    image.data[offset:offset + len(source)] = replacement + bytes(len(source) - len(replacement))


def build_rflib() -> dict:
    source = CURRENT / "libRFLib.so"
    destination = NATIVE / "libRFLib.so"
    image = ElfImage(source.read_bytes())

    translations = {
        "Always Use Max Lawn Zoom": "草坪最大缩放",
        "Target 60 FPS": "目标60帧",
        "Always Replay Level Dialogue": "重播关卡对话",
        "Center Lawn Camera": "草坪镜头居中",
        "Disable Power-Up and Plant Food Purchases": "全局永久 Boost",
    }
    for original, translated in translations.items():
        patch_c_string(image, original, translated)
    patch_utf32_string(image, "Enable Performance Overlay", "保留关卡 Boost 限制")

    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_bytes(image.data)
    return {
        "source_sha256": sha256(source),
        "output_sha256": sha256(destination),
        "settings_code_unchanged": image.read(0x2FFFC8, 0xDC8)
        == ElfImage(source.read_bytes()).read(0x2FFFC8, 0xDC8),
        "control_ids_unchanged": ["0x30", "0x31", "0x32", "0x35", "0x36", "0x37"],
        "reused_controls": {
            "DisablePowerups": "全局永久 Boost",
            "EnablePerfOverlay": "保留关卡 Boost 限制",
        },
        "translated_existing_controls": list(translations.values())[:4],
    }


def build_pvz2() -> dict:
    source = CURRENT / "libPVZ2.so"
    destination = NATIVE / "libPVZ2.so"
    image = ElfImage(source.read_bytes())
    baseline = ElfImage((BASELINE / "libPVZ2.so").read_bytes())

    for address, size in TYPE_MAPPING_RANGES:
        image.patch(address, baseline.read(address, size))

    base = PVZ_CODE_CAVE
    always_first = base + 0x000
    always_second = base + 0x100
    restriction = base + 0x200
    description_wrappers = (base + 0x300, base + 0x380, base + 0x400)
    global_key = base + 0x500
    preserve_key = base + 0x518
    runtime_type_wrapper = base + 0x540
    if image.read(base, 0x700).strip(b"\0"):
        raise RuntimeError(f"PVZ2 code cave is no longer empty: {base:#x}")
    image.patch(global_key, small_string(GLOBAL_KEY))
    image.patch(preserve_key, small_string(PRESERVE_RESTRICTION_KEY))

    def always_wrapper(return_address: int, original_words: bytes) -> str:
        words = [
            int.from_bytes(original_words[index:index + 4], "little")
            for index in range(0, 8, 4)
        ]
        return f"""
            sub sp, sp, #0x40
            stp x0, x1, [sp, #0x20]
            str x30, [sp, #0x30]
            {copy_small_string(global_key, 0x00)}
            mov x0, sp
            mov w1, wzr
            bl 0x67e7c4
            cbz w0, original_path
            ldr x30, [sp, #0x30]
            add sp, sp, #0x40
            mov w0, #1
            ret
        original_path:
            ldp x0, x1, [sp, #0x20]
            ldr x30, [sp, #0x30]
            add sp, sp, #0x40
            .word {words[0]:#x}
            .word {words[1]:#x}
            b {return_address:#x}
        """

    first_words = baseline.read(ELIGIBILITY_RANGES[0][0], 8)
    second_words = baseline.read(ELIGIBILITY_RANGES[1][0], 8)
    image.patch(always_first, assemble(always_wrapper(0x10CC5C0, first_words), always_first))
    image.patch(always_second, assemble(always_wrapper(0x10CCACC, second_words), always_second))

    restriction_asm = f"""
        tbnz w21, #0, level_allowed
        sub sp, sp, #0x60
        str x30, [sp, #0x50]
        {copy_small_string(global_key, 0x00)}
        mov x0, sp
        mov w1, wzr
        bl 0x67e7c4
        cbnz w0, bypass_restriction
        {copy_small_string(preserve_key, 0x20)}
        add x0, sp, #0x20
        mov w1, wzr
        bl 0x67e7c4
        mov w8, w0
        ldr x30, [sp, #0x50]
        add sp, sp, #0x60
        tbnz w8, #0, preserve_restriction
        b 0x10ccb84
    bypass_restriction:
        ldr x30, [sp, #0x50]
        add sp, sp, #0x60
        b 0x10ccb84
    preserve_restriction:
        b 0x10ccb7c
    level_allowed:
        b 0x10ccb38
    """
    image.patch(restriction, assemble(restriction_asm, restriction))

    def description_wrapper(empty_path: int, body_path: int) -> str:
        return f"""
            cbnz w2, description_available
            sub sp, sp, #0x40
            stp x0, x1, [sp, #0x20]
            stp x8, x30, [sp, #0x30]
            {copy_small_string(global_key, 0x00)}
            mov x0, sp
            mov w1, wzr
            bl 0x67e7c4
            cbz w0, no_description
            ldp x0, x1, [sp, #0x20]
            bl {NATIVE_BOOST_TYPE:#x}
            mov w2, w0
            ldp x0, x1, [sp, #0x20]
            ldp x8, x30, [sp, #0x30]
            add sp, sp, #0x40
            cbnz w2, description_available
            b {empty_path:#x}
        no_description:
            ldp x0, x1, [sp, #0x20]
            ldp x8, x30, [sp, #0x30]
            add sp, sp, #0x40
            b {empty_path:#x}
        description_available:
            b {body_path:#x}
        """

    for wrapper, (_, empty_path, body_path) in zip(description_wrappers, DESCRIPTION_SITES):
        encoded = assemble(description_wrapper(empty_path, body_path), wrapper)
        if len(encoded) > 0x80:
            raise RuntimeError(f"Boost description wrapper is too large: {len(encoded):#x}")
        image.patch(wrapper, encoded)

    # Level setup first reads the stored Zen Garden/diamond type. Global mode
    # has no stored row, so resolve the plant's own single Boost type instead.
    # A nonzero stored type always wins, preserving normal garden semantics.
    runtime_type_asm = f"""
        sub sp, sp, #0x50
        stp x0, x1, [sp, #0x20]
        str x30, [sp, #0x40]
        bl {STORED_BOOST_TYPE:#x}
        cbnz w0, return_type
        {copy_small_string(global_key, 0x00)}
        mov x0, sp
        mov w1, wzr
        bl 0x67e7c4
        cbz w0, return_zero
        ldp x0, x1, [sp, #0x20]
        bl {NATIVE_BOOST_TYPE:#x}
        b return_type
    return_zero:
        mov w0, wzr
    return_type:
        ldr x30, [sp, #0x40]
        add sp, sp, #0x50
        ret
    """
    runtime_type_code = assemble(runtime_type_asm, runtime_type_wrapper)
    if len(runtime_type_code) > 0xC0:
        raise RuntimeError(f"runtime Boost type wrapper is too large: {len(runtime_type_code):#x}")
    image.patch(runtime_type_wrapper, runtime_type_code)

    image.patch(ELIGIBILITY_RANGES[0][0], assemble(f"b {always_first:#x}", ELIGIBILITY_RANGES[0][0]) + NOP)
    image.patch(ELIGIBILITY_RANGES[1][0], assemble(f"b {always_second:#x}", ELIGIBILITY_RANGES[1][0]) + NOP)
    image.patch(RESTRICTION_SITE, assemble(f"b {restriction:#x}", RESTRICTION_SITE))
    for (site, _, _), wrapper in zip(DESCRIPTION_SITES, description_wrappers):
        image.patch(site, assemble(f"b {wrapper:#x}", site))
    image.patch(
        RUNTIME_TYPE_LOOKUP_SITE,
        assemble(f"bl {runtime_type_wrapper:#x}", RUNTIME_TYPE_LOOKUP_SITE),
    )

    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_bytes(image.data)
    return {
        "source_sha256": sha256(source),
        "output_sha256": sha256(destination),
        "global_key": GLOBAL_KEY,
        "preserve_restriction_key": PRESERVE_RESTRICTION_KEY,
        "global_overrides_restriction": True,
        "global_description_uses_native_boost_type": True,
        "global_runtime_type_fallback": True,
        "stored_runtime_type_has_priority": True,
        "boost_type_mappings_restored": True,
        "hooks": {
            "eligibility_first": f"{ELIGIBILITY_RANGES[0][0]:#x}",
            "eligibility_second": f"{ELIGIBILITY_RANGES[1][0]:#x}",
            "restriction": f"{RESTRICTION_SITE:#x}",
            "description_sites": [f"{site:#x}" for site, _, _ in DESCRIPTION_SITES],
            "native_boost_type": f"{NATIVE_BOOST_TYPE:#x}",
            "runtime_type_lookup": f"{RUNTIME_TYPE_LOOKUP_SITE:#x}",
            "stored_boost_type": f"{STORED_BOOST_TYPE:#x}",
            "code_cave": f"{base:#x}",
        },
    }


def main() -> int:
    report = {
        "mode_mapping": {
            "balanced": {GLOBAL_KEY: False, PRESERVE_RESTRICTION_KEY: False},
            "original_rules": {GLOBAL_KEY: False, PRESERVE_RESTRICTION_KEY: True},
            "global_boost": {GLOBAL_KEY: True, PRESERVE_RESTRICTION_KEY: "ignored"},
        },
        "libRFLib.so": build_rflib(),
        "libPVZ2.so": build_pvz2(),
    }
    OUTPUT.mkdir(parents=True, exist_ok=True)
    (OUTPUT / "BUILD-REPORT.json").write_text(
        json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    print(json.dumps(report, ensure_ascii=True, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
