#!/usr/bin/env python3
"""Build the local native Boost/settings patch without touching a device or server."""

from __future__ import annotations

import argparse
import hashlib
import shutil
import struct
import sys
from dataclasses import dataclass
from pathlib import Path

VENDOR = Path(__file__).with_name("vendor")
sys.path.insert(0, str(VENDOR))

import keystone


PT_LOAD = 1
PT_NOTE = 4
PF_X = 1
PF_R = 4
NOP = bytes.fromhex("1f2003d5")
PVZ_CODE_CAVE = 0x00CCC0D0


@dataclass
class ProgramHeader:
    index: int
    table_offset: int
    p_type: int
    flags: int
    offset: int
    virtual_address: int
    physical_address: int
    file_size: int
    memory_size: int
    alignment: int


class ElfImage:
    def __init__(self, data: bytes):
        self.data = bytearray(data)
        if self.data[:4] != b"\x7fELF" or self.data[4] != 2 or self.data[5] != 1:
            raise ValueError("expected a little-endian ELF64 image")
        self.phoff = struct.unpack_from("<Q", self.data, 0x20)[0]
        self.phentsize = struct.unpack_from("<H", self.data, 0x36)[0]
        self.phnum = struct.unpack_from("<H", self.data, 0x38)[0]
        if self.phentsize != 56:
            raise ValueError(f"unexpected program header size: {self.phentsize}")

    def program_headers(self) -> list[ProgramHeader]:
        result = []
        for index in range(self.phnum):
            table_offset = self.phoff + index * self.phentsize
            fields = struct.unpack_from("<IIQQQQQQ", self.data, table_offset)
            result.append(ProgramHeader(index, table_offset, *fields))
        return result

    def virtual_to_offset(self, address: int, size: int = 1) -> int:
        for header in self.program_headers():
            if header.p_type != PT_LOAD:
                continue
            delta = address - header.virtual_address
            if 0 <= delta and delta + size <= header.file_size:
                return header.offset + delta
        raise ValueError(f"virtual address is not file-backed: {address:#x}+{size:#x}")

    def read(self, address: int, size: int) -> bytes:
        offset = self.virtual_to_offset(address, size)
        return bytes(self.data[offset:offset + size])

    def patch(self, address: int, replacement: bytes) -> None:
        offset = self.virtual_to_offset(address, len(replacement))
        self.data[offset:offset + len(replacement)] = replacement

    def add_rx_segment(self, size: int = 0x1000) -> tuple[int, int]:
        headers = self.program_headers()
        note = next((header for header in reversed(headers) if header.p_type == PT_NOTE), None)
        if note is None:
            raise RuntimeError("no PT_NOTE program header is available for the injected RX segment")
        file_offset = align(len(self.data), 0x1000)
        virtual_address = align(
            max(header.virtual_address + header.memory_size for header in headers if header.p_type == PT_LOAD),
            0x1000,
        )
        self.data.extend(bytes(file_offset - len(self.data) + size))
        struct.pack_into(
            "<IIQQQQQQ",
            self.data,
            note.table_offset,
            PT_LOAD,
            PF_R | PF_X,
            file_offset,
            virtual_address,
            virtual_address,
            size,
            size,
            0x1000,
        )
        return virtual_address, file_offset


def align(value: int, alignment: int) -> int:
    return (value + alignment - 1) & -alignment


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def small_string(text: str) -> bytes:
    encoded = text.encode("utf-8")
    if len(encoded) > 22:
        raise ValueError(f"libc++ small string is too long ({len(encoded)}): {text}")
    return bytes([len(encoded) * 2]) + encoded + b"\0" + bytes(22 - len(encoded))


def assemble(source: str, address: int) -> bytes:
    engine = keystone.Ks(keystone.KS_ARCH_ARM64, keystone.KS_MODE_LITTLE_ENDIAN)
    try:
        encoded, _ = engine.asm(source, address)
    except keystone.KsError:
        print(f"assembly failed at {address:#x}:", file=sys.stderr)
        for number, line in enumerate(source.splitlines(), 1):
            print(f"{number:03}: {line}", file=sys.stderr)
        raise
    return bytes(encoded)


def load_static(register: str, address: int) -> str:
    return (
        f"adrp {register}, {address & ~0xFFF:#x}\n"
        f"add {register}, {register}, #{address & 0xFFF:#x}"
    )


def copy_small_string(source_address: int, stack_offset: int) -> str:
    return f"""
        {load_static('x8', source_address)}
        ldr q0, [x8]
        ldr x9, [x8, #16]
        str q0, [sp, #{stack_offset}]
        str x9, [sp, #{stack_offset + 16}]
    """


def patch_exact(image: ElfImage, original: bytes, translated: str) -> None:
    raw = bytes(image.data)
    first = raw.find(original)
    if first < 0 or raw.find(original, first + 1) >= 0:
        raise RuntimeError(f"expected exactly one native string: {original!r}")
    encoded = translated.encode("utf-8")
    if len(encoded) > len(original):
        raise RuntimeError(f"translation is too long: {translated}")
    image.data[first:first + len(original)] = encoded.ljust(len(original), b" ")


def patch_rflib(
    source: Path,
    destination: Path,
    *,
    ascii_probe_labels: bool = False,
    existing_key_probe: bool = False,
) -> dict:
    image = ElfImage(source.read_bytes())
    base, code_offset = image.add_rx_segment()
    slot_always_hook = base + 0x000
    slot_restricted_hook = base + 0x140
    handler_hook = base + 0x280
    label_always = base + 0x400
    key_always = base + 0x418
    label_restricted = base + 0x430
    key_restricted = base + 0x448

    always_label = "Always Boost" if ascii_probe_labels else "全局永久 Boost"
    restricted_label = "Allow Level Boost" if ascii_probe_labels else "关卡 Boost 解禁"
    image.data[code_offset + 0x400:code_offset + 0x418] = small_string(always_label)
    always_key = "CenterLawnCamera" if existing_key_probe else "AlwaysBoost"
    restricted_key = "Use60FPS" if existing_key_probe else "AllowRestrictedBoost"
    image.data[code_offset + 0x418:code_offset + 0x430] = small_string(always_key)
    image.data[code_offset + 0x430:code_offset + 0x448] = small_string(restricted_label)
    image.data[code_offset + 0x448:code_offset + 0x460] = small_string(restricted_key)

    slot_always_asm = f"""
        sub sp, sp, #0x70
        str x30, [sp, #0x60]
        {copy_small_string(label_always, 0x00)}
        mov x0, sp
        add x8, sp, #0x18
        bl 0x3006a0
        {copy_small_string(key_always, 0x30)}
        ldr x8, [x23]
        add x8, x8, x21
        add x0, sp, #0x30
        mov w1, wzr
        blr x8
        and w3, w0, #1
        mov x0, x19
        mov w1, #0x36
        add x2, sp, #0x18
        mov w4, wzr
        blr x20
        mov x29, x0
        ldr x30, [sp, #0x60]
        add sp, sp, #0x70
        b 0x3003b0
    """
    slot_restricted_asm = f"""
        fmov s9, wzr
        sub sp, sp, #0x70
        str x30, [sp, #0x60]
        {copy_small_string(label_restricted, 0x48)}
        add x0, sp, #0x48
        add x8, sp, #0x18
        bl 0x3006a0
        {copy_small_string(key_restricted, 0x30)}
        ldr x8, [x23]
        add x8, x8, x21
        add x0, sp, #0x30
        mov w1, #1
        blr x8
        and w3, w0, #1
        mov x0, x19
        mov w1, #0x37
        add x2, sp, #0x18
        mov w4, wzr
        blr x20
        mov x20, x0
        ldr x30, [sp, #0x60]
        add sp, sp, #0x70
        fmul s8, s8, s9
        b 0x30046c
    """
    handler_asm = f"""
        cmp w19, #0x37
        b.eq restricted_key
        {copy_small_string(key_always, 0x30)}
        mov w1, wzr
        b read_value
    restricted_key:
        {copy_small_string(key_restricted, 0x30)}
        mov w1, #1
    read_value:
        adrp x22, 0x4dd000
        ldr x22, [x22, #0xf28]
        mov w20, #0xe7c4
        movk w20, #0x67, lsl #16
        ldr x8, [x22]
        add x8, x8, x20
        add x0, sp, #0x30
        blr x8
        mov w21, w0
        ldr x8, [x22]
        add x8, x8, x20
        add x8, x8, #0x64
        eor w1, w21, #1
        and w1, w1, #1
        add x0, sp, #0x30
        blr x8
        b 0x300d78
    """
    for offset, source_code, address in (
        (0x000, slot_always_asm, slot_always_hook),
        (0x140, slot_restricted_asm, slot_restricted_hook),
        (0x280, handler_asm, handler_hook),
    ):
        encoded = assemble(source_code, address)
        image.data[code_offset + offset:code_offset + offset + len(encoded)] = encoded

    # Keep the original six-control list and reuse its final two native slots.
    image.patch(0x3002FC, assemble(f"b {slot_always_hook:#x}", 0x3002FC))
    image.patch(0x3003B0, assemble(f"b {slot_restricted_hook:#x}", 0x3003B0))
    image.patch(0x300BB8, assemble(f"b {handler_hook:#x}", 0x300BB8))
    image.patch(0x300C54, assemble(f"b {handler_hook:#x}", 0x300C54))

    for original, translated in {
        b"Disable Power-Up and Plant Food Purchases": "禁止购买能量道具和能量豆",
        b"Always Use Max Lawn Zoom": "最大草坪缩放模式",
        b"Target 60 FPS": "目标60帧",
        b"Center Lawn Camera": "草坪镜头居中",
        b"Always Replay Level Dialogue": "始终重播关卡对话",
    }.items():
        patch_exact(image, original, translated)

    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_bytes(image.data)
    return {
        "source_sha256": sha256(source),
        "output_sha256": sha256(destination),
        "code_va": base,
        "code_file_offset": code_offset,
        "slot_always_hook": slot_always_hook,
        "slot_restricted_hook": slot_restricted_hook,
        "handler_hook": handler_hook,
        "reused_setting_ids": [0x36, 0x37],
    }


def patch_pvz2(source: Path, original: Path, destination: Path) -> dict:
    image = ElfImage(source.read_bytes())
    baseline = ElfImage(original.read_bytes())
    base = PVZ_CODE_CAVE
    always_first = base + 0x000
    always_second = base + 0x100
    restricted = base + 0x200
    key_always = base + 0x500
    key_restricted = base + 0x518
    if image.read(base, 0x700).strip(b"\0"):
        raise RuntimeError(f"PVZ2 code cave is no longer empty: {base:#x}")

    for address, size in ((0x10CCC18, 12), (0x1137478, 8), (0x11374B8, 12)):
        image.patch(address, baseline.read(address, size))
    image.patch(key_always, small_string("AlwaysBoost"))
    image.patch(key_restricted, small_string("AllowRestrictedBoost"))

    def always_wrapper(return_address: int, original_words: bytes) -> str:
        words = [int.from_bytes(original_words[index:index + 4], "little") for index in range(0, 8, 4)]
        return f"""
            sub sp, sp, #0x40
            stp x0, x1, [sp, #0x20]
            str x30, [sp, #0x30]
            {copy_small_string(key_always, 0x00)}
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

    first_words = baseline.read(0x10CC5B8, 8)
    second_words = baseline.read(0x10CCAC4, 8)
    image.patch(always_first, assemble(always_wrapper(0x10CC5C0, first_words), always_first))
    image.patch(always_second, assemble(always_wrapper(0x10CCACC, second_words), always_second))
    restricted_asm = f"""
        tbnz w21, #0, level_allowed
        sub sp, sp, #0x30
        str x30, [sp, #0x20]
        {copy_small_string(key_restricted, 0x00)}
        mov x0, sp
        mov w1, #1
        bl 0x67e7c4
        mov w8, w0
        ldr x30, [sp, #0x20]
        add sp, sp, #0x30
        tbnz w8, #0, bypass_restriction
        b 0x10ccb7c
    bypass_restriction:
        b 0x10ccb84
    level_allowed:
        b 0x10ccb38
    """
    image.patch(restricted, assemble(restricted_asm, restricted))
    image.patch(0x10CC5B8, assemble(f"b {always_first:#x}", 0x10CC5B8) + NOP)
    image.patch(0x10CCAC4, assemble(f"b {always_second:#x}", 0x10CCAC4) + NOP)
    image.patch(0x10CCB34, assemble(f"b {restricted:#x}", 0x10CCB34))

    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_bytes(image.data)
    return {
        "source_sha256": sha256(source),
        "baseline_sha256": sha256(original),
        "output_sha256": sha256(destination),
        "code_va": base,
        "always_first": always_first,
        "always_second": always_second,
        "restricted": restricted,
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--install-apktool", action="store_true")
    parser.add_argument("--output-dir-name", default="native-v2")
    parser.add_argument("--ascii-probe-labels", action="store_true")
    parser.add_argument("--existing-key-probe", action="store_true")
    args = parser.parse_args()
    root = args.root.resolve()
    native = root / "output" / args.output_dir_name
    current = root / "analysis" / "current"
    baseline = root / "analysis" / "original" / "lib" / "arm64-v8a"

    pvz_out = native / "libPVZ2.so"
    rflib_out = native / "libRFLib.so"
    report = {
        "libPVZ2.so": patch_pvz2(current / "libPVZ2.so", baseline / "libPVZ2.so", pvz_out),
        "libRFLib.so": patch_rflib(
            current / "libRFLib.so",
            rflib_out,
            ascii_probe_labels=args.ascii_probe_labels,
            existing_key_probe=args.existing_key_probe,
        ),
    }
    if args.install_apktool:
        target = root / "apktool" / "lib" / "arm64-v8a"
        shutil.copy2(pvz_out, target / "libPVZ2.so")
        shutil.copy2(rflib_out, target / "libRFLib.so")
        report["apktool_updated"] = True

    for name, details in report.items():
        print(name)
        if isinstance(details, dict):
            for key, value in details.items():
                print(f"  {key}: {value if not isinstance(value, int) else hex(value)}")
        else:
            print(f"  {details}")


if __name__ == "__main__":
    main()
