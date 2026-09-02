#!/usr/bin/env python3
"""Disassemble an ARM64 ELF virtual-address range with LIEF and Capstone."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).with_name("vendor")))

import capstone

from patch_native_v2 import ElfImage, PF_X, PT_LOAD


def make_engine() -> capstone.Cs:
    engine = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
    engine.detail = True
    engine.skipdata = True
    return engine


def print_instruction(instruction: capstone.CsInsn) -> None:
    raw = instruction.bytes.hex()
    print(f"{instruction.address:08x}: {raw:<8} {instruction.mnemonic:<8} {instruction.op_str}")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("elf", type=Path)
    parser.add_argument("address", type=lambda value: int(value, 0), nargs="?")
    parser.add_argument("size", type=lambda value: int(value, 0), nargs="?")
    parser.add_argument("--xrefs", type=lambda value: int(value, 0), action="append")
    args = parser.parse_args()

    image = ElfImage(args.elf.read_bytes())
    engine = make_engine()
    if args.xrefs:
        targets = set(args.xrefs)
        for header in image.program_headers():
            if header.p_type != PT_LOAD or not header.flags & PF_X:
                continue
            code = bytes(image.data[header.offset:header.offset + header.file_size])
            for instruction in engine.disasm(code, header.virtual_address):
                if instruction.mnemonic not in {"b", "bl"} or not instruction.operands:
                    continue
                operand = instruction.operands[0]
                if operand.type == capstone.arm64.ARM64_OP_IMM and operand.imm in targets:
                    print_instruction(instruction)
        return
    if args.address is None or args.size is None:
        parser.error("address and size are required unless --xrefs is used")
    code = image.read(args.address, args.size)
    for instruction in engine.disasm(code, args.address):
        print_instruction(instruction)


if __name__ == "__main__":
    main()
