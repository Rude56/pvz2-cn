#!/usr/bin/env python3
"""Print ELF sections, segments, and zero-filled code/data caves."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).with_name("vendor")))

import lief


def zero_runs(data: bytes, minimum: int):
    start = None
    for index, value in enumerate(data + b"\x01"):
        if value == 0 and start is None:
            start = index
        elif value != 0 and start is not None:
            if index - start >= minimum:
                yield start, index - start
            start = None


def repeated_runs(data: bytes, pattern: bytes, minimum: int):
    start = None
    index = 0
    while index + len(pattern) <= len(data):
        if data[index:index + len(pattern)] == pattern:
            if start is None:
                start = index
            index += len(pattern)
            continue
        if start is not None and index - start >= minimum:
            yield start, index - start
        start = None
        index += 1
    if start is not None and index - start >= minimum:
        yield start, index - start


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("elf", type=Path)
    parser.add_argument("--minimum", type=lambda value: int(value, 0), default=0x80)
    parser.add_argument("--nops", action="store_true")
    args = parser.parse_args()
    binary = lief.parse(str(args.elf))
    print("Sections:")
    for section in binary.sections:
        print(
            f"{section.name:20} va={section.virtual_address:#010x} "
            f"off={section.offset:#010x} size={section.size:#010x} flags={section.flags}"
        )
    print("Segments:")
    for segment in binary.segments:
        print(
            f"{segment.type!s:18} va={segment.virtual_address:#010x} "
            f"off={segment.file_offset:#010x} filesz={segment.physical_size:#010x} "
            f"memsz={segment.virtual_size:#010x} flags={segment.flags}"
        )
    print("Zero runs:")
    for section in binary.sections:
        if not section.content:
            continue
        for offset, size in zero_runs(bytes(section.content), args.minimum):
            print(f"{section.name:20} va={section.virtual_address + offset:#010x} size={size:#x}")
    if args.nops:
        print("NOP runs:")
        for section in binary.sections:
            if not section.content:
                continue
            for offset, size in repeated_runs(bytes(section.content), bytes.fromhex("1f2003d5"), args.minimum):
                print(f"{section.name:20} va={section.virtual_address + offset:#010x} size={size:#x}")


if __name__ == "__main__":
    main()
