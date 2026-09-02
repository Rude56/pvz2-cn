#!/usr/bin/env python3
"""Read bytes from an ELF virtual address and show text/hex forms."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).with_name("vendor")))

import lief


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("elf", type=Path)
    parser.add_argument("address", type=lambda value: int(value, 0))
    parser.add_argument("size", type=lambda value: int(value, 0))
    args = parser.parse_args()
    binary = lief.parse(str(args.elf))
    data = bytes(binary.get_content_from_virtual_address(args.address, args.size))
    print(data.hex(" "))
    print(repr(data))
    print(data.decode("utf-8", errors="replace"))


if __name__ == "__main__":
    main()
