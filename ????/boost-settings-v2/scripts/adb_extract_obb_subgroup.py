#!/usr/bin/env python3
"""Read one aligned RSB subgroup from an Android OBB without copying the whole file."""

from __future__ import annotations

import argparse
import struct
import subprocess
from pathlib import Path


BLOCK_SIZE = 4096


def u32(data: bytes, offset: int) -> int:
    return struct.unpack_from("<I", data, offset)[0]


def read_blocks(adb: Path, serial: str, remote: str, offset: int, size: int) -> bytes:
    first_block = offset // BLOCK_SIZE
    leading = offset % BLOCK_SIZE
    block_count = (leading + size + BLOCK_SIZE - 1) // BLOCK_SIZE
    command = [
        str(adb),
        "-s",
        serial,
        "exec-out",
        "dd",
        f"if={remote}",
        f"bs={BLOCK_SIZE}",
        f"skip={first_block}",
        f"count={block_count}",
    ]
    result = subprocess.run(command, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if len(result.stdout) < leading + size:
        raise RuntimeError(
            f"ADB returned only {len(result.stdout)} bytes; expected at least {leading + size}"
        )
    return result.stdout[leading : leading + size]


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("adb", type=Path)
    parser.add_argument("serial")
    parser.add_argument("remote_obb")
    parser.add_argument("subgroup")
    parser.add_argument("output", type=Path)
    args = parser.parse_args()

    header = read_blocks(args.adb, args.serial, args.remote_obb, 0, BLOCK_SIZE)
    if header[:4] != b"1bsr":
        raise RuntimeError("remote file is not an RSB/OBB")
    count = u32(header, 40)
    table_offset = u32(header, 44)
    entry_size = u32(header, 48)
    table = read_blocks(
        args.adb, args.serial, args.remote_obb, table_offset, count * entry_size
    )

    matches = []
    for index in range(count):
        entry = index * entry_size
        name = table[entry : entry + 128].split(b"\0", 1)[0].decode("utf-8")
        if name.casefold() == args.subgroup.casefold():
            matches.append(
                {
                    "index": index,
                    "name": name,
                    "offset": u32(table, entry + 128),
                    "size": u32(table, entry + 132),
                }
            )
    if len(matches) != 1:
        raise RuntimeError(f"expected one subgroup named {args.subgroup!r}, found {len(matches)}")

    match = matches[0]
    packet = read_blocks(
        args.adb, args.serial, args.remote_obb, match["offset"], match["size"]
    )
    if packet[:4] != b"pgsr":
        raise RuntimeError("selected subgroup is not an RSG packet")
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_bytes(packet)
    print(
        f"subgroup={match['name']} index={match['index']} "
        f"offset={match['offset']} size={match['size']} output={args.output}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
