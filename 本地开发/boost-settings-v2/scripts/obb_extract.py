#!/usr/bin/env python3
"""Extract selected resources from a PvZ2 RSB/OBB with zlib or Zstandard data."""

from __future__ import annotations

import argparse
import json
import struct
import sys
import zlib
from pathlib import Path


SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR / "vendor"))
import zstandard  # type: ignore  # Bundled locally for reproducible OBB handling.


def u32(data: bytes, offset: int) -> int:
    return struct.unpack_from("<I", data, offset)[0]


def decompress_payload(data: bytes, expected_size: int) -> bytes:
    if data.startswith(b"\x28\xb5\x2f\xfd"):
        result = zstandard.ZstdDecompressor().decompress(data, max_output_size=expected_size)
    else:
        result = zlib.decompress(data)
    if len(result) != expected_size:
        raise ValueError(f"Decompressed size mismatch: {len(result)} != {expected_size}")
    return result


def iter_subgroups(obb: bytes):
    if obb[:4] != b"1bsr":
        raise ValueError("Input is not an RSB/OBB file")
    count = u32(obb, 40)
    table_offset = u32(obb, 44)
    entry_size = u32(obb, 48)
    for index in range(count):
        start = table_offset + index * entry_size
        name = obb[start : start + 128].split(b"\0", 1)[0].decode("utf-8")
        yield {
            "name": name,
            "offset": u32(obb, start + 128),
            "size": u32(obb, start + 132),
        }


def extract_packet(
    packet: bytes, output: Path, prefix: str, suffixes: tuple[str, ...], indexed: bool = False
) -> int:
    if packet[:4] != b"pgsr":
        raise ValueError("Subgroup is not an RSG packet")
    flags = u32(packet, 16)
    data_offset = u32(packet, 24)
    compressed_size = u32(packet, 28)
    decompressed_size = u32(packet, 32)
    info_size = u32(packet, 72)
    info_offset = u32(packet, 76)

    compressed = packet[data_offset : data_offset + compressed_size]
    data = compressed if flags & 2 == 0 else decompress_payload(compressed, decompressed_size)

    names: dict[bytes, int] = {}
    cursor = info_offset
    info_limit = info_offset + info_size
    written = 0
    resource_index = 0
    manifest = []
    normalized_prefix = prefix.replace("\\", "/").upper()
    normalized_suffixes = tuple(s.upper() for s in suffixes)
    while cursor < info_limit:
        name = b""
        for cached_name in list(names):
            if names[cached_name] + info_offset <= cursor:
                names.pop(cached_name)
            else:
                name = cached_name
        byte = b""
        while byte != b"\0":
            name += byte
            byte = packet[cursor : cursor + 1]
            cursor += 1
            length = int.from_bytes(packet[cursor : cursor + 3] + b"\0", "little") * 4
            cursor += 3
            if length:
                names[name] = length

        resource_name = name.decode("utf-8").replace("\\", "/")
        is_image = u32(packet, cursor) == 1
        file_offset = u32(packet, cursor + 4)
        file_size = u32(packet, cursor + 8)
        cursor += 12
        if is_image:
            cursor += 20
            continue

        upper_name = resource_name.upper()
        file_data = data[file_offset : file_offset + file_size]
        manifest.append(
            {"index": resource_index, "name": resource_name, "offset": file_offset, "size": file_size}
        )
        if indexed:
            extension = ".rton" if file_data.startswith(b"RTON") else ".bin"
            target = output / "_index" / f"{resource_index:05d}{extension}"
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(file_data)
            written += 1
        elif upper_name.startswith(normalized_prefix) and upper_name.endswith(normalized_suffixes):
            target = output / Path(resource_name)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(file_data)
            written += 1
        resource_index += 1
    if indexed:
        (output / "_index").mkdir(parents=True, exist_ok=True)
        (output / "_index" / "manifest.json").write_text(
            json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8"
        )
    return written


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("obb", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--subgroup", default="Packages")
    parser.add_argument("--list-subgroups", action="store_true")
    parser.add_argument("--packet", action="store_true", help="treat input as an extracted RSG packet")
    parser.add_argument("--prefix", default="PACKAGES/")
    parser.add_argument("--suffix", action="append", default=[".RTON"])
    parser.add_argument("--indexed", action="store_true")
    args = parser.parse_args()

    obb = args.obb.read_bytes()
    if args.packet:
        count = extract_packet(obb, args.output, args.prefix, tuple(args.suffix), args.indexed)
        print(f"packet={args.obb} size={len(obb)} files={count}")
        return 0
    if args.list_subgroups:
        groups = list(iter_subgroups(obb))
        print(json.dumps(groups, ensure_ascii=False, indent=2))
        return 0
    matching = [item for item in iter_subgroups(obb) if item["name"].casefold() == args.subgroup.casefold()]
    if len(matching) != 1:
        raise ValueError(f"Expected one subgroup named {args.subgroup!r}, found {len(matching)}")
    subgroup = matching[0]
    packet = obb[subgroup["offset"] : subgroup["offset"] + subgroup["size"]]
    count = extract_packet(packet, args.output, args.prefix, tuple(args.suffix), args.indexed)
    print(f"subgroup={subgroup['name']} offset={subgroup['offset']} size={subgroup['size']} files={count}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
