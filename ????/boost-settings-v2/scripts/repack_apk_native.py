#!/usr/bin/env python3
"""Repack only native libraries into the existing APK while preserving ZIP metadata."""

from __future__ import annotations

import argparse
import zipfile
from pathlib import Path


REPLACEMENTS = {
    "lib/arm64-v8a/libPVZ2.so": "libPVZ2.so",
    "lib/arm64-v8a/libRFLib.so": "libRFLib.so",
}


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("input_apk", type=Path)
    parser.add_argument("native_dir", type=Path)
    parser.add_argument("output_apk", type=Path)
    args = parser.parse_args()

    replacements = {
        archive_name: (args.native_dir / filename).read_bytes()
        for archive_name, filename in REPLACEMENTS.items()
    }
    found = set()
    args.output_apk.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(args.input_apk, "r") as source, zipfile.ZipFile(
        args.output_apk, "w", allowZip64=True
    ) as destination:
        destination.comment = source.comment
        for info in source.infolist():
            upper_name = info.filename.upper()
            if upper_name.startswith("META-INF/") and upper_name.endswith((".RSA", ".DSA", ".EC", ".SF", "MANIFEST.MF")):
                continue
            data = replacements.get(info.filename)
            if data is None:
                data = source.read(info)
            else:
                found.add(info.filename)
            destination.writestr(info, data, compress_type=info.compress_type)
    missing = set(replacements) - found
    if missing:
        args.output_apk.unlink(missing_ok=True)
        raise RuntimeError(f"native entries missing from source APK: {sorted(missing)}")
    print(f"replaced={','.join(sorted(found))} output={args.output_apk} size={args.output_apk.stat().st_size}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
