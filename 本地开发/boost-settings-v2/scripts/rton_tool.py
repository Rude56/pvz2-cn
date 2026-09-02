#!/usr/bin/env python3
"""Small deterministic wrapper around the bundled PvZ2 RTON codec."""

from __future__ import annotations

import argparse
import importlib.util
import json
from io import BytesIO
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parents[1]
CODEC_PATH = ROOT / "third_party" / "PVZ2tools" / "OBBEdit" / "libraries" / "pyvz2rton.py"


def load_codec():
    spec = importlib.util.spec_from_file_location("pyvz2rton", CODEC_PATH)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Cannot load RTON codec: {CODEC_PATH}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def decode_bytes(data: bytes) -> Any:
    if not data.startswith(b"RTON"):
        raise ValueError("Input does not have an RTON header")
    codec = load_codec()
    source = BytesIO(data)
    source.name = "<memory>"
    source.seek(4)
    decoded = codec.RTONDecoder(repairFiles=False).parse_root_object(source)
    return json.loads(decoded.decode("utf-8"))


def encode_value(value: Any) -> bytes:
    codec = load_codec()
    source = BytesIO(json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))
    return codec.JSONDecoder().encode_root_object(source)


def resolve_key(document: Any, dotted_key: str) -> Any:
    value = document
    for component in dotted_key.split("."):
        if isinstance(value, list):
            value = value[int(component)]
        else:
            value = value[component]
    return value


def main() -> int:
    parser = argparse.ArgumentParser()
    subparsers = parser.add_subparsers(dest="command", required=True)

    decode_parser = subparsers.add_parser("decode")
    decode_parser.add_argument("input", type=Path)
    decode_parser.add_argument("output", type=Path)

    encode_parser = subparsers.add_parser("encode")
    encode_parser.add_argument("input", type=Path)
    encode_parser.add_argument("output", type=Path)

    verify_parser = subparsers.add_parser("verify")
    verify_parser.add_argument("input", type=Path)

    get_parser = subparsers.add_parser("get")
    get_parser.add_argument("input", type=Path)
    get_parser.add_argument("key")

    args = parser.parse_args()
    if args.command == "decode":
        value = decode_bytes(args.input.read_bytes())
        args.output.write_text(json.dumps(value, ensure_ascii=False, indent=2), encoding="utf-8")
    elif args.command == "encode":
        value = json.loads(args.input.read_text(encoding="utf-8"))
        args.output.write_bytes(encode_value(value))
    elif args.command == "verify":
        original = decode_bytes(args.input.read_bytes())
        rebuilt = encode_value(original)
        roundtrip = decode_bytes(rebuilt)
        if original != roundtrip:
            raise RuntimeError("RTON semantic round-trip mismatch")
        print(json.dumps({"semantic_roundtrip": True, "rebuilt_size": len(rebuilt)}))
    elif args.command == "get":
        value = resolve_key(decode_bytes(args.input.read_bytes()), args.key)
        print(json.dumps(value, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
