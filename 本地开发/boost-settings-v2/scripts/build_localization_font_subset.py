#!/usr/bin/env python3
"""Build a compact Chinese font containing every character used by final game resources."""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
import unicodedata
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR / "vendor"))

from fontTools import subset  # type: ignore
from fontTools.ttLib import TTFont  # type: ignore
from fontTools.varLib.instancer import instantiateVariableFont  # type: ignore

from rton_tool import decode_bytes


EXTRA_UI_TEXT = """
草坪最大缩放 目标60帧 重播关卡对话 草坪镜头居中
全局永久 Boost 保留关卡 Boost 限制
"""

DEFAULT_MAX_GLYPHS = 4095
METRIC_FIELDS = {
    "head": ("unitsPerEm", "xMin", "yMin", "xMax", "yMax"),
    "hhea": ("ascent", "descent", "lineGap", "advanceWidthMax"),
    "OS/2": (
        "sTypoAscender",
        "sTypoDescender",
        "sTypoLineGap",
        "usWinAscent",
        "usWinDescent",
        "sxHeight",
        "sCapHeight",
    ),
}


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def collect_strings(value: Any, codepoints: set[int]) -> None:
    if isinstance(value, str):
        codepoints.update(map(ord, value))
    elif isinstance(value, dict):
        for key, item in value.items():
            collect_strings(key, codepoints)
            collect_strings(item, codepoints)
    elif isinstance(value, list):
        for item in value:
            collect_strings(item, codepoints)


def collect_rtons(roots: list[Path], codepoints: set[int]) -> tuple[int, list[str]]:
    decoded = 0
    failures = []
    for root in roots:
        for path in root.rglob("*.rton"):
            try:
                document = decode_bytes(path.read_bytes())
            except Exception as error:  # Keep an explicit audit trail for non-RTON false positives.
                failures.append(f"{path}: {error}")
                continue
            collect_strings(document, codepoints)
            decoded += 1
    return decoded, failures


def compare_metrics(original: TTFont, rebuilt: TTFont) -> dict[str, dict[str, dict[str, int | None]]]:
    comparison = {}
    for table_name, fields in METRIC_FIELDS.items():
        original_table = original[table_name]
        rebuilt_table = rebuilt[table_name]
        comparison[table_name] = {
            field: {
                "original": getattr(original_table, field, None),
                "rebuilt": getattr(rebuilt_table, field, None),
            }
            for field in fields
        }
    return comparison


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("original_font", type=Path)
    parser.add_argument("output_font", type=Path)
    parser.add_argument("report", type=Path)
    parser.add_argument("resource_roots", nargs="+", type=Path)
    parser.add_argument("--source-font", type=Path)
    parser.add_argument("--max-glyphs", type=int, default=DEFAULT_MAX_GLYPHS)
    parser.add_argument("--allow-metric-changes", action="store_true")
    args = parser.parse_args()

    original = TTFont(args.original_font)
    original_cmap = original.getBestCmap()
    if original_cmap is None:
        raise RuntimeError("font has no Unicode cmap")

    codepoints = set(range(0x20, 0x7F))
    codepoints.update(map(ord, EXTRA_UI_TEXT))
    decoded, failures = collect_rtons(args.resource_roots, codepoints)
    codepoints = {cp for cp in codepoints if unicodedata.category(chr(cp)) not in {"Cc", "Cf"}}

    source_path = args.source_font or args.original_font
    source = TTFont(source_path)
    if "fvar" in source:
        axes = {axis.axisTag: axis.maxValue for axis in source["fvar"].axes if axis.axisTag == "wght"}
        source = instantiateVariableFont(source, axes, inplace=True)
    source_cmap = source.getBestCmap() or {}
    # Preserve the compact non-CJK repertoire where both fonts provide a glyph.
    codepoints.update(cp for cp in original_cmap if cp < 0x3400 and cp in source_cmap)
    missing_before = sorted(cp for cp in codepoints if cp not in original_cmap)
    missing_source = sorted(cp for cp in codepoints if cp not in source_cmap)
    # A resource may mention a metadata-only character absent from both fonts. Keep it in the
    # report, but do not let it prevent replacing thousands of displayable glyphs.
    codepoints.difference_update(missing_source)

    options = subset.Options()
    options.name_IDs = ["*"]
    options.name_legacy = True
    options.name_languages = ["*"]
    options.layout_features = ["*"]
    options.notdef_glyph = True
    options.notdef_outline = True
    options.recommended_glyphs = True
    subsetter = subset.Subsetter(options=options)
    subsetter.populate(unicodes=codepoints)
    subsetter.subset(source)

    selection_names = {
        1: "fbUsv8C5eI Regular",
        2: "Bold",
        4: "fbUsv8C5eI Black",
        6: "fbUsv8C5eI-Black",
        16: "fbUsv8C5eI",
        17: "Black",
    }
    source["name"].names = [
        record for record in source["name"].names if record.nameID not in selection_names
    ]
    for name_id, value in selection_names.items():
        source["name"].setName(value, name_id, 3, 1, 0x409)

    args.output_font.parent.mkdir(parents=True, exist_ok=True)
    source["head"].modified = original["head"].modified
    source.recalcTimestamp = False
    source.save(args.output_font)
    rebuilt = TTFont(args.output_font)
    rebuilt_cmap = rebuilt.getBestCmap() or {}
    missing_after = sorted(cp for cp in codepoints if cp not in rebuilt_cmap)
    if missing_after:
        raise RuntimeError(f"subset lost {len(missing_after)} required characters")
    subset_glyphs = len(rebuilt.getGlyphOrder())
    if subset_glyphs > args.max_glyphs:
        raise RuntimeError(
            f"subset contains {subset_glyphs} glyphs; engine-safe limit is {args.max_glyphs}"
        )
    metrics = compare_metrics(original, rebuilt)
    metric_changes = {
        table_name: {
            field: values
            for field, values in fields.items()
            if values["original"] != values["rebuilt"]
        }
        for table_name, fields in metrics.items()
    }
    metric_changes = {table: fields for table, fields in metric_changes.items() if fields}
    if metric_changes and not args.allow_metric_changes:
        raise RuntimeError(f"replacement changes original font metrics: {metric_changes}")

    report = {
        "decoded_rton_files": decoded,
        "decode_failures": failures,
        "required_codepoints": len(codepoints),
        "required_cjk_codepoints": sum(0x3400 <= cp <= 0x9FFF for cp in codepoints),
        "original_glyphs": len(TTFont(args.original_font).getGlyphOrder()),
        "subset_glyphs": subset_glyphs,
        "max_glyphs": args.max_glyphs,
        "metrics": metrics,
        "metric_changes": metric_changes,
        "original_size": args.original_font.stat().st_size,
        "subset_size": args.output_font.stat().st_size,
        "original_sha256": sha256(args.original_font),
        "source_font": str(source_path),
        "source_sha256": sha256(source_path),
        "subset_sha256": sha256(args.output_font),
        "missing_before": [f"U+{cp:04X}" for cp in missing_before],
        "missing_source": [f"U+{cp:04X}" for cp in missing_source],
        "missing_after": [],
    }
    args.report.parent.mkdir(parents=True, exist_ok=True)
    args.report.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
