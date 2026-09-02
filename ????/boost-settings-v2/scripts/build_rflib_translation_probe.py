#!/usr/bin/env python3
"""Build a settings probe that changes only the six native mod labels."""

from __future__ import annotations

import argparse
from pathlib import Path

from patch_native_v2 import ElfImage, patch_exact


ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "analysis" / "current" / "libRFLib.so"
TRANSLATIONS = [
    (b"Disable Power-Up and Plant Food Purchases", "禁止购买能量道具和能量豆"),
    (b"Always Use Max Lawn Zoom", "最大草坪缩放模式"),
    (b"Target 60 FPS", "目标60帧"),
    (b"Center Lawn Camera", "草坪镜头居中"),
    (b"Always Replay Level Dialogue", "始终重播关卡对话"),
]


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--index", type=int, choices=range(len(TRANSLATIONS)))
    parser.add_argument("--output-dir-name", default="native-v4-translation-probe")
    args = parser.parse_args()
    output = ROOT / "output" / args.output_dir_name / "libRFLib.so"
    image = ElfImage(SOURCE.read_bytes())
    selected = TRANSLATIONS if args.index is None else [TRANSLATIONS[args.index]]
    for original, translated in selected:
        patch_exact(image, original, translated)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_bytes(image.data)
    print(output)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
