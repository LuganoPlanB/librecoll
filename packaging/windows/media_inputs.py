#!/usr/bin/env python3
"""Acquire the pinned image and audio metadata wheels."""

import argparse
import json
from pathlib import Path
import sys

from pdf_inputs import acquire_pins
from pristine_probe import MACHINES


LOCK = Path(__file__).with_name("media-inputs.lock.json")
IMAGE_HANDLER = "rclimagetags.py"
IMAGE_DISPATCH = "rclimgp.py"
IMAGE_MIMES = ("image/jpeg", "image/png")


def media_pins(arch):
    lock = json.loads(LOCK.read_bytes())
    pillow = lock["pillow"]
    return {
        "pillow": {**{key: pillow[key] for key in ("version", "license", "source")},
                   "wheel": pillow["wheels"][arch]},
        "mutagen": lock["mutagen"],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--arch", required=True, choices=MACHINES)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    try:
        acquire_pins((entry["wheel"] for entry in media_pins(args.arch).values()), args.output)
    except (OSError, ValueError) as exc:
        print(f"media input acquisition failed: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
