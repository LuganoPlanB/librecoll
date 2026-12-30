#!/usr/bin/env python3
"""Acquire hash-pinned PDF build inputs or verify an existing offline cache."""

import argparse
import hashlib
import json
from pathlib import Path
import shutil
import sys
import tempfile
import urllib.request

from pristine_probe import MACHINES


LOCK = Path(__file__).with_name("pdf-inputs.lock.json")
POPPLER = Path("Share/filters/poppler/Library")
POPPLER_TOOLS = ("pdftotext.exe", "pdfinfo.exe", "pdftohtml.exe", "pdfdetach.exe", "pdftoppm.exe")


def input_path(pin, directory):
    return directory / pin["url"].rsplit("/", 1)[-1]


def verified_input(pin, directory):
    path = input_path(pin, directory)
    with path.open("rb") as stream:
        if hashlib.file_digest(stream, "sha256").hexdigest() != pin["sha256"]:
            raise ValueError(f"{path.name}: dependency input SHA-256 mismatch")
    return path


def pins_for(arch):
    lock = json.loads(LOCK.read_bytes())
    return lock["poppler"], lock["lxml"], lock["targets"][arch]


def acquire_pins(pins, output):
    output.mkdir(parents=True, exist_ok=True)
    for pin in pins:
        destination = input_path(pin, output)
        if destination.exists():
            verified_input(pin, output)
            continue
        with tempfile.TemporaryDirectory(prefix=".download-", dir=output) as scratch:
            pending = Path(scratch) / destination.name
            with urllib.request.urlopen(pin["url"], timeout=60) as response, pending.open("xb") as stream:
                shutil.copyfileobj(response, stream)
            verified_input(pin, Path(scratch)).replace(destination)


def acquire(arch, output):
    poppler, _, target = pins_for(arch)
    acquire_pins((*target["archives"].values(), target["wheel"], poppler["source"]), output)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--arch", required=True, choices=MACHINES)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    try:
        acquire(args.arch, args.output)
    except (OSError, ValueError) as exc:
        print(f"PDF input acquisition failed: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
