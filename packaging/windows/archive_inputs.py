#!/usr/bin/env python3
"""Acquire pinned 7-Zip source and the py7zr wheel closure."""

import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile

from pdf_inputs import acquire_pins
from pristine_probe import MACHINES


LOCK = Path(__file__).with_name("archive-inputs.lock.json")
ARCHIVE_TOOLS = Path("Share/filters/archive-tools")
SEVENZIP = "7za.exe"
SEVENZIP_NOTICES = ("License.txt", "copying.txt")


def archive_pins(arch):
    lock = json.loads(LOCK.read_bytes())
    return lock["sevenz"], {
        name: {**{key: row[key] for key in ("version", "license", "source")},
               "wheel": row["wheel"] if "wheel" in row else row["wheels"][arch]}
        for name, row in lock["python"].items()
    }


def build_sevenzip(archive, work, target, arch):
    work.mkdir()
    with tarfile.open(archive, "r:xz") as source:
        source.extractall(work, filter="data")
    platform = "x64" if arch == "x86_64" else "arm64"
    bundle = work / target
    result = subprocess.run(
        ["nmake.exe", "/nologo", "/f", "makefile", "CC=cl", f"PLATFORM={platform}"],
        cwd=bundle, capture_output=True, timeout=600, check=False,
    )
    if result.returncode:
        detail = (result.stdout + result.stderr).decode("utf-8", "replace")
        raise ValueError(f"7-Zip standalone build failed:\n{detail[-4096:]}")
    return bundle / platform / SEVENZIP, work / "DOC", {
        "target": target,
        "platform": platform,
        "vc_tools_version": os.getenv("VCToolsVersion"),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--arch", required=True, choices=MACHINES)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    try:
        sevenz, python = archive_pins(args.arch)
        acquire_pins((sevenz["source"], *(entry["wheel"] for entry in python.values())), args.output)
    except (OSError, ValueError) as exc:
        print(f"archive input acquisition failed: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
