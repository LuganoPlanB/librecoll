#!/usr/bin/env python3
"""Acquire or verify the pinned Windows distribution source archives."""

import argparse
import json
from pathlib import Path
import sys

if sys.flags.isolated and __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent))

from distribution_provenance import SOURCE_LOCK, pin_candidates
from pdf_inputs import acquire_pins, input_path, verified_input


def source_pins():
    distribution = json.loads(SOURCE_LOCK.read_bytes())
    pins = {}
    for path in sorted(SOURCE_LOCK.parent.glob("*.lock.json")):
        if path == SOURCE_LOCK:
            continue
        for row in pin_candidates(json.loads(path.read_bytes())):
            if row["kind"] == "source":
                pins[row["origin"]] = row["sha256"]
    for row in distribution["python"].values():
        pins[row["url"]] = row["sha256"]
    for row in distribution["msys2"].values():
        pins[row["url"]] = row["sha256"]
        pins[row["url"] + ".sig"] = row["signature_sha256"]
    return [{"url": url, "sha256": sha256} for url, sha256 in sorted(pins.items())]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--offline", action="store_true", help="verify the existing source cache")
    args = parser.parse_args()
    pins = source_pins()
    failures = []
    for pin in pins:
        try:
            if args.offline:
                verified_input(pin, args.output)
            else:
                acquire_pins([pin], args.output)
        except (OSError, ValueError) as error:
            filename = input_path(pin, args.output).name
            failures.append(filename)
            print(f"{filename}: {error}", file=sys.stderr)
    print(f"{len(pins) - len(failures)} of {len(pins)} pinned source archives and signature files verified")
    return bool(failures)


if __name__ == "__main__":
    sys.exit(main())
