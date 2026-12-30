#!/usr/bin/env python3
"""Replay media tag extraction from two read-only Windows relocations."""

import argparse
import base64
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
from zipfile import BadZipFile
import zlib

if sys.flags.isolated and __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent))

from bounded_process import run_bounded
from offline_fixtures import query_hits
from pristine_probe import INDEX, MACHINES, QUERY, isolated_profile, require_native_environment
from runtime_probe import validate_offline_relocations


TAG_QUERIES = {
    "jpg": {"title": 'title:"jpegtitelbirke Étude"', "author": 'author:"jpegauthorwald Frédéric"',
            "description": "jpegasterquartz", "xmp": "keywords:jpegxmpfarn"},
    "png": {"title": 'title:"pngtitreéclat Café"', "description": '"pngvioletétude collection"',
            "keywords": "keywords:pngkeywordsperidot"},
    "mp3": {"title": 'title:"mp3titlenuage Étoile"', "artist": 'author:"mp3artistlumière Zoë"'},
    "mp4": {"title": 'title:"mp4titlecortège Ångström"', "artist": 'author:"mp4artistférule Béla"'},
}
CASE_IDS = (
    "index",
    *(f"{ext}.{field}" for ext, tags in TAG_QUERIES.items() for field in tags),
    *(f"{ext}.{state}" for ext in TAG_QUERIES for state in ("plain", "malformed")),
)
ASSETS = Path(__file__).with_name("media-fixtures.json")
TRUNCATE_AT = {"jpg": 8, "png": 16, "mp3": 8, "mp4": 24}


def fixture_name(state, ext):
    return f"{state}{ext} séance.{ext}"


def generate_fixtures(documents):
    assets = json.loads(ASSETS.read_bytes())
    for ext in TAG_QUERIES:
        for state in ("tagged", "plain"):
            data = zlib.decompress(base64.b64decode(assets[f"{state}.{ext}"], validate=True))
            (documents / fixture_name(state, ext)).write_bytes(data)
        # Truncate genuine container/frame headers to exercise the parser.
        original = (documents / fixture_name("tagged", ext)).read_bytes()
        (documents / fixture_name("malformed", ext)).write_bytes(original[:TRUNCATE_AT[ext]])
    return {path.name: hashlib.sha256(path.read_bytes()).hexdigest() for path in sorted(documents.iterdir())}


def run_media(package, root, checks, label, timeout):
    root.mkdir()
    profile, documents, work, env = isolated_profile(root, package)
    with (profile / "recoll.conf").open("a", encoding="utf-8") as config:
        config.write("imgocr = 0\npdfocr = 0\nspeechtotext =\nidxlogfilename = stderr\nidxloglevel = 4\n")
    fixtures = generate_fixtures(documents)

    def invoke(case, args, expected=None, stored=None):
        row = {"id": f"{label}.{case}", "argv": list(map(str, args)), "exit": None}
        try:
            result = run_bounded(row["argv"], cwd=work, env=env, timeout=timeout)
            row.update(exit=result.returncode, stdout=result.stdout.decode("utf-8", "replace"),
                       stderr=result.stderr.decode("utf-8", "replace"))
            if result.returncode:
                raise ValueError(f"{case} returned {result.returncode}")
            if expected is not None:
                row["expected_hits"] = [expected]
                lines = result.stdout.splitlines()
                if stored is not None and len(lines) == 3:
                    field, expected_value = stored
                    parts = lines[2].rsplit(None, 2)
                    if len(parts) != 3 or parts[1] != field.encode("ascii"):
                        raise ValueError(f"missing stored {field} field")
                    row["stored_field"] = field
                    row["stored_value"] = base64.b64decode(parts[2], validate=True).decode("utf-8")
                    row["expected_value"] = expected_value
                    if row["stored_value"] != expected_value:
                        raise ValueError(f"unexpected stored {field} text")
                    lines[2] = parts[0]
                row["count"], row["hits"] = query_hits(b"\n".join(lines))
                if row["hits"] != [expected]:
                    raise ValueError("unexpected media URL or internal path")
        except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
            row["error"] = str(exc)
        row["status"] = "fail" if "error" in row else "pass"
        checks.append(row)
        return row

    def query(case, state, ext, term):
        path = (documents / fixture_name(state, ext)).as_posix().lstrip("/").casefold()
        match = re.fullmatch(r'(title|author):"([^"]+)"', term)
        stored = match.groups() if match else None
        fields = f"url ipath {stored[0]}" if stored is not None else "url ipath"
        return invoke(case, [package / QUERY, "-c", profile, "-E", "-n", "0", "-F", fields, "-N", term],
                      (path, ""), stored)

    index = invoke("index", [package / INDEX, "-c", profile])
    if index["status"] == "pass":
        filter_errors = [line for line in index["stderr"].splitlines() if "next_document error" in line]
        for ext, tags in TAG_QUERIES.items():
            for field, term in tags.items():
                query(f"{ext}.{field}", "tagged", ext, term)
            query(f"{ext}.plain", "plain", ext, f"filename:plain{ext}")
            name = fixture_name("malformed", ext)
            # Only the malformed files should cause a filter failure.
            diagnostics = [line for line in filter_errors if name in line]
            unexpected = [line for line in filter_errors
                          if any(fixture_name(state, ext) in line for state in ("tagged", "plain"))]
            row = {"id": f"{label}.{ext}.malformed", "name": name, "diagnostics": diagnostics,
                   "unexpected": unexpected, "status": "pass" if diagnostics and not unexpected else "fail"}
            if row["status"] == "fail":
                row["error"] = "expected a filter error only for the malformed input"
            checks.append(row)
    return fixtures


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--arch", required=True, choices=MACHINES)
    parser.add_argument("--package", required=True, type=Path, action="append")
    parser.add_argument("--zip", required=True, type=Path)
    parser.add_argument("--sha256", required=True)
    parser.add_argument("--report", required=True, type=Path)
    parser.add_argument("--timeout", type=int, default=60)
    args = parser.parse_args()
    packages = [path.resolve() for path in args.package]
    if len(packages) != 2 or not re.fullmatch(r"[a-fA-F0-9]{64}", args.sha256):
        parser.error("replay requires two --package directories and a 64-digit --sha256")
    if args.timeout <= 0 or any(args.report.resolve().is_relative_to(path) for path in packages):
        parser.error("provide a positive timeout and a report outside the packages")
    checks = []
    report = {
        "schema": 1, "arch": args.arch, "zip": str(args.zip.resolve()), "zip_sha256": args.sha256.lower(),
        "observed_at": datetime.now(timezone.utc).isoformat(), "packages": list(map(str, packages)),
        "fixtures": {}, "checks": checks,
    }
    try:
        machine = MACHINES[args.arch]
        require_native_environment(machine)
        validate_offline_relocations(packages, args.zip, report["zip_sha256"], machine)
        with tempfile.TemporaryDirectory(prefix="recoll-media-") as directory:
            for slot, package in enumerate(packages, start=1):
                label = f"relocation-{slot}"
                report["fixtures"][label] = run_media(package, Path(directory) / label, checks, label, args.timeout)
    except (OSError, ValueError, BadZipFile, RuntimeError) as exc:
        report["error"] = str(exc)
    attempted = {row["id"] for row in checks}
    for slot in (1, 2):
        for case in CASE_IDS:
            test_id = f"relocation-{slot}.{case}"
            if test_id not in attempted:
                checks.append({"id": test_id, "status": "skip", "reason": "media replay prerequisite failed"})
    report["counts"] = {status: sum(row["status"] == status for row in checks) for status in ("pass", "fail", "skip")}
    args.report.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return 0 if not report.get("error") and report["counts"]["pass"] == 2 * len(CASE_IDS) else 1


if __name__ == "__main__":
    sys.exit(main())
