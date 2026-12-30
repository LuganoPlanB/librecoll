#!/usr/bin/env python3
"""Replay the bundled archive handlers from two verified Windows relocations."""

import argparse
import bz2
from datetime import datetime, timezone
import gzip
import hashlib
from io import BytesIO
import json
import lzma
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import tempfile
from zipfile import BadZipFile, ZipFile, ZipInfo

if sys.flags.isolated and __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent))

from archive_inputs import ARCHIVE_TOOLS, SEVENZIP
from bounded_process import run_bounded
from offline_fixtures import Fixture, query_hits
from pdf_fixtures import CONTENT, text_pdf
from pristine_probe import INDEX, MACHINES, QUERY, isolated_profile, require_native_environment
from runtime_probe import validate_offline_relocations


FIXTURES = (
    Fixture("zip.first", "archive.zip", "zipmarmalade", "first/entry.txt"),
    Fixture("zip.second", "archive.zip", "zipquartzite", "café/entry.txt"),
    Fixture("zip.pdf", "archive.zip", CONTENT, "nested/café document.pdf"),
    Fixture("tar.first", "archive.tar", "tarsalmonberry", "first/entry.txt"),
    Fixture("tar.second", "archive.tar", "targreenstone", "café/entry.txt"),
    Fixture("tar.gzip", "archive.tar.gz", "targzipamaranth", "café/entry.txt"),
    Fixture("tar.bzip2", "archive.tar.bz2", "tarbzcurlew", "café/entry.txt"),
    Fixture("tar.xz", "archive.tar.xz", "tarxzmandarin", "café/entry.txt"),
    Fixture("7z.first", "archive.7z", "sevenzredwood", "first/entry.txt"),
    Fixture("7z.second", "archive.7z", "sevenznightingale", "café/entry.txt"),
    Fixture("gzip", "café gzip.txt.gz", "gzipmoonstone"),
    Fixture("xz", "café xz.txt.xz", "xzwintergreen"),
    Fixture("bzip2", "café bzip2.txt.bz2", "bzip2cormorant"),
    Fixture("lzma", "café lzma.txt.lzma", "lzmaperegrine"),
)
CASE_IDS = ("fixture.7z", "index", *(fixture.id for fixture in FIXTURES))


def fixture_contents(entry):
    return text_pdf() if entry.id == "zip.pdf" else (entry.token + "\n").encode("ascii")


def generate_fixtures(documents, work):
    compressors = {
        ".gz": lambda data: gzip.compress(data, mtime=0),
        ".xz": lzma.compress,
        ".bz2": bz2.compress,
        ".lzma": lambda data: lzma.compress(data, format=lzma.FORMAT_ALONE),
    }
    for filename in dict.fromkeys(entry.filename for entry in FIXTURES):
        entries = [entry for entry in FIXTURES if entry.filename == filename]
        output = documents / filename
        if filename.endswith(".zip"):
            with ZipFile(output, "w") as archive:
                for entry in entries:
                    archive.writestr(ZipInfo(entry.member), fixture_contents(entry))
        elif ".tar" in filename:
            data_buffer = BytesIO()
            with tarfile.open(fileobj=data_buffer, mode="w:") as archive:
                for entry in entries:
                    data = fixture_contents(entry)
                    member = tarfile.TarInfo(entry.member)
                    member.size = len(data)
                    archive.addfile(member, BytesIO(data))
            data = data_buffer.getvalue()
            output.write_bytes(compressors[output.suffix](data) if output.suffix != ".tar" else data)
        elif filename.endswith(".7z"):
            for entry in entries:
                source = work / entry.member
                source.parent.mkdir(parents=True, exist_ok=True)
                source.write_bytes(fixture_contents(entry))
        else:
            output.write_bytes(compressors[output.suffix](fixture_contents(entries[0])))


def run_archives(package, root, checks, label, timeout):
    root.mkdir()
    profile, documents, work, env = isolated_profile(root, package)
    generate_fixtures(documents, work)

    def invoke(case, args, expected=None):
        check = {"id": f"{label}.{case}", "argv": list(map(str, args)), "exit": None}
        try:
            result = run_bounded(check["argv"], cwd=work, env=env, timeout=timeout)
            check.update(exit=result.returncode, stderr=result.stderr.decode("utf-8", "replace"),
                         stdout=result.stdout.decode("utf-8", "replace"))
            if result.returncode:
                raise ValueError(f"{case} returned {result.returncode}")
            if expected is not None:
                check["expected_hits"] = [expected]
                check["count"], check["hits"] = query_hits(result.stdout)
                if check["count"] != 1 or check["hits"] != [expected]:
                    raise ValueError("unexpected archive URL or internal path")
        except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
            check["error"] = str(exc)
        check["status"] = "fail" if "error" in check else "pass"
        checks.append(check)
        return check["status"] == "pass"

    helper = package / ARCHIVE_TOOLS / SEVENZIP
    members = [entry.member for entry in FIXTURES if entry.filename == "archive.7z"]
    generated = invoke("fixture.7z", [
        helper, "a", "-t7z", "-mtc=off", "-mta=off", "-mtm=off", "--", documents / "archive.7z", *members,
    ])
    if generated and invoke("index", [package / INDEX, "-c", profile]):
        for fixture in FIXTURES:
            path = (documents / fixture.filename).as_posix().lstrip("/").casefold()
            invoke(fixture.id,
                   [package / QUERY, "-c", profile, "-E", "-n", "0", "-F", "url ipath", "-N", fixture.token],
                   (path, fixture.member))
    return {path.name: hashlib.sha256(path.read_bytes()).hexdigest() for path in sorted(documents.iterdir())}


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
        with tempfile.TemporaryDirectory(prefix="recoll-archives-") as directory:
            for slot, package in enumerate(packages, start=1):
                label = f"relocation-{slot}"
                report["fixtures"][label] = run_archives(package, Path(directory) / label, checks, label, args.timeout)
    except (OSError, ValueError, BadZipFile, RuntimeError) as exc:
        report["error"] = str(exc)
    attempted = {row["id"] for row in checks}
    for slot in (1, 2):
        for case in CASE_IDS:
            test_id = f"relocation-{slot}.{case}"
            if test_id not in attempted:
                checks.append({"id": test_id, "status": "skip", "reason": "archive replay prerequisite failed"})
    report["counts"] = {status: sum(row["status"] == status for row in checks) for status in ("pass", "fail", "skip")}
    args.report.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return 0 if not report.get("error") and report["counts"]["pass"] == 2 * len(CASE_IDS) else 1


if __name__ == "__main__":
    sys.exit(main())
