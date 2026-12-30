#!/usr/bin/env python3
"""Verify an immutable Windows bundle by indexing generated offline fixtures."""

import argparse
import base64
import binascii
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
from zipfile import BadZipFile, ZIP_DEFLATED, ZipFile, ZipInfo

from bounded_process import run_bounded
from pristine_probe import (
    CONFIG, INDEX, MACHINES, QUERY, inspect_archive, isolated_profile,
    require_native_environment, validate_package, windows_write_access,
)


ZIP_FILTER = "Share/filters/rclzip.py"
REQUIRED_RESOURCES = (
    *(f"Share/examples/{name}" for name in CONFIG),
    *(f"Share/examples/windows/{name}" for name in ("recoll.conf", "mimeconf", "mimeview")),
    "Share/magic.mgc",
    "Share/filters/python/python.exe",
    "Share/filters/python/python311.dll",
    ZIP_FILTER,
    *(f"Share/filters/{module}.py" for module in (
        "archivextract", "cmdtalk", "conftree", "rclconfig", "rclexecm", "rclnamefilter",
    )),
)


@dataclass(frozen=True)
class Fixture:
    id: str
    filename: str
    token: str
    member: str = ""


FIXTURES = (
    Fixture("fixture.text", "document.txt", "saffroncaraway"),
    Fixture("fixture.html", "page.html", "violetjuniper"),
    Fixture("fixture.zip.first", "archive.zip", "ceruleanfennec", "first/entry.txt"),
    Fixture("fixture.zip.second", "archive.zip", "goldenibex", "second/entry.txt"),
)
CHECK_IDS = ("bundle.archive", "bundle.resources", "bundle.read_only", "fixture.index") + tuple(
    fixture.id for fixture in FIXTURES
)


def new_report(arch):
    return {
        "schema": 1, "arch": arch,
        "observed_at": datetime.now(timezone.utc).isoformat(),
        "archive": None, "package": None, "fixtures": [], "checks": [],
    }


def record(report, test_id, status, **evidence):
    report["checks"].append({"id": test_id, "status": status, **evidence})


def finish_report(report):
    attempted = {row["id"] for row in report["checks"]}
    for test_id in CHECK_IDS:
        if test_id not in attempted:
            record(report, test_id, "skip", reason="prerequisite failed")
    counts = {name: sum(row["status"] == name for row in report["checks"])
              for name in ("pass", "fail", "skip")}
    report["counts"] = counts
    return int(counts != {"pass": len(CHECK_IDS), "fail": 0, "skip": 0})


def check_inputs(stream, package, machine, report, expected_sha256=None, llvm_readobj=None):
    digest = hashlib.file_digest(stream, "sha256").hexdigest()
    stream.seek(0)
    report["archive"] = {"sha256": digest}
    if expected_sha256 is not None and digest != expected_sha256:
        record(report, "bundle.archive", "fail", error="ZIP SHA-256 differs from expected digest")
        return False
    try:
        with ZipFile(stream) as archive:
            inventory = inspect_archive(archive, machine, llvm_readobj=llvm_readobj, pristine=False)
    except (OSError, ValueError, BadZipFile, RuntimeError, subprocess.TimeoutExpired) as exc:
        record(report, "bundle.archive", "fail", error=str(exc))
        return False
    report["archive"].update(files=inventory["files"], directories=inventory["directories"])
    if inventory["errors"]:
        record(report, "bundle.archive", "fail", errors=inventory["errors"])
        return False
    record(report, "bundle.archive", "pass", machine=f"0x{machine:04x}")

    files = {row["path"]: row for row in inventory["files"]}
    missing = [path for path in REQUIRED_RESOURCES if path not in files]
    empty = [path for path in REQUIRED_RESOURCES if path in files and files[path]["size"] == 0]
    record(report, "bundle.resources", "fail" if missing or empty else "pass",
           required=REQUIRED_RESOURCES, missing=missing, empty=empty)
    if missing or empty:
        return False

    try:
        require_native_environment(machine)
        validate_package(package, inventory, windows_write_access())
    except (OSError, ValueError) as exc:
        record(report, "bundle.read_only", "fail", error=str(exc))
        return False
    record(report, "bundle.read_only", "pass")
    return True


def generate_fixtures(documents):
    plain, html, *members = FIXTURES
    (documents / plain.filename).write_bytes(f"{plain.token}\n".encode("ascii"))
    (documents / html.filename).write_bytes(
        f"<!doctype html><html><title>Fixture page</title><p>{html.token}</p></html>\n".encode("ascii")
    )
    with ZipFile(documents / members[0].filename, "w") as archive:
        for fixture in members:
            entry = ZipInfo(fixture.member, (2024, 1, 1, 0, 0, 0))
            archive.writestr(entry, f"{fixture.token}\n".encode("ascii"), compress_type=ZIP_DEFLATED)
    with ZipFile(documents / members[0].filename) as archive:
        if archive.testzip() is not None or archive.namelist() != [fixture.member for fixture in members]:
            raise ValueError("generated fixture ZIP members failed validation")
    return [
        {"id": fixture.id, "token": fixture.token, "file": fixture.filename, "ipath": fixture.member,
         "sha256": hashlib.sha256((documents / fixture.filename).read_bytes()).hexdigest()}
        for fixture in FIXTURES
    ]


def query_hits(stdout):
    lines = stdout.splitlines()
    header = b"Recoll query: "
    if not lines or not lines[0].startswith(header) or not lines[0][len(header):].strip():
        raise ValueError("expected Recoll query header")
    count_text = re.fullmatch(rb"([0-9]+) results", lines[1]) if len(lines) > 1 else None
    if count_text is None:
        raise ValueError("expected exact Recoll result count")
    count = int(count_text[1])

    hits = []
    for line in lines[2:]:
        fields = line.split()
        if len(fields) not in (2, 4):
            raise ValueError("expected named Recoll result fields")
        values = {}
        for name, value in zip(fields[::2], fields[1::2]):
            if name in values or name not in (b"url", b"ipath"):
                raise ValueError("unexpected named Recoll result field")
            try:
                values[name] = base64.b64decode(value, validate=True).decode("utf-8")
            except (binascii.Error, UnicodeError) as exc:
                raise ValueError("invalid result field encoding") from exc
        url = values.get(b"url", "")
        if not url.startswith("file://"):
            raise ValueError("expected a file URL in result")
        hits.append((url[7:].replace("\\", "/").lstrip("/").casefold(), values.get(b"ipath", "")))
    if count != len(hits):
        raise ValueError(f"Recoll reported {count} results but emitted {len(hits)} result rows")
    return count, hits


def run_fixtures(package, root, report, timeout):
    profile, documents, work, env = isolated_profile(root, package)
    report["fixtures"] = generate_fixtures(documents)

    def execute(test_id, args, expected=None):
        argv = list(map(str, args))
        try:
            result = run_bounded(argv, cwd=work, env=env, timeout=timeout)
        except subprocess.TimeoutExpired as exc:
            record(report, test_id, "fail", argv=argv, exit=None, error=f"timed out after {timeout} seconds",
                   stdout=(exc.stdout or b"").decode("utf-8", "replace"),
                   stderr=(exc.stderr or b"").decode("utf-8", "replace"))
            return False
        except (OSError, ValueError) as exc:
            record(report, test_id, "fail", argv=argv, exit=None, error=str(exc))
            return False

        evidence = {
            "argv": argv, "exit": result.returncode,
            "stdout": result.stdout.decode("utf-8", "replace"),
            "stderr": result.stderr.decode("utf-8", "replace"),
        }
        error = "command returned nonzero" if result.returncode else None
        if error is None and expected is not None:
            evidence["expected_hit"] = expected
            try:
                count, hits = query_hits(result.stdout)
                evidence["result_count"] = count
                evidence["hits"] = hits
                if hits != [expected]:
                    error = "expected exactly one matching document URL and ipath"
            except ValueError as exc:
                error = str(exc)
        if error is not None:
            evidence["error"] = error
        record(report, test_id, "fail" if error else "pass", **evidence)
        return error is None

    if not execute("fixture.index", [package / INDEX, "-c", profile]):
        return
    for fixture in FIXTURES:
        path = (documents / fixture.filename).as_posix().lstrip("/").casefold()
        execute(
            fixture.id,
            [package / QUERY, "-c", profile, "-E", "-n", "0", "-F", "url ipath", "-N", fixture.token],
            (path, fixture.member),
        )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--arch", required=True, choices=MACHINES)
    parser.add_argument("--zip", required=True, type=Path)
    parser.add_argument("--package", required=True, type=Path, help="independently extracted, read-only ZIP contents")
    parser.add_argument("--report", required=True, type=Path)
    parser.add_argument("--sha256", help="expected SHA-256 of the reviewed ZIP")
    parser.add_argument("--llvm-readobj", help="absolute executable path for PE imports and resources")
    parser.add_argument("--timeout", type=int, default=60, help="seconds per Recoll command")
    args = parser.parse_args()
    package = Path(os.path.abspath(args.package))
    if args.report.resolve().is_relative_to(package):
        parser.error("--report must be outside --package")
    if args.sha256 and (len(args.sha256) != 64 or any(c not in "0123456789abcdefABCDEF" for c in args.sha256)):
        parser.error("--sha256 must contain exactly 64 hexadecimal digits")
    if args.llvm_readobj and not Path(args.llvm_readobj).is_absolute():
        parser.error("--llvm-readobj must be an absolute executable path")
    if args.timeout <= 0:
        parser.error("--timeout must be positive")

    report = new_report(args.arch)
    report.update(zip=str(args.zip.resolve()), package=str(package), timeout_seconds=args.timeout)
    try:
        with args.zip.open("rb") as stream:
            if check_inputs(
                stream, package, MACHINES[args.arch], report,
                expected_sha256=args.sha256.lower() if args.sha256 else None,
                llvm_readobj=args.llvm_readobj,
            ):
                with tempfile.TemporaryDirectory(prefix="recoll-fixtures-") as directory:
                    run_fixtures(package, Path(directory).resolve(), report, args.timeout)
    except (OSError, ValueError) as exc:
        report["error"] = str(exc)
    status = finish_report(report)
    args.report.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return int(bool(status) or "error" in report)


if __name__ == "__main__":
    sys.exit(main())
