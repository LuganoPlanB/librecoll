#!/usr/bin/env python3
"""Replay the standalone Windows runtime in two independent relocations."""

import argparse
import ctypes
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
from zipfile import BadZipFile, ZipFile

if sys.flags.isolated and __name__ == "__main__":
    # Isolated Python omits the script directory. Import the harness companions
    # specifically from this checkout.
    sys.path.insert(0, str(Path(__file__).resolve().parent))

from bounded_process import run_bounded
from offline_fixtures import query_hits
from pristine_probe import (
    INDEX, MACHINES, PYTHON_MODULES, QUERY, TEXT_NAME, TEXT_TOKEN, inspect_archive,
    isolated_profile, require_native_environment, validate_package, windows_write_access,
)
from stage_runtime import INTERPRETER, LOCK


BUNDLED_PYTHON_CHECK = """
import bz2, ctypes, email, hashlib, lzma, sys, unicodedata, xml.etree.ElementTree, zipfile, zlib
from pathlib import Path
from recoll import _recoll, recoll

expected_version, executable, package = sys.argv[1:4]
assert '.'.join(map(str, sys.version_info[:3])) == expected_version
assert sys.flags.isolated and sys.flags.no_site and sys.flags.dont_write_bytecode
executable = Path(executable).resolve()
assert Path(sys.executable).resolve() == executable
module_filename = ctypes.WinDLL('kernel32', use_last_error=True).GetModuleFileNameW
module_filename.argtypes = [ctypes.c_void_p, ctypes.c_wchar_p, ctypes.c_uint32]
module_filename.restype = ctypes.c_uint32
buffer = ctypes.create_unicode_buffer(32768)
length = module_filename(sys.dllhandle, buffer, len(buffer))
assert 0 < length < len(buffer)
assert Path(buffer.value).resolve() == executable.with_name('python311.dll')
assert Path(zipfile.__file__).resolve().is_relative_to(executable.with_name('python311.zip'))
package = Path(package).resolve()
assert all(Path(entry).resolve().is_relative_to(package.parents[1]) for entry in sys.path)
for module in (recoll, _recoll):
    assert Path(module.__file__).resolve().parent == package
"""
IMPORT_CHECK = BUNDLED_PYTHON_CHECK + "\nprint(expected_version)\n"
QUERY_CHECK = BUNDLED_PYTHON_CHECK + """
import json

profile, token = sys.argv[4:]
database = recoll.connect(confdir=profile)
query = database.query()
assert query.execute(token, stemming=0) == 1
print(json.dumps(query.fetchone().getbinurl().decode('utf-8')))
"""
BUILD_CASE_IDS = ("recollindex.help", "recollq.help", "python311.import")
CASE_IDS = BUILD_CASE_IDS + ("text.index", "text.cli", "text.python")


def python_hit(stdout):
    url = json.loads(stdout)
    if not isinstance(url, str) or not url.startswith("file://"):
        raise ValueError("expected a file URL from the Python query")
    return url[7:].replace("\\", "/").lstrip("/").casefold()


def run_cases(package, root, checks, label, timeout, *, build_check=False):
    root.mkdir()
    profile, documents, work, env = isolated_profile(root, package)
    python = package / INTERPRETER / "python.exe"
    version = json.loads(LOCK.read_bytes())["version"]
    provenance_args = [version, python, package / PYTHON_MODULES]

    def execute(case, args, expected_exit, validate):
        check = {"id": f"{label}.{case}", "argv": list(map(str, args)), "exit": None}
        try:
            result = run_bounded(check["argv"], cwd=work, env=env, timeout=timeout)
            check.update(
                exit=result.returncode, stdout=result.stdout.decode("utf-8", "replace"),
                stderr=result.stderr.decode("utf-8", "replace"),
            )
            if result.returncode not in expected_exit or not validate(result):
                raise ValueError("unexpected exit status or output")
        except subprocess.TimeoutExpired as exc:
            check.update(
                exit=None, error=f"timed out after {timeout} seconds",
                stdout=(exc.stdout or b"").decode("utf-8", "replace"),
                stderr=(exc.stderr or b"").decode("utf-8", "replace"),
            )
        except (OSError, ValueError) as exc:
            check["error"] = str(exc)
        check["status"] = "fail" if "error" in check else "pass"
        checks.append(check)
        return check["status"] == "pass"

    for program in (INDEX, QUERY):
        name = Path(program).stem
        execute(
            f"{name}.help", [package / program, "-h"], (0, 1),
            lambda result: b"-c " in result.stdout + result.stderr
            and name.encode("ascii") in result.stdout + result.stderr,
        )
    imported = execute(
        "python311.import",
        [python, "-IBS", "-c", IMPORT_CHECK, *provenance_args],
        (0,), lambda result: result.stdout.decode("ascii").strip() == version,
    )
    if build_check:
        return

    fixture = documents / TEXT_NAME
    fixture.write_text(f"{TEXT_TOKEN}\n", encoding="ascii")
    expected = fixture.as_posix().lstrip("/").casefold()
    indexed = execute("text.index", [package / INDEX, "-c", profile], (0,), lambda _: True)
    if indexed:
        execute(
            "text.cli", [package / QUERY, "-c", profile, "-E", "-n", "0", "-F", "url ipath", "-N", TEXT_TOKEN],
            (0,), lambda result: query_hits(result.stdout) == (1, [(expected, "")]),
        )
    if indexed and imported:
        execute(
            "text.python", [python, "-IBS", "-c", QUERY_CHECK, *provenance_args, profile, TEXT_TOKEN], (0,),
            lambda result: python_hit(result.stdout) == expected,
        )


def verify_relocation_paths(packages):
    if len(set(packages)) != 2 or any(
        " " not in str(package) or str(package).isascii() for package in packages
    ):
        raise ValueError("provide two distinct package locations under Unicode paths with spaces")
    if packages[0].is_relative_to(packages[1]) or packages[1].is_relative_to(packages[0]):
        raise ValueError("the two relocated packages must be independent")


def verify_archive(path, expected_digest, machine):
    with path.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
        if digest != expected_digest:
            raise ValueError(f"{path.name}: expected ZIP SHA-256 {expected_digest}, found {digest}")
        stream.seek(0)
        with ZipFile(stream) as archive:
            inventory = inspect_archive(archive, machine, pristine=False)
    if inventory["errors"]:
        raise ValueError("; ".join(inventory["errors"]))
    return inventory


def validate_negative_relocation(package, other_packages, inventory, missing_files, request_access):
    for other in other_packages:
        verify_relocation_paths([other, package])
    names = {row["path"] for row in inventory["files"]}
    omitted = set(missing_files)
    if not omitted.issubset(names):
        raise ValueError("the reviewed package does not contain every negative-control resource")
    expected = {
        "files": [row for row in inventory["files"] if row["path"] not in omitted],
        "directories": inventory["directories"],
    }
    validate_package(package, expected, request_access)


def validate_offline_relocations(packages, archive, expected_digest, machine, *, negative_controls=()):
    verify_relocation_paths(packages)
    if ctypes.WinDLL("shell32").IsUserAnAdmin():
        raise ValueError("offline replay requires an unelevated account")
    inventory = verify_archive(archive, expected_digest, machine)
    request_access = windows_write_access()
    for package in packages:
        validate_package(package, inventory, request_access)
    for package, missing_files in negative_controls:
        validate_negative_relocation(package, packages, inventory, missing_files, request_access)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--arch", required=True, choices=MACHINES)
    parser.add_argument("--package", required=True, type=Path, action="append")
    parser.add_argument("--zip", type=Path)
    parser.add_argument("--sha256")
    parser.add_argument("--report", required=True, type=Path)
    parser.add_argument("--build-check", action="store_true", help="check help and Python import in one build tree")
    parser.add_argument("--timeout", type=int, default=60, help="seconds per command")
    args = parser.parse_args()
    packages = [path.absolute() for path in args.package]
    if args.timeout <= 0:
        parser.error("--timeout must be positive")
    if any(args.report.resolve().is_relative_to(path.resolve()) for path in packages):
        parser.error("--report must be outside the package directories")
    if args.build_check and (len(packages) != 1 or args.zip is not None or args.sha256 is not None):
        parser.error("build check requires one staged --package")
    if not args.build_check and (
        len(packages) != 2 or args.zip is None or not re.fullmatch(r"[a-fA-F0-9]{64}", args.sha256 or "")
    ):
        parser.error("offline replay requires two --package directories, --zip and --sha256")

    report = {
        "schema": 1, "arch": args.arch, "mode": "build-only" if args.build_check else "offline-replay",
        "observed_at": datetime.now(timezone.utc).isoformat(), "zip_sha256": args.sha256,
        "package_inputs": list(map(str, packages)), "checks": [],
    }
    checks = report["checks"]
    labels = ("build",) if args.build_check else ("relocation-1", "relocation-2")
    cases = BUILD_CASE_IDS if args.build_check else CASE_IDS
    try:
        machine = MACHINES[args.arch]
        require_native_environment(machine)
        with tempfile.TemporaryDirectory(prefix="recoll-runtime-") as directory:
            scratch = Path(directory).resolve()
            if not args.build_check:
                validate_offline_relocations(packages, args.zip, args.sha256.lower(), machine)
                report["relocations"] = list(map(str, packages))
            for label, package in zip(labels, packages):
                run_cases(package, scratch / label, checks, label, args.timeout, build_check=args.build_check)
    except (OSError, ValueError, BadZipFile) as exc:
        report["error"] = str(exc)
    attempted = {row["id"] for row in checks}
    for label in labels:
        for case in cases:
            test_id = f"{label}.{case}"
            if test_id not in attempted:
                checks.append({"id": test_id, "status": "skip", "reason": "prerequisite failed"})
    report["counts"] = {
        status: sum(row["status"] == status for row in checks) for status in ("pass", "fail", "skip")
    }
    args.report.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(f"Windows runtime {report['mode']}: {report['counts']} ({args.report})")
    return int("error" in report or report["counts"]["pass"] != len(labels) * len(cases))


if __name__ == "__main__":
    sys.exit(main())
