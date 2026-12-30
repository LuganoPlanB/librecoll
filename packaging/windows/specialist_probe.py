#!/usr/bin/env python3
"""Replay specialist documents and missing readers using protected Windows bundles."""

import argparse
import base64
import ctypes
from datetime import datetime, timezone
import hashlib
from itertools import combinations
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
from zipfile import BadZipFile, ZipFile

if sys.flags.isolated and __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent))

from bounded_process import run_bounded
from offline_fixtures import query_hits
from pristine_probe import (
    INDEX, MACHINES, QUERY, archive_members, isolated_profile, pe_machine,
    require_native_environment, validate_package, windows_write_access,
)
from runtime_probe import verify_archive, verify_relocation_paths
from specialist_fixtures import (
    CHM, CHM_LIMIT_TOKEN, DJVU, DJVU_LIMIT_TOKEN, DJVU_LIMITS, DJVU_PAGE, DJVU_TITLE, FIXTURES,
    MAIL, TEXT, WPD, chm_document, chm_limit_document, generate_specialist_documents,
)
from specialist_pack import CHM_MODULE, COMMANDS, ROOTS, manifest_path


DIGEST = re.compile(r"[0-9a-f]{64}")
MISSING = {
    "chm": ("python3:chm", "application/x-chm"),
    "djvu": ("djvutxt", "image/vnd.djvu"),
    "wordperfect": ("wpd/wpd2html", "application/vnd.wordperfect"),
}
QUERIES = {fixture.token: fixture.id for fixture in (CHM, DJVU, DJVU_TITLE, WPD, MAIL, TEXT)}
CASE_IDS = ("index", "missing-helpers", *QUERIES.values())
CORE_CASE_IDS = (*CASE_IDS, "broken-helper")
CHM_LIMIT_CASES = {
    "system": ("filtermaxexpandedkbs = 1", "CHM object exceeds expanded-byte limit"),
    "topics": ("filtermaxexpandedkbs = 1", "CHM object exceeds expanded-byte limit"),
    "home": ("filtermaxexpandedkbs = 1", "CHM object exceeds expanded-byte limit"),
    "linked": ("filtermaxexpandedkbs = 1", "CHM object exceeds expanded-byte limit"),
    "shared": ("filtermaxexpandedkbs = 1", "CHM object exceeds expanded-byte limit"),
    "topic-entries": ("filtermaxentries = 1", "CHM entry limit exceeded"),
    "link-entries": ("filtermaxentries = 1", "CHM entry limit exceeded"),
    "concat": ("filtermaxexpandedkbs = 8\nmembermaxkbs = 1\nchmcatenate = 1",
               "CHM concatenated HTML exceeds expanded-byte limit"),
}
LIMIT_CASE_IDS = tuple(
    f"{reader}-{case}.{check}"
    for reader, cases in (("chm", CHM_LIMIT_CASES), ("djvu", DJVU_LIMITS))
    for case in cases for check in ("index", "denied", "recovery")
)


def required_files(pack):
    base = ROOTS[pack]
    if pack == "chm":
        return {base / CHM_MODULE, *(base / "recollchm" / name for name in ("chm.py", "chmlib.py", "__init__.py"))}
    binary_dir = base / "bin" if pack == "djvu" else base
    return {binary_dir / name for name in COMMANDS[pack]}


def verify_overlay(path, expected_digest, pack, arch):
    machine = MACHINES[arch]
    manifest_name = manifest_path(pack).as_posix()
    with path.open("rb") as stream:
        if hashlib.file_digest(stream, "sha256").hexdigest() != expected_digest:
            raise ValueError(f"{path.name}: specialist overlay ZIP SHA-256 mismatch")
        stream.seek(0)
        with ZipFile(stream) as archive:
            members = list(archive_members(archive))
            if manifest_name not in {member.filename for member in members}:
                raise ValueError(f"{path.name}: specialist overlay manifest missing")
            manifest = json.loads(archive.read(manifest_name))
            if (manifest["schema"], manifest["pack"], manifest["architecture"], manifest["machine"]) != (
                1, pack, arch, f"0x{machine:04x}",
            ):
                raise ValueError(f"{path.name}: wrong specialist pack schema, reader, or architecture")
            pe = manifest["pe"]
            pins = manifest["resources"] | {key: item["sha256"] for key, item in pe.items()}
            if len(pins) != len(pe) + len(manifest["resources"]) or manifest_name in pins:
                raise ValueError(f"{path.name}: conflicting specialist manifest entries")
            files, directories = [], set()
            for member in members:
                name = Path(member.filename)
                if not name.is_relative_to(ROOTS[pack]) or member.is_dir():
                    raise ValueError(f"unexpected specialist overlay member {member.filename}")
                directories.update(parent.as_posix() for parent in name.parents if parent.parts)
                with archive.open(member) as content:
                    digest = hashlib.file_digest(content, "sha256").hexdigest()
                if member.filename != manifest_name and pins.pop(member.filename, None) != digest:
                    raise ValueError(f"specialist manifest mismatch for {member.filename}")
                native = name.suffix.casefold() in {".dll", ".exe", ".pyd"}
                if native != (member.filename in pe):
                    raise ValueError(f"inconsistent PE inventory for {member.filename}")
                if native:
                    with archive.open(member) as content:
                        if pe_machine(content) != machine:
                            raise ValueError(f"unexpected PE machine for {member.filename}")
                files.append({"path": member.filename, "size": member.file_size, "sha256": digest})
    if pins or not required_files(pack).issubset(Path(row["path"]) for row in files):
        raise ValueError(f"{path.name}: incomplete specialist overlay")
    return {"files": files, "directories": directories}


def merge_inventories(core, overlays):
    files = list(core["files"])
    directories = set(core["directories"])
    names = {row["path"].casefold() for row in files}
    for overlay in overlays:
        extra_files = {row["path"].casefold() for row in overlay["files"]}
        extra_dirs = {name.casefold() for name in overlay["directories"]}
        if names & (extra_files | extra_dirs) or {name.casefold() for name in directories} & extra_files:
            raise ValueError("specialist overlays and core must have disjoint file paths")
        files.extend(overlay["files"])
        directories.update(overlay["directories"])
        names.update(extra_files)
    return {"files": files, "directories": directories}


def run_specialist(package, root, checks, label, timeout, *, enabled):
    root.mkdir()
    profile, documents, work, env = isolated_profile(root, package)
    generate_specialist_documents(documents)

    def invoke(case, argv, expected=None):
        check = {"id": f"{label}.{case}", "argv": list(map(str, argv)), "exit": None}
        try:
            result = run_bounded(check["argv"], cwd=work, env=env, timeout=timeout)
            check.update(exit=result.returncode, stdout=result.stdout.decode("utf-8", "replace"),
                         stderr=result.stderr.decode("utf-8", "replace"))
            if result.returncode:
                raise ValueError(f"{case} returned {result.returncode}")
            if expected is not None:
                count, hits = query_hits(result.stdout)
                check.update(count=count, hits=hits, expected=expected)
                if count != len(expected) or sorted(hits) != sorted(expected):
                    raise ValueError("unexpected specialist document URL or internal path")
        except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
            check["error"] = str(exc)
        check["status"] = "fail" if "error" in check else "pass"
        checks.append(check)
        return check["status"] == "pass"

    if invoke("index", [package / INDEX, "-c", profile]):
        expected = set() if enabled else set(MISSING.values())
        missing_case = {"id": f"{label}.missing-helpers", "expected": sorted(expected)}
        try:
            missing = (profile / "cache/missing").read_text(encoding="utf-8").splitlines()
            missing_case["report"] = missing
            observed = {
                (helper, mime) for helper, mime in MISSING.values()
                if any(line.startswith(helper + " (") and mime in line.split(" (", 1)[1][:-1].split() for line in missing)
            }
            if observed != expected:
                raise ValueError("unexpected specialist missing-helper diagnostics")
        except (OSError, ValueError) as exc:
            missing_case["error"] = str(exc)
        missing_case["status"] = "fail" if "error" in missing_case else "pass"
        checks.append(missing_case)

        specialist_tokens = {CHM.token, DJVU.token, WPD.token, DJVU_TITLE.token}
        for token, case in QUERIES.items():
            expected_hits = [
                ((documents / row.filename).as_posix().lstrip("/").casefold(), row.member)
                for row in FIXTURES if row.token == token and (enabled or token not in specialist_tokens)
            ]
            invoke(case, [package / QUERY, "-c", profile, "-E", "-n", "0", "-F", "url ipath", "-N", token], expected_hits)

    return {path.name: hashlib.sha256(path.read_bytes()).hexdigest() for path in sorted(documents.iterdir())}


def run_broken_helper(package, root, checks, timeout):
    root.mkdir()
    profile, documents, work, env = isolated_profile(root, package)
    generate_specialist_documents(documents)
    helpers = root / "München helpers"
    invalid = helpers / "wpd/wpd2html.exe"
    invalid.parent.mkdir(parents=True)
    invalid.write_bytes(b"intentional invalid WordPerfect executable\n")
    env["PATH"] = str(helpers) + os.pathsep + env["PATH"]
    with (profile / "recoll.conf").open("a", encoding="utf-8") as file:
        file.write("idxloglevel = 4\nidxlogfilename = stderr\n")
    row = {"id": "core-only.broken-helper", "argv": list(map(str, [
        package / INDEX, "-c", profile, "-i", documents / WPD.filename,
    ])), "exit": None}
    try:
        result = run_bounded(row["argv"], cwd=work, env=env, timeout=timeout)
        row.update(exit=result.returncode, stdout=result.stdout.decode("utf-8", "replace"),
                   stderr=result.stderr.decode("utf-8", "replace"))
        report = profile / "cache/missing"
        row["missing_report"] = report.read_text(encoding="utf-8").splitlines() if report.exists() else []
        if (result.returncode not in (0, 1) or "RECFILTERROR WORKER external filter failed" not in row["stderr"]
                or not re.search(r"CreateProcess : err: (?:193|216)\s*$", row["stderr"], re.MULTILINE)
                or any(line.startswith("wpd/wpd2html (") for line in row["missing_report"])):
            raise ValueError("a malformed executable on the Unicode PATH did not produce the expected worker error")
    except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
        row["error"] = str(exc)
    row["status"] = "fail" if "error" in row else "pass"
    checks.append(row)


def run_specialist_limits(package, root, checks, label, timeout):
    root.mkdir()
    hashes = {}
    cases = (
        *((f"chm-{case}", CHM, CHM_LIMIT_TOKEN, chm_limit_document(case), chm_document(), config, diagnostic)
          for case, (config, diagnostic) in CHM_LIMIT_CASES.items()),
        *((f"djvu-{case}", DJVU, DJVU_LIMIT_TOKEN, base64.b64decode(archive), DJVU_PAGE,
           "filtermaxexpandedkbs = 1", "DjVu HTML exceeds expanded-byte limit" if case == "escaped"
           else "converter output exceeds expanded-byte limit") for case, archive in DJVU_LIMITS.items()),
    )
    for case, fixture, denied, bad_payload, good_payload, config, diagnostic in cases:
        scenario = root / case
        scenario.mkdir()
        profile, documents, work, env = isolated_profile(scenario, package)
        bad = documents / ("01-declined" + Path(fixture.filename).suffix)
        good = documents / ("02-healthy" + Path(fixture.filename).suffix)
        bad.write_bytes(bad_payload)
        good.write_bytes(good_payload)
        hashes[case] = {"denied": hashlib.sha256(bad_payload).hexdigest(),
                        "recovery": hashlib.sha256(good_payload).hexdigest()}
        with (profile / "recoll.conf").open("a", encoding="utf-8") as file:
            file.write(f"idxloglevel = 4\nidxlogfilename = stderr\n{config}\n")

        def verify_index(result):
            message = (result.stdout + result.stderr).decode("utf-8", "replace")
            if result.returncode not in (0, 1) or not any(
                bad.name in line and diagnostic in line and "RECFILTERROR EXTRACT" in line
                for line in message.splitlines()
            ):
                raise ValueError(f"missing document error for {case}: {diagnostic}")

        def run(test, argv, verify):
            row = {"id": f"{label}.{case}.{test}", "argv": list(map(str, argv)), "exit": None}
            try:
                result = run_bounded(row["argv"], cwd=work, env=env, timeout=timeout)
                row.update(exit=result.returncode, stdout=result.stdout.decode("utf-8", "replace"),
                           stderr=result.stderr.decode("utf-8", "replace"))
                verify(result)
            except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
                row["error"] = str(exc)
            row["status"] = "fail" if "error" in row else "pass"
            checks.append(row)

        run("index", [package / INDEX, "-c", profile, "-i", bad, good], verify_index)
        member = "" if case == "chm-concat" else fixture.member
        healthy = [(good.as_posix().lstrip("/").casefold(), member)]
        for test, token, expected in (("denied", denied, []), ("recovery", fixture.token, healthy)):
            def verify_query(result):
                if result.returncode or query_hits(result.stdout) != (len(expected), expected):
                    raise ValueError(f"unexpected {test} query result for {case}")

            run(test, [package / QUERY, "-c", profile, "-E", "-n", "0", "-F", "url ipath", "-N", token], verify_query)
    return hashes


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--arch", required=True, choices=MACHINES)
    parser.add_argument("--package", required=True, action="append", type=Path)
    parser.add_argument("--core-only", required=True, type=Path)
    parser.add_argument("--zip", required=True, type=Path)
    parser.add_argument("--sha256", required=True)
    parser.add_argument("--overlay", required=True, nargs=3, action="append", metavar=("PACK", "ZIP", "SHA256"))
    parser.add_argument("--report", required=True, type=Path)
    parser.add_argument("--timeout", type=int, default=60)
    args = parser.parse_args()
    packages = [path.absolute() for path in (*args.package, args.core_only)]
    overlays = {pack: (Path(path).absolute(), digest.lower()) for pack, path, digest in args.overlay}
    if len(args.package) != 2 or len(args.overlay) != len(ROOTS) or overlays.keys() != ROOTS.keys():
        parser.error("provide two --package directories and one overlay ZIP per specialist reader")
    if not all(DIGEST.fullmatch(digest) for digest in (args.sha256.lower(), *(d for _, d in overlays.values()))):
        parser.error("provide a 64-digit SHA-256 for the core ZIP and every overlay")
    if args.timeout <= 0 or any(args.report.resolve().is_relative_to(path.resolve()) for path in packages):
        parser.error("provide a positive timeout and a report outside the packages")

    checks = []
    report = {
        "schema": 1, "arch": args.arch, "observed_at": datetime.now(timezone.utc).isoformat(),
        "core": {"path": str(args.zip.absolute()), "sha256": args.sha256.lower()},
        "overlays": {pack: {"path": str(path), "sha256": digest} for pack, (path, digest) in overlays.items()},
        "packages": list(map(str, packages)), "fixtures": {}, "limit_fixtures": {}, "checks": checks,
    }
    labels = ("relocation-1", "relocation-2", "core-only")
    try:
        machine = MACHINES[args.arch]
        require_native_environment(machine)
        for pair in combinations(packages, 2):
            verify_relocation_paths(pair)
        if ctypes.WinDLL("shell32").IsUserAnAdmin():
            raise ValueError("offline replay requires an unelevated account")
        core = verify_archive(args.zip, args.sha256.lower(), machine)
        combined = merge_inventories(core, (
            verify_overlay(path, digest, pack, args.arch) for pack, (path, digest) in overlays.items()
        ))
        access = windows_write_access()
        with tempfile.TemporaryDirectory(prefix="recoll-specialist-") as temporary:
            for label, package in zip(labels, packages, strict=True):
                enabled = label != "core-only"
                validate_package(package, combined if enabled else core, access)
                report["fixtures"][label] = run_specialist(
                    package, Path(temporary) / label, checks, label, args.timeout, enabled=enabled,
                )
                if enabled:
                    report["limit_fixtures"][label] = run_specialist_limits(
                        package, Path(temporary) / f"{label}-limits", checks, label, args.timeout,
                    )
                else:
                    run_broken_helper(package, Path(temporary) / "broken-helper", checks, args.timeout)
    except (OSError, ValueError, TypeError, KeyError, BadZipFile) as exc:
        report["error"] = str(exc)
    attempted = {row["id"] for row in checks}
    for label in labels:
        for case in CORE_CASE_IDS if label == "core-only" else (*CASE_IDS, *LIMIT_CASE_IDS):
            test_id = f"{label}.{case}"
            if test_id not in attempted:
                checks.append({"id": test_id, "status": "skip", "reason": "prerequisite failed"})
    report["counts"] = {status: sum(row["status"] == status for row in checks) for status in ("pass", "fail", "skip")}
    args.report.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    expected_checks = len(CORE_CASE_IDS) + len(args.package) * (len(CASE_IDS) + len(LIMIT_CASE_IDS))
    return int("error" in report or report["counts"]["pass"] != expected_checks)


if __name__ == "__main__":
    sys.exit(main())
