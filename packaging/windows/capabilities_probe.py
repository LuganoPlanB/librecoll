#!/usr/bin/env python3
"""Replay the SDK capability command on protected Windows package variants."""

import argparse
import ctypes
from datetime import datetime, timezone
import hashlib
from itertools import combinations
import json
from pathlib import Path
import subprocess
import sys
import tempfile
from zipfile import BadZipFile, ZipFile

if sys.flags.isolated and __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent))

from bounded_process import run_bounded
from ocr_probe import verify_overlay as verify_ocr
from pristine_probe import MACHINES, isolated_profile, require_native_environment, validate_package, windows_write_access
from recoll_capabilities import CAPABILITY_DIR, SHA256
from runtime_probe import verify_archive, verify_relocation_paths
from specialist_pack import ROOTS
from specialist_probe import merge_inventories, verify_overlay


CORRUPTED = (ROOTS["djvu"] / "bin/djvutxt.exe").as_posix()
VARIANTS = ("relocation-1", "relocation-2", "core-only", "corrupt", "mixed", "disabled", "custom")
OCR_ROWS = {"jpeg.ocr", "png.ocr", "pdf.ocr"}
DISABLED_ROWS = OCR_ROWS | {"chm", "rtf", "odt", "gzip"}
MISSING_PROFILE = {
    "djvu": ("djvutxt", ["image/vnd.djvu"]),
    "rtf": ("unrtf", ["application/rtf", "text/rtf"]),
    "odt": ("writer", ["application/vnd.oasis.opendocument.text", "application/vnd.sun.xml.writer"]),
    "gzip": ("gzip", ["application/gzip", "application/x-gzip"]),
}


def with_corruption(inventory, archive):
    with ZipFile(archive) as source:
        altered = source.read(CORRUPTED) + b"!"
    return {"files": [
        {**row, "size": len(altered), "sha256": hashlib.sha256(altered).hexdigest()}
        if row["path"] == CORRUPTED else row for row in inventory["files"]
    ], "directories": inventory["directories"]}


def assert_report(report, catalog, variant):
    packs = {row["id"]: row for row in report["packs"]}
    formats = {row["id"]: row for row in report["formats"]}
    if report["schema"] != 1 or report["architecture"] != catalog["architecture"] or report["diagnostics"]:
        raise ValueError("unexpected capability identity or global diagnostic")
    if formats.keys() != catalog["formats"].keys() or packs.keys() != catalog["packs"].keys():
        raise ValueError("capability report did not cover its catalog")
    if not {"text", "pdf", "7z", "chm", "djvu", "wordperfect", *OCR_ROWS}.issubset(formats):
        raise ValueError("core or optional reader is missing from capability output")
    for name, spec in catalog["formats"].items():
        row = formats[name]
        if spec["pack"] == "external" or variant == "core-only" and packs[spec["pack"]]["delivery"] == "overlay":
            expected = "unavailable"
        elif variant == "corrupt" and spec["pack"] == "djvu" or variant == "mixed" and spec["pack"] == "chm":
            expected = "failed"
        elif variant == "disabled" and name in DISABLED_ROWS:
            expected = "disabled"
        elif variant == "custom" and name == "xz":
            expected = "unavailable"
        else:
            expected = "working"
        if row["state"] != expected:
            raise ValueError(f"{name} reported {row['state']}; expected {expected}")
        if expected == "working" and (
            not row["enabled"] or not row["runtime_present"] or row["probe"]["status"] != "passed"
            or row["probe"]["passed"] != len(spec["queries"]) or not spec["queries"]
        ):
            raise ValueError(f"{name} lacks proven content query results")
        if expected == "disabled" and (row["enabled"] or not row["runtime_present"]):
            raise ValueError(f"{name} did not distinguish a disabled reader from a missing reader")
        if expected == "unavailable" and row["runtime_present"] and not (variant == "custom" and name == "xz"):
            raise ValueError(f"{name} reported an unavailable reader as present")
        if expected != "working" and row["probe"]["status"] != "not_run":
            raise ValueError(f"unexpected runtime probe of {name} in {expected} state")

    if variant in ("corrupt", "mixed"):
        name, code = ("djvu", "hash_mismatch") if variant == "corrupt" else ("chm", "architecture_mismatch")
        if packs[name]["state"] != "failed" or not any(note["code"] == code for note in formats[name]["diagnostics"]):
            raise ValueError(f"missing {code} for the installed {name} pack")
    if variant == "disabled":
        for name, (helper, mimes) in MISSING_PROFILE.items():
            expected = [{"helper": helper, "mime_types": mimes}]
            if formats[name]["reported_missing"] != expected or formats[name]["probe"]["missing"]:
                raise ValueError(f"historical and fresh {name} missing-helper diagnostics were not reconciled")
        if formats["tar.gzip"]["reported_missing"]:
            raise ValueError("standalone gzip diagnostic was applied to the internal TAR reader")
    if variant == "custom":
        xz = formats["xz"]
        if not xz["runtime_present"] or not any(note["code"] == "custom_profile_dispatch" for note in xz["diagnostics"]):
            raise ValueError("custom uncompressor was not identified separately from a missing runtime")


def configure_profile(profile, variant):
    disabled = variant == "disabled"
    with (profile / "recoll.conf").open("a", encoding="utf-8") as config:
        config.write(f"imgocr = {int(not disabled)}\npdfocr = {int(not disabled)}\ntesseractlang = eng\n")
    if disabled:
        (profile / "mimeconf").write_text(
            "application/x-gzip =\n[index]\napplication/x-chm =\ntext/rtf =\n"
            "application/vnd.sun.xml.writer =\napplication/x-xz =\n", encoding="utf-8",
        )
        (profile / "cache/missing").write_text("".join(
            f"{helper} ({' '.join(mimes)})\n" for helper, mimes in MISSING_PROFILE.values()
        ), encoding="utf-8")
    elif variant == "custom":
        (profile / "mimeconf").write_text(
            "application/x-xz = uncompress external-xz %f %t\napplication/gzip =\n"
            "[index]\napplication/rtf =\napplication/vnd.oasis.opendocument.text =\n", encoding="utf-8",
        )


def run_capabilities(package, root, catalog, variant, timeout):
    root.mkdir()
    profile, _, work, env = isolated_profile(root, package)
    configure_profile(profile, variant)
    before = {path: path.read_bytes() for path in profile.rglob("*") if path.is_file()}
    argv = [package / "Share/filters/python/python.exe", "-IB", package / CAPABILITY_DIR / "recoll_capabilities.py",
            "--profile", profile]
    check = {"id": variant, "argv": list(map(str, argv)), "exit": None}
    payload = None
    try:
        result = run_bounded(check["argv"], cwd=work, env=env, timeout=timeout)
        check.update(exit=result.returncode, stderr=result.stderr.decode("utf-8", "replace"))
        if result.returncode or result.stderr:
            raise ValueError("capability command returned an error")
        report = json.loads(result.stdout)
        check["report"] = report
        assert_report(report, catalog, variant)
        canonical = json.dumps(report, ensure_ascii=True, sort_keys=True, separators=(",", ":")).encode("ascii")
        if result.stdout.rstrip(b"\r\n") != canonical:
            raise ValueError("stdout is not canonical capability JSON")
        if before != {path: path.read_bytes() for path in profile.rglob("*") if path.is_file()}:
            raise ValueError("capability command changed the supplied profile")
        payload = canonical
    except (OSError, ValueError, TypeError, KeyError, subprocess.TimeoutExpired) as exc:
        check["error"] = str(exc)
    check["status"] = "fail" if "error" in check else "pass"
    return check, payload


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--arch", required=True, choices=MACHINES)
    parser.add_argument("--zip", required=True, type=Path)
    parser.add_argument("--sha256", required=True)
    parser.add_argument("--package", required=True, action="append", type=Path)
    for variant in ("core-only", "corrupt", "mixed"):
        parser.add_argument(f"--{variant}", required=True, type=Path)
    parser.add_argument("--overlay", required=True, action="append", nargs=3, metavar=("PACK", "ZIP", "SHA256"))
    parser.add_argument("--foreign-chm", required=True, nargs=2, metavar=("ZIP", "SHA256"))
    parser.add_argument("--report", required=True, type=Path)
    parser.add_argument("--timeout", type=int, default=180)
    args = parser.parse_args()
    overlays = {name: (Path(path).absolute(), digest.lower()) for name, path, digest in args.overlay}
    foreign_zip, foreign_digest = Path(args.foreign_chm[0]).absolute(), args.foreign_chm[1].lower()
    packages = [path.absolute() for path in (*args.package, args.core_only, args.corrupt, args.mixed)]
    if len(args.package) != 2 or len(args.overlay) != 4 or overlays.keys() != ROOTS.keys() | {"ocr"}:
        parser.error("provide two full packages and the four local overlays")
    if not all(SHA256.fullmatch(digest) for digest in (args.sha256.lower(), foreign_digest, *(d for _, d in overlays.values()))):
        parser.error("each archive requires its reviewed SHA-256")
    if args.timeout <= 0 or any(args.report.resolve().is_relative_to(path.resolve()) for path in packages):
        parser.error("provide a positive timeout and a report outside the packages")

    checks = []
    report = {"schema": 1, "arch": args.arch, "observed_at": datetime.now(timezone.utc).isoformat(),
              "core_sha256": args.sha256.lower(), "overlay_sha256": {name: digest for name, (_, digest) in overlays.items()},
              "foreign_chm_sha256": foreign_digest, "packages": list(map(str, packages)), "checks": checks}
    try:
        machine = MACHINES[args.arch]
        require_native_environment(machine)
        if ctypes.WinDLL("shell32").IsUserAnAdmin():
            raise ValueError("offline replay requires an unelevated account")
        for pair in combinations(packages, 2):
            verify_relocation_paths(pair)
        core = verify_archive(args.zip, report["core_sha256"], machine)
        with ZipFile(args.zip) as zipfile:
            catalog = json.loads(zipfile.read((CAPABILITY_DIR / "catalog.json").as_posix()))
        local = {name: verify_overlay(path, digest, name, args.arch) if name != "ocr" else verify_ocr(path, digest, machine)
                 for name, (path, digest) in overlays.items()}
        other, = MACHINES.keys() - {args.arch}
        foreign = verify_overlay(foreign_zip, foreign_digest, "chm", other)
        full = merge_inventories(core, local.values())
        mixed = merge_inventories(core, (local | {"chm": foreign}).values())
        corrupt = with_corruption(full, overlays["djvu"][0])
        access = windows_write_access()
        for package, variant in zip(packages, (full, full, core, corrupt, mixed), strict=True):
            validate_package(package, variant, access)
        results = {}
        with tempfile.TemporaryDirectory(prefix="recoll-capability-replay-") as temporary:
            for label, package in zip(VARIANTS, (*packages, packages[0], packages[0]), strict=True):
                check, results[label] = run_capabilities(package, Path(temporary) / label, catalog, label, args.timeout)
                checks.append(check)
        equal = results["relocation-1"] is not None and results["relocation-1"] == results["relocation-2"]
        checks.append({"id": "stable-relocation-json", "status": "pass" if equal else "fail"})
    except (OSError, ValueError, KeyError, TypeError, BadZipFile) as exc:
        report["error"] = str(exc)
    attempted = {row["id"] for row in checks}
    for case in (*VARIANTS, "stable-relocation-json"):
        if case not in attempted:
            checks.append({"id": case, "status": "skip", "reason": "prerequisite failed"})
    report["counts"] = {status: sum(row["status"] == status for row in checks) for status in ("pass", "fail", "skip")}
    args.report.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return int("error" in report or report["counts"]["pass"] != len(VARIANTS) + 1)


if __name__ == "__main__":
    sys.exit(main())
