#!/usr/bin/env python3
"""Replay PDF extraction against two read-only relocations of a reviewed ZIP."""

import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
from zipfile import BadZipFile

if sys.flags.isolated and __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent))

from bounded_process import run_bounded
from offline_fixtures import query_hits
from pdf_fixtures import ACCENT, ATTACHMENT, CONTENT, MEMBER, OUTLINE, PROTECTED, TITLE, XMP, generate_pdfs
from pdf_inputs import POPPLER
from pristine_probe import INDEX, MACHINES, QUERY, isolated_profile, require_native_environment
from runtime_probe import validate_offline_relocations
from stage_runtime import INTERPRETER


CASES = (
    "index", "body", "title", "accent", "xmp", "outline", "attachment",
    "protected-absent", "scanned-indexed", "protected-readable", "scanned-empty", "scanned-raster",
)
WINDOWS_CASES = ("encodings", "lxml")


def run_pdf_cases(package, root, checks, label, timeout, *, native=True):
    root.mkdir()
    profile, documents, work, env = isolated_profile(root, package)
    fixtures = generate_pdfs(documents)
    with (profile / "recoll.conf").open("a", encoding="utf-8") as config:
        config.write(
            "idxloglevel = 4\nidxlogfilename = stderr\n"
            "pdfocr = 0\npdfforceocr = 0\npdfattach = 1\npdfoutline = 1\n"
            "pdfextrameta = dc:description|keywords\n"
        )

    def invoke(case, args, validate):
        check = {"id": f"{label}.{case}", "argv": list(map(str, args)), "exit": None}
        try:
            result = run_bounded(check["argv"], cwd=work, env=env, timeout=timeout)
            check.update(
                exit=result.returncode, stdout=result.stdout.decode("utf-8", "replace"),
                stderr=result.stderr.decode("utf-8", "replace"),
            )
            validate(result, check)
        except subprocess.TimeoutExpired as exc:
            check.update(
                error=f"timed out after {timeout} seconds",
                stdout=(exc.stdout or b"").decode("utf-8", "replace"),
                stderr=(exc.stderr or b"").decode("utf-8", "replace"),
            )
        except (OSError, ValueError) as exc:
            check["error"] = str(exc)
        check["status"] = "fail" if "error" in check else "pass"
        checks.append(check)
        return check["status"] == "pass"

    def check_index(result, check):
        if result.returncode not in (0, 1):
            raise ValueError("unexpected indexing exit status")
        log = check["stderr"] + check["stdout"]
        for name in ("protected.pdf", "damaged.pdf"):
            if not re.search(rf"pdftotext failed for [^\r\n]*{re.escape(name)}'? status [1-9]", log):
                raise ValueError(f"expected a distinct PDF extraction failure for {name}")
        if re.search(r"pdftotext failed for [^\r\n]*scanned\.pdf", log):
            raise ValueError("a readable PDF with no text must not report extraction failure")

    def query(case, token, *, name="café document.pdf", member="", absent=False):
        path = (documents / name).as_posix().lstrip("/").casefold()
        expected = [] if absent else [(path, member)]

        def verify(result, check):
            if result.returncode:
                raise ValueError("query failed")
            check["expected_hits"] = expected
            check["result_count"], check["hits"] = query_hits(result.stdout)
            if check["hits"] != expected:
                raise ValueError("unexpected document URL or internal path")

        invoke(
            case, [package / QUERY, "-c", profile, "-E", "-n", "0", "-F", "url ipath", "-N", token], verify,
        )

    if invoke("index", [package / INDEX, "-c", profile], check_index):
        queries = (
            ("body", CONTENT), ("title", f"title:{TITLE}"), ("accent", ACCENT),
            ("xmp", f"keywords:{XMP}"), ("outline", OUTLINE),
        )
        for case, token in queries:
            query(case, token)
        query("attachment", ATTACHMENT, member=MEMBER)
        query("protected-absent", PROTECTED, absent=True)
        query("scanned-indexed", "filename:scanned.pdf", name="scanned.pdf")

    bin_dir = package / POPPLER / "bin"
    text_tool = bin_dir / "pdftotext.exe"
    image_tool = bin_dir / "pdftoppm.exe"
    scan = documents / "scanned.pdf"

    def check_protected(result, _):
        if result.returncode or PROTECTED.encode() not in result.stdout.split():
            raise ValueError("the password-protected test fixture is unreadable with its known password")

    def check_empty(result, _):
        if result.returncode or result.stdout.strip():
            raise ValueError("the scanned page should succeed with empty text and OCR disabled")

    def check_raster(result, _):
        if result.returncode or not (work / "page.pgm").read_bytes().startswith(b"P5\n"):
            raise ValueError("the bundled rasterizer did not produce the scanned page")

    invoke("protected-readable", [
        text_tool, "-upw", "pdf-fixture-password", documents / "protected.pdf", "-",
    ], check_protected)
    invoke("scanned-empty", [text_tool, "-nopgbrk", scan, "-"], check_empty)
    invoke("scanned-raster", [image_tool, "-gray", "-singlefile", "-scale-to", "32", scan, work / "page"],
           check_raster)

    if native:
        def check_encodings(result, _):
            encodings = result.stdout.splitlines()
            if result.returncode or b"Shift-JIS" not in encodings:
                raise ValueError("Poppler did not read the relocated encoding resources")

        def check_lxml(result, _):
            if result.returncode:
                raise ValueError("the packaged Python could not import its lxml extension")

        invoke("encodings", [text_tool, "-listenc"], check_encodings)
        invoke("lxml", [
            package / INTERPRETER / "python.exe", "-IB", "-c",
            "from pathlib import Path; import sys; from lxml import etree; "
            "assert Path(etree.__file__).resolve().is_relative_to(Path(sys.executable).resolve().parent); "
            "assert etree.fromstring(b'<x/>').tag == 'x'",
        ], check_lxml)
    return {name: hashlib.sha256(contents).hexdigest() for name, contents in fixtures.items()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--arch", required=True, choices=MACHINES)
    parser.add_argument("--package", required=True, type=Path, action="append")
    parser.add_argument("--zip", required=True, type=Path)
    parser.add_argument("--sha256", required=True)
    parser.add_argument("--report", required=True, type=Path)
    parser.add_argument("--timeout", type=int, default=60, help="seconds per command")
    args = parser.parse_args()
    packages = [path.absolute() for path in args.package]
    if len(packages) != 2 or not re.fullmatch(r"[a-fA-F0-9]{64}", args.sha256):
        parser.error("replay requires two --package directories and a 64-digit --sha256")
    if args.timeout <= 0:
        parser.error("--timeout must be positive")
    if any(args.report.resolve().is_relative_to(path.resolve()) for path in packages):
        parser.error("--report must be outside the package directories")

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
        with tempfile.TemporaryDirectory(prefix="recoll-pdf-") as directory:
            for slot, package in enumerate(packages, start=1):
                label = f"relocation-{slot}"
                report["fixtures"][label] = run_pdf_cases(
                    package, Path(directory).resolve() / label, checks, label, args.timeout,
                )
    except (OSError, ValueError, BadZipFile, RuntimeError) as exc:
        report["error"] = str(exc)

    attempted = {row["id"] for row in checks}
    for slot in (1, 2):
        for case in (*CASES, *WINDOWS_CASES):
            test_id = f"relocation-{slot}.{case}"
            if test_id not in attempted:
                checks.append({"id": test_id, "status": "skip", "reason": "prerequisite failed"})
    report["counts"] = {
        status: sum(row["status"] == status for row in checks) for status in ("pass", "fail", "skip")
    }
    args.report.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(f"Windows PDF replay: {report['counts']} ({args.report})")
    return int("error" in report or report["counts"]["pass"] != 2 * (len(CASES) + len(WINDOWS_CASES)))


if __name__ == "__main__":
    sys.exit(main())
