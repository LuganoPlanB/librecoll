#!/usr/bin/env python3
"""Replay the bundled document handlers against two immutable Windows relocations."""

import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
from zipfile import BadZipFile

if sys.flags.isolated and __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent))

from bounded_process import run_bounded
from document_fixtures import DOC, DOCUMENTS, DOCX, EPUB, RTF, TEXT, generate_documents
from document_inputs import DOCUMENT_TOOLS
from offline_fixtures import query_hits
from pristine_probe import INDEX, MACHINES, QUERY, isolated_profile, require_native_environment
from runtime_probe import validate_offline_relocations


MISSING_STYLESHEET = "recoll-fixture-absent-style.xsl"
DOCX_MIME = "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
CASE_IDS = (
    "defaults.index", *(f"defaults.{entry.id}" for entry in DOCUMENTS),
    "explicit.index", *(f"explicit.{entry.id}" for entry in EPUB),
    "missing.index", "missing.text", "missing.docx",
    "missing-maps.index", "missing-maps.text", "missing-maps.doc", "missing-maps.rtf",
)
MISSING_MAPS = (("antiword", "UTF-8.txt"), ("unrtf", "SYMBOL.charmap"))
MISSING_MAP_FILES = tuple((DOCUMENT_TOOLS / "share" / tool / filename).as_posix()
                          for tool, filename in MISSING_MAPS)


def run_documents(package, root, checks, label, timeout, *, missing_maps_package):
    root.mkdir()

    def scenario(name):
        directory = root / name
        directory.mkdir()
        return isolated_profile(directory, package)

    def invoke(case, args, work, env, validate):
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

    def index(mode, profile, work, env, *, active_package=package):
        def validate(result, check):
            if mode == "missing":
                output = check["stderr"] + check["stdout"]
                if result.returncode not in (0, 1) or not re.search(
                    rf"MimeHandlerXslt: file_scan error for: [^\r\n]*{re.escape(MISSING_STYLESHEET)}",
                    output,
                ):
                    raise ValueError("expected the missing stylesheet diagnostic from the XSLT handler")
            elif mode == "missing-maps":
                output = check["stderr"] + check["stdout"]
                if result.returncode not in (0, 1):
                    raise ValueError("unexpected indexing exit for missing document maps")
                for tool, filename in MISSING_MAPS:
                    if not re.search(
                        rf"RECFILTERROR HELPERNOTFOUND {tool}: [^\r\n]*{re.escape(filename)}", output,
                    ):
                        raise ValueError(f"expected a missing {tool} map diagnostic naming {filename}")
            elif result.returncode:
                raise ValueError("indexing failed")

        return invoke(f"{mode}.index", [active_package / INDEX, "-c", profile], work, env, validate)

    def query(mode, profile, documents, work, env, fixture, *, member=None, missing=False, active_package=package):
        path = (documents / fixture.filename).as_posix().lstrip("/").casefold()
        expected = [] if missing else [(path, fixture.member if member is None else member)]

        def validate(result, check):
            check["expected_hits"] = expected
            if result.returncode:
                raise ValueError("query failed")
            check["result_count"], check["hits"] = query_hits(result.stdout)
            if check["hits"] != expected:
                raise ValueError("unexpected document URL or internal path")

        invoke(
            f"{mode}.{fixture.id}",
            [active_package / QUERY, "-c", profile, "-E", "-n", "0", "-F", "url ipath", "-N", fixture.token],
            work, env, validate,
        )

    profile, documents, work, env = scenario("defaults")
    generate_documents(documents)
    hashes = {}
    for entry in DOCUMENTS:
        if entry.filename not in hashes:
            with (documents / entry.filename).open("rb") as stream:
                hashes[entry.filename] = hashlib.file_digest(stream, "sha256").hexdigest()
    if index("defaults", profile, work, env):
        for entry in DOCUMENTS:
            query("defaults", profile, documents, work, env, entry)

    explicit_profile, explicit_docs, work, env = scenario("explicit")
    with (explicit_profile / "recoll.conf").open("a", encoding="utf-8") as config:
        config.write("epubcatenate = 1\n")
    shutil.copyfile(documents / EPUB[0].filename, explicit_docs / EPUB[0].filename)
    if index("explicit", explicit_profile, work, env):
        for entry in EPUB:
            query("explicit", explicit_profile, explicit_docs, work, env, entry, member="")

    missing_profile, missing_docs, work, env = scenario("missing")
    for entry in (TEXT, DOCX):
        shutil.copyfile(documents / entry.filename, missing_docs / entry.filename)
    (missing_profile / "mimeconf").write_text(
        f"[index]\n{DOCX_MIME} = internal xsltproc body word/document.xml {MISSING_STYLESHEET}\n",
        encoding="ascii",
    )
    with (missing_profile / "recoll.conf").open("a", encoding="utf-8") as config:
        config.write("idxloglevel = 4\nidxlogfilename = stderr\n")
    if index("missing", missing_profile, work, env):
        query("missing", missing_profile, missing_docs, work, env, TEXT)
        query("missing", missing_profile, missing_docs, work, env, DOCX, missing=True)

    map_root = root / "missing-maps"
    map_root.mkdir()
    profile, map_docs, work, env = isolated_profile(map_root, missing_maps_package)
    for fixture in (TEXT, DOC, RTF):
        shutil.copyfile(documents / fixture.filename, map_docs / fixture.filename)
    with (profile / "recoll.conf").open("a", encoding="utf-8") as config:
        config.write("idxloglevel = 4\nidxlogfilename = stderr\n")
    if index("missing-maps", profile, work, env, active_package=missing_maps_package):
        for fixture in (TEXT, DOC, RTF):
            query(
                "missing-maps", profile, map_docs, work, env, fixture,
                missing=fixture != TEXT, active_package=missing_maps_package,
            )
    return hashes


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--arch", required=True, choices=MACHINES)
    parser.add_argument("--package", required=True, type=Path, action="append")
    parser.add_argument("--missing-maps", required=True, type=Path,
                        help="independently provisioned read-only package without the two fixture maps")
    parser.add_argument("--zip", required=True, type=Path)
    parser.add_argument("--sha256", required=True)
    parser.add_argument("--report", required=True, type=Path)
    parser.add_argument("--timeout", type=int, default=60, help="seconds per Recoll command")
    args = parser.parse_args()
    packages = [path.absolute() for path in args.package]
    missing_maps = args.missing_maps.absolute()

    if len(packages) != 2 or not re.fullmatch(r"[a-fA-F0-9]{64}", args.sha256):
        parser.error("replay requires two --package directories and a 64-digit --sha256")
    if args.timeout <= 0:
        parser.error("--timeout must be positive")
    if any(args.report.resolve().is_relative_to(path.resolve()) for path in (*packages, missing_maps)):
        parser.error("--report must be outside the package directories")

    checks = []
    report = {
        "schema": 1, "arch": args.arch, "zip": str(args.zip.resolve()), "zip_sha256": args.sha256.lower(),
        "observed_at": datetime.now(timezone.utc).isoformat(), "packages": list(map(str, packages)),
        "missing_maps": str(missing_maps), "fixtures": {}, "checks": checks,
    }
    try:
        machine = MACHINES[args.arch]
        require_native_environment(machine)
        validate_offline_relocations(
            packages, args.zip, report["zip_sha256"], machine, negative_controls=[(missing_maps, MISSING_MAP_FILES)],
        )
        with tempfile.TemporaryDirectory(prefix="recoll-documents-") as directory:
            for slot, package in enumerate(packages, start=1):
                label = f"relocation-{slot}"
                report["fixtures"][label] = run_documents(
                    package, Path(directory).resolve() / label, checks, label, args.timeout,
                    missing_maps_package=missing_maps,
                )
    except (OSError, ValueError, BadZipFile, RuntimeError) as exc:
        report["error"] = str(exc)

    attempted = {row["id"] for row in checks}
    for slot in (1, 2):
        for case in CASE_IDS:
            test_id = f"relocation-{slot}.{case}"
            if test_id not in attempted:
                checks.append({"id": test_id, "status": "skip", "reason": "prerequisite failed"})
    report["counts"] = {
        status: sum(row["status"] == status for row in checks) for status in ("pass", "fail", "skip")
    }
    args.report.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(f"Windows document replay: {report['counts']} ({args.report})")
    return int("error" in report or report["counts"]["pass"] != 2 * len(CASE_IDS))


if __name__ == "__main__":
    sys.exit(main())
