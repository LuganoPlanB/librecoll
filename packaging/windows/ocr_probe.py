#!/usr/bin/env python3
"""Replay OCR and cache isolation against verified Windows core and overlay ZIPs."""

import argparse
import base64
import ctypes
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import stat
import struct
import subprocess
import sys
import tempfile
from zipfile import BadZipFile, ZipFile
import zlib

if sys.flags.isolated and __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent))

from bounded_process import run_bounded
from ocr_pack import LANGUAGES, MANIFEST, PACK, PROGRAM
from offline_fixtures import query_hits
from pdf_fixtures import FONT, pdf, stream
from pristine_probe import (
    INDEX, MACHINES, QUERY, archive_members, checked_stat, isolated_profile, pe_machine,
    require_native_environment, validate_package, windows_write_access,
)
from runtime_probe import validate_negative_relocation, verify_archive, verify_relocation_paths


CASES = {
    "image": ("image balayé.png", "Velvet Harbor"),
    "scanned": ("scanned balayé.pdf", "Orange Summit"),
    "mixed.scan": ("mixed balayé.pdf", "Copper Forest"),
    "mixed.text": ("mixed balayé.pdf", "Silver Meadow"),
    "digital": ("digital balayé.pdf", "Marble River"),
}
SCAN_CASES = {"image", "scanned", "mixed.scan"}
VARIANT = {"enabled": "eng", "disabled": "eng", "no-pack": "eng", "no-language": "fra", "budget": "eng"}
ASSETS = Path(__file__).with_name("ocr-fixtures.json")
WIDTH, HEIGHT = (700, 180)
MISSING_LANGUAGE_FILE = (PACK / "tessdata/fra.traineddata").as_posix()


def clean_temporary_directory(directory):
    try:
        if not stat.S_ISDIR(checked_stat(directory).st_mode):
            return False
        for entry in directory.iterdir():
            # Recoll keeps its empty Windows temporary directory between runs.
            if entry.name != "rcltmp" or not stat.S_ISDIR(checked_stat(entry).st_mode) or any(entry.iterdir()):
                return False
    except (OSError, ValueError):
        return False
    return True


def verify_overlay(path, expected_digest, machine):
    with path.open("rb") as stream:
        if hashlib.file_digest(stream, "sha256").hexdigest() != expected_digest:
            raise ValueError(f"{path.name}: OCR ZIP SHA-256 mismatch")
        stream.seek(0)
        with ZipFile(stream) as archive:
            manifest = json.loads(archive.read(MANIFEST.as_posix()))
            if manifest["machine"] != f"0x{machine:04x}":
                raise ValueError("the OCR overlay manifest targets a different PE machine")
            files = []
            directories = set()
            pins = {**manifest["resources"], **{key: row["sha256"] for key, row in manifest["pe"].items()}}
            for member in archive_members(archive):
                name = Path(member.filename)
                if not name.is_relative_to(PACK) or member.is_dir():
                    raise ValueError(f"unexpected OCR overlay member {member.filename}")
                directories.update(parent.as_posix() for parent in name.parents if parent.parts)
                with archive.open(member) as content:
                    digest = hashlib.file_digest(content, "sha256").hexdigest()
                if name != MANIFEST and pins.pop(member.filename, None) != digest:
                    raise ValueError(f"OCR manifest mismatch for {member.filename}")
                if name.suffix.casefold() in {".dll", ".exe"}:
                    with archive.open(member) as content:
                        if pe_machine(content) != machine:
                            raise ValueError(f"unexpected PE machine for {member.filename}")
                files.append({"path": member.filename, "size": member.file_size, "sha256": digest})
    required = {PACK / "bin" / PROGRAM, *(PACK / "tessdata" / f"{code}.traineddata" for code in LANGUAGES)}
    if pins or not required.issubset(Path(row["path"]) for row in files):
        raise ValueError("incomplete OCR overlay")
    return {"files": files, "directories": directories}


def raster_png(pixels):
    def chunk(name, data):
        return struct.pack(">I", len(data)) + name + data + struct.pack(">I", zlib.crc32(name + data))
    data = b"".join(b"\0" + pixels[i:i + WIDTH] for i in range(0, len(pixels), WIDTH))
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", WIDTH, HEIGHT, 8, 0, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(data)) + chunk(b"IEND", b""))


def document_pdf(native=None, scan=None):
    catalog = b"<< /Type /Catalog /Pages 2 0 R >>"
    page = b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 700 180] "
    pages = []
    objects = [catalog, b""]
    if native:
        pages.append(len(objects) + 1)
        objects.extend((page + b"/Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>",
                        stream(f"BT /F1 42 Tf 30 80 Td ({native}) Tj ET".encode("ascii")), FONT))
    if scan is not None:
        start = len(objects) + 1
        pages.append(start)
        objects.extend((
            page + b"/Contents %d 0 R /Resources << /XObject << /S %d 0 R >> >> >>" % (start + 1, start + 2),
            stream(b"q 700 0 0 180 0 0 cm /S Do Q"),
            stream(zlib.compress(scan), b"/Type /XObject /Subtype /Image /ColorSpace /DeviceGray "
                   b"/BitsPerComponent 8 /Width %d /Height %d /Filter /FlateDecode" % (WIDTH, HEIGHT)),
        ))
    children = b" ".join(b"%d 0 R" % ref for ref in pages)
    objects[1] = b"<< /Type /Pages /Kids [%s] /Count %d >>" % (children, len(pages))
    return pdf(*objects)


def fixture_images():
    assets = json.loads(ASSETS.read_bytes())
    return {key: zlib.decompress(base64.b64decode(value, validate=True)) for key, value in assets.items()}


def generate_fixtures(documents, pixels):
    files = {
        CASES["image"][0]: raster_png(pixels["VELVET HARBOR"]),
        CASES["scanned"][0]: document_pdf(scan=pixels["ORANGE SUMMIT"]),
        CASES["mixed.scan"][0]: document_pdf("Silver Meadow", pixels["COPPER FOREST"]),
        CASES["digital"][0]: document_pdf("Marble River"),
    }
    for name, data in files.items():
        (documents / name).write_bytes(data)
    return {name: hashlib.sha256(data).hexdigest() for name, data in files.items()}


def run_ocr(package, root, checks, label, mode, timeout):
    root.mkdir()
    profile, documents, work, env = isolated_profile(root, package)
    env["RECOLL_CONFDIR"] = str(profile)
    config = profile / "recoll.conf"
    defaults = config.read_text(encoding="utf-8")
    cache = profile / "bundle-ocr-cache"
    pixels = fixture_images()
    fixtures = generate_fixtures(documents, pixels)

    def configure(language):
        enabled = 0 if mode == "disabled" else 1
        config.write_text(
            defaults + f"imgocr = {enabled}\npdfocr = {enabled}\npdfforceocr = 1\ntesseractlang = {language}\n"
            "idxlogfilename = stderr\nidxloglevel = 4\nhandlerloglevel = 2\n"
            + ("filtermaxexpandedkbs = 128\n" if mode == "budget" else ""),
            encoding="utf-8",
        )

    def invoke(case, args, verify):
        row = {"id": f"{label}.{mode}.{case}", "argv": list(map(str, args)), "exit": None}
        try:
            result = run_bounded(row["argv"], cwd=work, env=env, timeout=timeout)
            row.update(exit=result.returncode, stdout=result.stdout.decode("utf-8", "replace"),
                       stderr=result.stderr.decode("utf-8", "replace"))
            if result.returncode or not verify(result):
                raise ValueError(f"OCR assertion failed for {case}")
        except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
            row["error"] = str(exc)
        row["status"] = "fail" if "error" in row else "pass"
        checks.append(row)
        return row["status"] == "pass"

    def state(case, accepted):
        checks.append({"id": f"{label}.{mode}.{case}", "status": "pass" if accepted else "fail"})

    def cache_files():
        return {entry.name for entry in cache.iterdir()} if cache.is_dir() else set()

    configure(VARIANT[mode])
    state("fresh-profile", not cache.exists())
    diagnostics = {
        "no-pack": b"OCR pack missing", "no-language": b"OCR language fra missing",
        "budget": b"expanded-byte limit",
    }
    marker = diagnostics.get(mode)
    if not invoke("index", [package / INDEX, "-c", profile], lambda result: not marker or marker in result.stderr):
        return fixtures
    for case, (name, phrase) in CASES.items():
        path = (documents / name).as_posix().lstrip("/").casefold()
        if mode == "budget":
            # An exceeded item budget discards the entire affected PDF, but
            # leaves the other files, including the born-digital witness.
            found = case in {"image", "digital"}
        else:
            found = case not in SCAN_CASES or mode == "enabled"
        expected = [(path, "")] if found else []
        invoke(case, [package / QUERY, "-c", profile, "-E", "-n", "0", "-F", "url ipath", "-N", f'"{phrase}"'],
               lambda result: query_hits(result.stdout)[1] == expected)

    if mode != "enabled":
        if mode != "budget":
            state("no-cache", not cache.exists())
        return fixtures

    python = package / "Share/filters/python/python.exe"
    filters = package / "Share/filters"
    initial = cache_files()
    state("initial-cache", len(initial) == 3)

    def extract(case, name, handler, phrases, hit):
        return invoke(case, [python, "-B", filters / handler, "-d", documents / name],
                      lambda result: all(result.stdout.lower().count(phrase.lower().encode("ascii")) == 1
                                         for phrase in phrases)
                      and (b"OCR cache hit" in result.stderr) == hit)

    extract("cached-mixed", CASES["mixed.scan"][0], "rclpdf.py", ("Copper Forest", "Silver Meadow"), True)
    extract("digital-once", CASES["digital"][0], "rclpdf.py", ("Marble River",), False)
    extract("cached-image", CASES["image"][0], "rclimgp.py", ("Velvet Harbor",), True)
    state("repeat-stable", cache_files() == initial)

    for language in LANGUAGES[1:]:
        configure(language)
        extract(f"select-{language}", CASES["image"][0], "rclimgp.py", ("Velvet Harbor",), False)
    state("language-invalidation", len(cache_files()) == len(initial) + 3)

    configure("eng")
    (documents / CASES["image"][0]).write_bytes(raster_png(pixels["GOLDEN LANTERN"]))
    extract("content-invalidation", CASES["image"][0], "rclimgp.py", ("Golden Lantern",), False)
    extract("new-content-cache-hit", CASES["image"][0], "rclimgp.py", ("Golden Lantern",), True)
    state("content-cache", len(cache_files()) == len(initial) + 4)
    state("temp-clean", clean_temporary_directory(Path(env["TEMP"])))
    return fixtures


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--arch", required=True, choices=MACHINES)
    parser.add_argument("--package", required=True, type=Path, action="append")
    parser.add_argument("--core-only", required=True, type=Path)
    parser.add_argument("--missing-language", required=True, type=Path,
                        help="independently provisioned read-only package without the French model")
    parser.add_argument("--zip", required=True, type=Path)
    parser.add_argument("--sha256", required=True)
    parser.add_argument("--ocr-zip", required=True, type=Path)
    parser.add_argument("--ocr-sha256", required=True)
    parser.add_argument("--report", required=True, type=Path)
    parser.add_argument("--timeout", type=int, default=120)
    args = parser.parse_args()
    packages = [path.absolute() for path in args.package]
    core_only = args.core_only.absolute()
    missing_language = args.missing_language.absolute()
    if len(packages) != 2 or args.timeout <= 0 or any(
        args.report.resolve().is_relative_to(path.resolve()) for path in (*packages, core_only, missing_language)
    ):
        parser.error("provide two packages, both control packages, a positive timeout and an external report")
    checks = []
    report = {
        "schema": 1, "arch": args.arch, "zip": str(args.zip.resolve()), "zip_sha256": args.sha256.lower(),
        "ocr_zip": str(args.ocr_zip.resolve()), "ocr_sha256": args.ocr_sha256.lower(),
        "observed_at": datetime.now(timezone.utc).isoformat(), "packages": list(map(str, packages)),
        "core_only": str(core_only), "missing_language": str(missing_language), "fixtures": {}, "checks": checks,
    }
    expected_cases = {}
    for label, mode in (("core-only", "no-pack"), ("missing-language", "no-language"), *(
        (f"relocation-{slot}", mode)
        for slot in (1, 2)
        for mode in ("disabled", "enabled", "budget")
    )):
        names = ["fresh-profile", "index", *CASES]
        if mode == "enabled":
            names.extend(("initial-cache", "cached-mixed", "digital-once", "cached-image", "repeat-stable",
                          *(f"select-{code}" for code in LANGUAGES[1:]), "language-invalidation",
                          "content-invalidation", "new-content-cache-hit", "content-cache", "temp-clean"))
        elif mode != "budget":
            names.append("no-cache")
        expected_cases[label, mode] = [f"{label}.{mode}.{name}" for name in names]
    try:
        machine = MACHINES[args.arch]
        require_native_environment(machine)
        if ctypes.WinDLL("shell32").IsUserAnAdmin():
            raise ValueError("offline replay requires an unelevated account")
        verify_relocation_paths(packages)
        verify_relocation_paths([packages[0], core_only])
        verify_relocation_paths([packages[1], core_only])
        core = verify_archive(args.zip, report["zip_sha256"], machine)
        overlay = verify_overlay(args.ocr_zip, report["ocr_sha256"], machine)
        if {row["path"].casefold() for row in core["files"]} & {row["path"].casefold() for row in overlay["files"]}:
            raise ValueError("the OCR overlay replaces core package files")
        combined = {"files": core["files"] + overlay["files"],
                    "directories": set(core["directories"]) | set(overlay["directories"])}
        access = windows_write_access()
        for package in packages:
            validate_package(package, combined, access)
        validate_package(core_only, core, access)
        validate_negative_relocation(missing_language, (*packages, core_only), combined,
                                     (MISSING_LANGUAGE_FILE,), access)
        with tempfile.TemporaryDirectory(prefix="recoll-ocr-replay-") as directory:
            scratch = Path(directory)
            roots = {"core-only": core_only, "missing-language": missing_language,
                     **{f"relocation-{slot}": package for slot, package in enumerate(packages, start=1)}}
            for label, mode in expected_cases:
                report["fixtures"][f"{label}.{mode}"] = run_ocr(
                    roots[label], scratch / f"{label}.{mode}", checks, label, mode, args.timeout,
                )
    except (OSError, RuntimeError, ValueError, BadZipFile) as exc:
        report["error"] = str(exc)
    attempted = {row["id"] for row in checks}
    expected = [case for cases in expected_cases.values() for case in cases]
    for test_id in expected:
        if test_id not in attempted:
            checks.append({"id": test_id, "status": "skip", "reason": "OCR replay prerequisite failed"})
    report["counts"] = {status: sum(row["status"] == status for row in checks) for status in ("pass", "fail", "skip")}
    args.report.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return 0 if not report.get("error") and report["counts"]["pass"] == len(expected) else 1


if __name__ == "__main__":
    sys.exit(main())
