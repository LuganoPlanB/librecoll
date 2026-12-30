"""Verify that native fixture entry points gate their negative-control packages."""

from contextlib import ExitStack, redirect_stdout
import hashlib
from io import StringIO
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

import document_probe
import ocr_probe
from pristine_probe import FILE_DELETE_CHILD
import runtime_probe


def inventory(files):
    return {
        "files": [{"path": name, "size": len(data), "sha256": hashlib.sha256(data).hexdigest()}
                  for name, data in files.items()],
        "directories": {folder.as_posix() for name in files for folder in Path(name).parents if folder.parts},
    }


def provision(root, files, missing=()):
    for name, data in files.items():
        file = root / name
        file.parent.mkdir(parents=True, exist_ok=True)
        if name not in missing:
            file.write_bytes(data)


class NegativePackageTests(unittest.TestCase):
    def check_rejection(self, probe, fault, message):
        with tempfile.TemporaryDirectory() as directory:
            scratch = Path(directory)
            packages = [scratch / "搬送 one/Recoll", scratch / "移設 two/Recoll"]
            incomplete = scratch / "対照 missing/Recoll"
            core_only = scratch / "基本 only/Recoll"
            report = scratch / "report.json"
            core = {"Share/other.map": b"reviewed core"}
            args = [probe.__file__, "--arch", "x86_64", "--zip", str(scratch / "core.zip"),
                    "--sha256", "a" * 64, "--report", str(report)]
            for package in packages:
                args.extend(("--package", str(package)))
            if probe is ocr_probe:
                missing = (ocr_probe.MISSING_LANGUAGE_FILE,)
                overlay = {missing[0]: b"French model", "Share/filters/ocr-tools/tessdata/eng.traineddata": b"English"}
                args.extend(("--ocr-zip", str(scratch / "ocr.zip"), "--ocr-sha256", "b" * 64,
                             "--core-only", str(core_only), "--missing-language", str(incomplete)))
                provision(core_only, core)
                run_case = "run_ocr"
                total = 86
            else:
                missing = document_probe.MISSING_MAP_FILES
                core.update({name: b"reviewed map" for name in missing})
                overlay = {}
                args.extend(("--missing-maps", str(incomplete)))
                run_case = "run_documents"
                total = 2 * len(document_probe.CASE_IDS)
            combined = core | overlay
            for package in packages:
                provision(package, combined)
            provision(incomplete, combined, missing)
            if fault == "extra":
                (incomplete / missing[0]).write_bytes(combined[missing[0]])
            if fault == "changed":
                (incomplete / "Share/other.map").write_bytes(b"altered core")

            def access(path, rights):
                return (fault == "writable" and path == incomplete and rights != FILE_DELETE_CHILD
                        or fault == "parent" and path == incomplete.parent and rights == FILE_DELETE_CHILD)

            with ExitStack() as stack:
                stack.enter_context(patch.object(sys, "argv", args))
                stack.enter_context(patch.object(probe, "require_native_environment"))
                stack.enter_context(redirect_stdout(StringIO()))
                win_dll = stack.enter_context(patch.object(runtime_probe.ctypes, "WinDLL", create=True))
                win_dll.return_value.IsUserAnAdmin.return_value = 0
                run = stack.enter_context(patch.object(probe, run_case))
                if probe is ocr_probe:
                    stack.enter_context(patch.object(ocr_probe, "verify_archive", return_value=inventory(core)))
                    stack.enter_context(patch.object(ocr_probe, "verify_overlay", return_value=inventory(overlay)))
                    stack.enter_context(patch.object(ocr_probe, "windows_write_access", return_value=access))
                else:
                    stack.enter_context(patch.object(runtime_probe, "verify_archive", return_value=inventory(core)))
                    stack.enter_context(patch.object(runtime_probe, "windows_write_access", return_value=access))
                self.assertEqual(probe.main(), 1)
            run.assert_not_called()
            result = json.loads(report.read_bytes())
            self.assertIn(message, result["error"])
            self.assertEqual(result["counts"], {"pass": 0, "fail": 0, "skip": total})

    def test_incomplete_package_must_be_read_only(self):
        for probe in (ocr_probe, document_probe):
            for fault, message in (("writable", "writable package"),
                                   ("parent", "parent permits deleting the package directory")):
                with self.subTest(probe=probe.__name__, fault=fault):
                    self.check_rejection(probe, fault, message)

    def test_incomplete_package_may_omit_only_named_resources(self):
        for probe in (ocr_probe, document_probe):
            for fault, message in (("extra", "unexpected package file"),
                                   ("changed", "ZIP/package content mismatch")):
                with self.subTest(probe=probe.__name__, fault=fault):
                    self.check_rejection(probe, fault, message)


if __name__ == "__main__":
    unittest.main()
