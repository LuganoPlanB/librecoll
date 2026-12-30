"""Exercise capability report inputs on the host without running Windows PE files."""

import hashlib
import json
from pathlib import Path
import shutil
import tempfile
import unittest

from recoll_capabilities import pack_inventory, profile_settings, read_missing, relevant_missing, safe_relative
from runtime_support import MACHINES
from test_runtime import write_pe


class CapabilityInputsTests(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.package = Path(scratch.name)
        self.arch = "x86_64"
        self.machine = MACHINES[self.arch]
        self.root = Path("Share/filters/djvu-tools")
        self.manifest = self.root / "pack-inputs.json"
        self.exe = self.root / "bin/djvutxt.exe"
        self.resource = self.root / "share/notices.txt"
        self.declared = {"root": self.root.as_posix(), "manifest": self.manifest.as_posix(),
                         "version": "locked", "requires": [self.exe.as_posix()]}

    def install(self, arch=None, *, binary_arch=None):
        arch = arch or self.arch
        binary_arch = binary_arch or arch
        exe = self.package / self.exe
        exe.parent.mkdir(parents=True, exist_ok=True)
        write_pe(exe, MACHINES[binary_arch])
        asset = self.package / self.resource
        asset.parent.mkdir(exist_ok=True)
        asset.write_text("pack notice", encoding="ascii")
        digest = hashlib.sha256(exe.read_bytes()).hexdigest()
        (self.package / self.manifest).write_text(json.dumps({
            "schema": 1, "pack": "djvu", "version": "locked", "architecture": arch,
            "machine": f"0x{MACHINES[arch]:04x}", "pe": {self.exe.as_posix(): {"sha256": digest}},
            "resources": {self.resource.as_posix(): hashlib.sha256(asset.read_bytes()).hexdigest()},
        }), encoding="ascii")

    def inspect(self):
        return pack_inventory(self.package, "djvu", self.declared, self.arch, self.machine)

    def test_absent_and_verified_pack_have_distinct_inventory(self):
        self.assertEqual(self.inspect()["integrity"], "missing")
        self.install()
        report = self.inspect()
        self.assertEqual((report["present"], report["integrity"], report["runtime_version"]), (True, "verified", "locked"))

    def test_corrupt_and_missing_resources_are_named(self):
        self.install()
        (self.package / self.exe).write_bytes((self.package / self.exe).read_bytes() + b"!")
        (self.package / self.resource).unlink()
        self.assertEqual(self.inspect()["diagnostics"], [
            {"code": "hash_mismatch", "resource": self.exe.as_posix()},
            {"code": "missing_resource", "resource": self.resource.as_posix()},
        ])

    def test_foreign_pack_and_foreign_binary_are_both_rejected(self):
        self.install("arm64")
        manifest_error, = self.inspect()["diagnostics"]
        self.install(binary_arch="arm64")
        binary_error, = self.inspect()["diagnostics"]
        for error, path in ((manifest_error, self.manifest), (binary_error, self.exe)):
            self.assertEqual(error, {"code": "architecture_mismatch", "resource": path.as_posix(),
                                     "expected": "0x8664", "actual": "0xaa64"})

    def test_extra_library_cannot_enter_the_probe_search_path(self):
        self.install()
        extra = self.root / "bin/rogue.dll"
        write_pe(self.package / extra, self.machine)
        self.assertEqual(self.inspect()["diagnostics"], [{"code": "unexpected_resource", "resource": extra.as_posix()}])

    def test_missing_report_deduplicates_names_and_mime_types(self):
        report = self.package / "missing"
        self.assertEqual(read_missing(report)["status"], "absent")
        report.write_text("djvutxt (image/vnd.djvu)\ndjvutxt (image/vnd.djvu)\n"
                          "python3:chm (application/x-chm)\nmalformed record\n", encoding="ascii")
        self.assertEqual(read_missing(report), {"status": "read", "entries": [
            {"helper": "djvutxt", "mime_types": ["image/vnd.djvu"]},
            {"helper": "python3:chm", "mime_types": ["application/x-chm"]},
        ]})

    def test_non_package_paths_are_rejected(self):
        for path in ("/root/a", "a/../b", "a\\file.txt", "C:/a", "one//two", "one/NUL", "one/two."):
            with self.subTest(path=path), self.assertRaises(ValueError):
                safe_relative(path)

    def profile(self, mimeconf, missing=""):
        source = Path(__file__).resolve().parents[2] / "src"
        examples = self.package / "Share/examples"
        windows = examples / "windows"
        windows.mkdir(parents=True)
        shutil.copyfile(source / "sampleconf/mimeconf", examples / "mimeconf")
        shutil.copyfile(source / "windows/mimeconf", windows / "mimeconf")
        filters = self.package / "Share/filters"
        filters.mkdir()
        shutil.copyfile(source / "python/recoll/recoll/conftree.py", filters / "conftree.py")
        profile = self.package / "profile"
        profile.mkdir()
        (profile / "mimeconf").write_text(mimeconf, encoding="ascii")
        (profile / "missing").write_text(missing, encoding="ascii")
        dispatch, _, _, history = profile_settings(self.package, profile)
        return dispatch, history

    def test_primary_mime_and_section_control_probe_dispatch(self):
        dispatch, history = self.profile(
            "application/x-gzip =\napplication/x-xz = uncompress customized %f %t\n"
            "[index]\ntext/rtf =\napplication/vnd.sun.xml.writer =\napplication/x-bzip2 =\n",
            "unrtf (text/rtf)\nwriter (application/vnd.oasis.opendocument.text)\nzip (application/gzip)\n",
        )
        for mime, section, expected in (
            ("application/x-gzip", "", "disabled"), ("application/x-gzip", "index", "bundle"),
            ("application/x-xz", "", "custom"), ("application/x-bzip2", "", "bundle"),
            ("text/rtf", "index", "disabled"), ("application/vnd.sun.xml.writer", "index", "disabled"),
            ("application/x-tar", "index", "bundle"),
        ):
            with self.subTest(mime=mime, section=section):
                self.assertEqual(dispatch(mime, section), expected)
        self.assertEqual(relevant_missing(history, ("application/x-tar",)), [])
        for mime, alias, helper in (
            ("text/rtf", "application/rtf", "unrtf"),
            ("application/vnd.sun.xml.writer", "application/vnd.oasis.opendocument.text", "writer"),
            ("application/x-gzip", "application/gzip", "zip"),
        ):
            self.assertEqual([row["helper"] for row in relevant_missing(history, (mime, alias))], [helper])

    def test_alias_only_override_leaves_actual_fixture_dispatch_intact(self):
        dispatch, _ = self.profile(
            "application/gzip =\n[index]\napplication/rtf =\napplication/vnd.oasis.opendocument.text =\n",
        )
        self.assertEqual(dispatch("application/x-gzip", ""), "bundle")
        self.assertEqual(dispatch("text/rtf", "index"), "bundle")
        self.assertEqual(dispatch("application/vnd.sun.xml.writer", "index"), "bundle")


if __name__ == "__main__":
    unittest.main()
