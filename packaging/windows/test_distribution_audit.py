"""Rejection gates for unauthorized Windows distribution inputs."""

import hashlib
import json
from pathlib import Path, PureWindowsPath
import tempfile
import unittest
from unittest.mock import patch
from zipfile import ZipFile

import distribution_audit as audit
from distribution_source import source_pins, stage_nested_notices
from test_runtime import write_pe


def digest(content):
    return hashlib.sha256(content).hexdigest()


class DistributionAuditTests(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name)
        self.arch = "arm64"
        self.pins = source_pins(audit.SOURCE)
        self.kind = "ocr"
        self.program = (audit.OCR_ROOT / "bin/tesseract.exe").as_posix()
        self.data = (audit.OCR_ROOT / "tessdata/eng.traineddata").as_posix()
        self.notice = (audit.OCR_ROOT / "LICENSE.txt").as_posix()
        self.resources = {path: b"controlled data" for path in audit.required_paths(self.kind) - {self.program}}
        self.resources[self.notice] = b"controlled notice\n"
        pe = self.root / "fixture.exe"
        write_pe(pe, audit.MACHINES[self.arch])
        self.pe = pe.read_bytes()

    def inspect(self, *, change=None, omit=None, add=None, pins=None):
        manifest = {
            "architecture": self.arch, "machine": "0xaa64",
            "source": self.pins if pins is None else pins,
            "pe": {self.program: {"sha256": digest(self.pe), "imports": []}},
            "resources": {name: digest(content) for name, content in self.resources.items()},
        }
        files = {self.program: self.pe, **self.resources}
        if change:
            files.update(change)
        if omit:
            del files[omit]
        if add:
            for name, content in add.items():
                files[name] = content
                manifest["resources"][name] = digest(content)
        package = self.root / "ocr.zip"
        with ZipFile(package, "w") as archive:
            archive.writestr(audit.OCR_MANIFEST.as_posix(), json.dumps(manifest))
            for name, content in files.items():
                archive.writestr(name, content)
        with patch.object(audit, "read_imports", return_value=[]):
            return audit.inspect_zip(package, self.kind, self.arch, self.pins, "fixture-readobj")

    def review(self, files):
        terms = b"controlled fulfillment evidence"
        (self.root / "source.tar").write_bytes(terms)
        return {
            "schema": 1, "architecture": self.arch, "source": self.pins,
            "files": {self.kind: {
                name: {"sha256": hash_value, "components": ["controlled"]}
                for name, hash_value in files[self.kind].items()
            }},
            "components": {"controlled": {
                "version": "fixture",
                "licenses": ["MIT"],
                "review": "controlled review policy for the test fixture",
                "notices": [{"package": self.kind, "path": self.notice, "sha256": files[self.kind][self.notice]}],
                "fulfillment": [{"file": "source.tar", "sha256": digest(terms),
                                 "origin": "https://example.test/source.tar"}],
            }},
        }

    def test_inventory_and_review_complete_payload(self):
        files = {self.kind: self.inspect()}
        review = self.review(files)
        audit.verify_review(review, files, self.arch, self.pins, self.root)
        self.assertEqual(len(files[self.kind]), 7)

    def test_windows_ocr_paths_use_zip_separators(self):
        windows_root = PureWindowsPath(audit.OCR_ROOT.as_posix())
        with patch.object(audit, "OCR_ROOT", windows_root):
            self.assertEqual(audit.required_paths("ocr"), {
                "Share/filters/ocr-tools/bin/tesseract.exe",
                *(f"Share/filters/ocr-tools/tessdata/{lang}.traineddata" for lang in audit.LANGUAGES),
            })
            self.assertIn(self.program, self.inspect())

    def test_rejects_unknown_license(self):
        files = {self.kind: self.inspect()}
        review = self.review(files)
        review["components"]["controlled"]["licenses"] = ["UNKNOWN"]
        with self.assertRaisesRegex(ValueError, "unknown license"):
            audit.verify_review(review, files, self.arch, self.pins, self.root)

    def test_accepts_exact_llvm_and_libpng_license_identifiers(self):
        files = {self.kind: self.inspect()}
        review = self.review(files)
        review["components"]["controlled"]["licenses"] = ["Apache-2.0 WITH LLVM-exception", "libpng-2.0"]
        audit.verify_review(review, files, self.arch, self.pins, self.root)

    def test_rejects_unreviewed_members_and_hashes(self):
        files = {self.kind: self.inspect()}
        review = self.review(files)
        reviewed = review["files"][self.kind]
        record = reviewed.pop(self.data)
        with self.assertRaisesRegex(ValueError, "differs from reviewed package set"):
            audit.verify_review(review, files, self.arch, self.pins, self.root)
        reviewed[self.data] = {**record, "sha256": "0" * 64}
        with self.assertRaisesRegex(ValueError, "reviewed SHA-256 mismatch"):
            audit.verify_review(review, files, self.arch, self.pins, self.root)

    def test_rejects_unverified_fulfillment(self):
        files = {self.kind: self.inspect()}
        review = self.review(files)
        (self.root / "source.tar").write_bytes(b"changed")
        with self.assertRaisesRegex(ValueError, "fulfillment SHA-256 mismatch"):
            audit.verify_review(review, files, self.arch, self.pins, self.root)

    def test_requires_mapped_owners_exact_notice_and_locked_source(self):
        files = {self.kind: self.inspect()}
        review = self.review(files)
        row = review["components"]["controlled"]
        provenance = {self.kind: {
            "files": review["files"][self.kind], "gaps": [], "unmapped": [self.data],
            "components": {"controlled": {"notices": row["notices"], "pinned_artifacts": []}},
        }}
        with self.assertRaisesRegex(ValueError, "unmapped staged file"):
            audit.verify_review(review, files, self.arch, self.pins, self.root, provenance)
        provenance[self.kind]["unmapped"] = []
        expected_notice = row["notices"][0]
        row["notices"] = [{**expected_notice, "sha256": "0" * 64}]
        with self.assertRaisesRegex(ValueError, "notice identity"):
            audit.verify_review(review, files, self.arch, self.pins, self.root, provenance)
        row["notices"] = [expected_notice]
        source = row["fulfillment"][0]
        artifact = {**source, "kind": "source"}
        hints = provenance[self.kind]["components"]["controlled"]["pinned_artifacts"]
        hints.append({**artifact, "sha256": "0" * 64})
        with self.assertRaisesRegex(ValueError, "missing pinned corresponding source"):
            audit.verify_review(review, files, self.arch, self.pins, self.root, provenance)
        hints[:] = [artifact]
        audit.verify_review(review, files, self.arch, self.pins, self.root, provenance)

    def test_rejects_credential_references_and_contents(self):
        files = {self.kind: self.inspect()}
        review = self.review(files)
        record = review["components"]["controlled"]["fulfillment"][0]
        for filename in ("C:source.tar", "archive.tar:alternate", "CON.txt", ".netrc", "a.key"):
            with self.subTest(filename=filename), self.assertRaisesRegex(ValueError, "invalid fulfillment filename"):
                audit.verify_fulfillment("controlled", {**record, "file": filename}, self.root)
        credentialed = "https://" + "user:password@example.test/source.tar"
        for origin in (credentialed,
                       "https://user@example.test/source.tar",
                       "https://example.test/source.tar?token=fixture",
                       "file:///source.tar"):
            with self.subTest(origin=origin), self.assertRaisesRegex(ValueError, "credential-free HTTPS"):
                audit.verify_fulfillment("controlled", {**record, "origin": origin}, self.root)
        body = b"-----BEGIN OPENSSH PRIVATE KEY-----\n" + b"A" * 48
        (self.root / record["file"]).write_bytes(body)
        with self.assertRaisesRegex(ValueError, "credential signature"):
            audit.verify_fulfillment("controlled", {**record, "sha256": digest(body)}, self.root)

    def test_offline_fulfillment_checks_archive_contents_and_exact_origin(self):
        path = self.root / "recipe-source.zip"
        with ZipFile(path, "w") as archive:
            archive.writestr("recipe/build.txt", b"controlled source\n")
        record = {"file": path.name, "origin": audit.OFFLINE_ORIGIN, "sha256": audit.sha256(path)}
        audit.verify_fulfillment("controlled", record, self.root)
        with self.assertRaisesRegex(ValueError, "fulfillment SHA-256 mismatch"):
            audit.verify_fulfillment("controlled", {**record, "sha256": "0" * 64}, self.root)
        with self.assertRaisesRegex(ValueError, "credential-free HTTPS"):
            audit.verify_fulfillment("controlled", {**record, "origin": "offline:other-folder"}, self.root)
        with ZipFile(path, "a") as archive:
            archive.writestr("recipe/input.txt", b"-----BEGIN OPENSSH PRIVATE KEY-----\n" + b"A" * 48)
        with self.assertRaisesRegex(ValueError, "credential signature"):
            audit.verify_fulfillment("controlled", {**record, "sha256": audit.sha256(path)}, self.root)

    def test_chm_notice_matches_checked_out_source(self):
        stage_nested_notices(self.root, "chm", audit.SOURCE)
        notice = self.root / "Share/filters/chm-tools/licenses/NOTICE-LZX.txt"
        self.assertEqual(notice.read_bytes(), (
            audit.SOURCE / "packaging/windows/distribution-notices/nested/NOTICE-LZX.txt"
        ).read_bytes())

    def test_inventory_rejects_an_omitted_nested_chm_notice(self):
        path = audit.PACKS["chm"].as_posix()
        manifest = {"inputs": {}, "source": {"upstream": {}}, "pe": {}}
        with self.assertRaisesRegex(ValueError, "missing or mismatched nested notice"):
            audit.prepare_review("chm", manifest, {path: "1" * 64}, path, {})

    def test_rejects_missing_staged_data_and_changed_hash(self):
        with self.assertRaisesRegex(ValueError, "missing package file"):
            self.inspect(omit=self.data)
        with self.assertRaisesRegex(ValueError, "package SHA-256 mismatch"):
            self.inspect(change={self.data: b"changed"})

    def test_rejects_system_dll_and_credential_content(self):
        with self.assertRaisesRegex(ValueError, "bundled Windows system DLL"):
            self.inspect(add={(audit.OCR_ROOT / "bin/KERNEL32.DLL").as_posix(): self.pe})
        with self.assertRaisesRegex(ValueError, "credential signature"):
            self.inspect(add={(audit.OCR_ROOT / "settings.txt").as_posix():
                              b"-----BEGIN OPENSSH PRIVATE KEY-----\n" + b"A" * 48})

    def test_rejects_mismatched_pin_and_overlay_escape(self):
        with self.assertRaisesRegex(ValueError, "source pins differ"):
            self.inspect(pins={})
        with self.assertRaisesRegex(ValueError, "outside overlay"):
            self.inspect(add={"Share/filters/rclxml.py": b"unreviewed"})

    def test_rebuild_compares_member_content(self):
        files = {self.kind: self.inspect()}
        audit.verify_rebuild(files, {self.kind: self.inspect()})
        rebuilt = {self.kind: {**files[self.kind], self.data: "0" * 64}}
        with self.assertRaisesRegex(ValueError, "clean rebuild differs"):
            audit.verify_rebuild(files, rebuilt)

    def test_release_evidence_binds_archives_and_components(self):
        files = {self.kind: self.inspect()}
        review = self.review(files)
        name, value = "fixture.zip", "1" * 64
        out = self.root / "release"
        audit.write_release(out, {**review, "archives": {name: value}})
        self.assertEqual((out / "SHA256SUMS").read_text(), f"{value}  {name}\n")
        sbom = json.loads((out / "sbom.cdx.json").read_bytes())
        self.assertEqual(sbom["components"][0]["bom-ref"], "controlled")
        self.assertIn(self.notice, (out / "NOTICES.txt").read_text())


if __name__ == "__main__":
    unittest.main()
