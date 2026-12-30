"""Host tests for the document fixtures, bundled handlers and replay assertions."""

import base64
from collections import Counter
from email import policy
from email.parser import BytesParser
from io import BytesIO
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
from zipfile import ZipFile

import document_fixtures as fixtures
from document_inputs import DOCUMENT_TOOLS
import document_probe as probe
from stage_runtime import stage_configuration


SOURCE = Path(__file__).resolve().parents[2]


class DocumentAssetsTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.package = self.root / "搬送 package"
        stage_configuration(SOURCE, self.package)
        self.share = self.package / "Share"
        self.filters = self.share / "filters"
        self.documents = self.root / "documents"
        self.documents.mkdir()
        fixtures.generate_documents(self.documents)

    def test_staged_configuration_filters_and_resolved_compatibility_modules(self):
        for name in ("recoll.conf", "mimeconf", "mimeview"):
            self.assertEqual((self.share / "examples/windows" / name).read_bytes(),
                             (SOURCE / "src/windows" / name).read_bytes())
        compatibility = {"conftree.py", "rclconfig.py"}
        for name in compatibility:
            destination = self.filters / name
            module = SOURCE / "src/python/recoll/recoll" / name
            source_filter = SOURCE / "src/filters" / name
            if source_filter.is_symlink():
                self.assertEqual(source_filter.resolve(), module)
            else:
                target = Path(source_filter.read_text(encoding="utf-8"))
                self.assertFalse(target.is_absolute())
                self.assertEqual((source_filter.parent / target).resolve(), module)
            self.assertFalse(destination.is_symlink())
            self.assertEqual(destination.read_bytes(), module.read_bytes())
        for pattern in ("*.py", "*.zip", "*.xsl"):
            for asset in (SOURCE / "src/filters").glob(pattern):
                if asset.name not in compatibility:
                    self.assertEqual((self.filters / asset.name).read_bytes(), asset.read_bytes(), asset.name)

    def test_windows_filter_and_python_module_find_layered_defaults_from_package(self):
        other = self.root / "explicit user"
        other.mkdir()
        (other / "recoll.conf").write_text("usesystemfilecommand = 1\n", encoding="ascii")
        stage = self.package / "python/recoll"
        stage.mkdir(parents=True)
        for name in ("__init__.py", "rclconfig.py", "conftree.py"):
            (stage / name).write_bytes((SOURCE / "src/python/recoll/recoll" / name).read_bytes())

        code = """
import os
from pathlib import Path
import platform
import sys
from unittest.mock import patch

filters, api, share, explicit = map(Path, sys.argv[1:])
sys.path[:0] = [str(filters), str(api)]
import rclconfig as filter_config
from recoll import rclconfig as module_config
assert Path(filter_config.__file__).parent == filters
assert Path(module_config.__file__).parent == api / "recoll"
with patch.object(platform, 'system', return_value='Windows'):
    for config in (filter_config.RclConfig, module_config.RclConfig):
        assert Path(config().getDataDir()) == share
        assert config().getConfParam('usesystemfilecommand') == '0'
        assert config(str(explicit)).getConfParam('usesystemfilecommand') == '1'
"""
        env = {name: os.environ[name] for name in ("SystemRoot", "WINDIR") if name in os.environ}
        env["USERPROFILE"] = str(self.root)
        result = subprocess.run(
            [sys.executable, "-IB", "-c", code, self.filters, stage.parent, self.share, other],
            cwd=self.root, env=env, capture_output=True, timeout=15,
        )
        self.assertEqual(result.returncode, 0, result.stderr.decode("utf-8", "replace"))

    def test_mail_contains_separate_body_attachment_and_nested_payloads(self):
        message = BytesParser(policy=policy.default).parsebytes((self.documents / fixtures.MAIL.filename).read_bytes())
        self.assertEqual(message.get_body().get_content().strip(), fixtures.MAIL.token)
        text, nested = message.iter_attachments()
        self.assertEqual(text.get_content().strip(), fixtures.ATTACHMENT.token)
        with ZipFile(BytesIO(nested.get_payload(decode=True))) as archive:
            self.assertEqual(archive.namelist(), ["inner/entry.html"])
            self.assertIn(fixtures.NESTED_ATTACHMENT.token.encode(), archive.read("inner/entry.html"))

    def test_shipped_epub_xls_and_ppt_filters_extract_real_fixtures(self):
        env = os.environ | {"RECOLL_DATADIR": str(self.share), "RECOLL_CONFDIR": str(self.root)}
        for helper, fixture, options in (
            ("rclepub.py", fixtures.EPUB[0], ["-s", "-i", fixtures.EPUB[0].member]),
            ("rclepub.py", fixtures.EPUB[1], ["-s", "-i", fixtures.EPUB[1].member]),
            ("rclxls.py", fixtures.XLS, ["-s"]),
            ("rclppt.py", fixtures.PPT, ["-s"]),
        ):
            with self.subTest(fixture=fixture.id):
                self.assertNotIn(fixture.token, fixture.filename + fixture.member)
                result = subprocess.run(
                    [sys.executable, "-B", self.filters / helper, *options, self.documents / fixture.filename],
                    cwd=self.root, env=env, capture_output=True, timeout=15,
                )
                self.assertEqual(result.returncode, 0, result.stderr.decode("utf-8", "replace"))
                self.assertEqual(result.stdout.count(fixture.token.encode()), 1)
        self.assertEqual(list(self.share.rglob("__pycache__")), [])

    def test_missing_document_map_writes_utf8_on_a_cp1252_pipe(self):
        prefix = self.package / DOCUMENT_TOOLS
        (prefix / "bin").mkdir(parents=True)
        code = """
import sys
sys.path.insert(0, sys.argv[1])
import rclexecm
assert sys.stdout.encoding == "cp1252"
rclexecm._g_mswindows = True
rclexecm.require_document_tool(sys.argv[2], *sys.argv[3:])
"""
        env = os.environ | {
            "RECOLL_DATADIR": str(self.share),
            "RECOLL_CONFDIR": str(self.root),
            "PYTHONIOENCODING": "cp1252",
        }
        for tool, filename in probe.MISSING_MAPS:
            with self.subTest(tool=tool):
                (prefix / "bin" / (tool + ".exe")).touch()
                resources = prefix / "share" / tool
                resources.mkdir(parents=True)
                required = [filename]
                if tool == "unrtf":
                    (resources / "html.conf").touch()
                    required.insert(0, "html.conf")
                result = subprocess.run(
                    [sys.executable, "-B", "-c", code, self.filters, tool, *required],
                    cwd=self.root, env=env, capture_output=True, timeout=15,
                )
                expected = f"RECFILTERROR HELPERNOTFOUND {tool}: {resources / filename}\n".encode("utf-8")
                self.assertEqual(result.returncode, 1)
                self.assertEqual(result.stdout, expected, result.stderr.decode("utf-8", "replace"))


class DocumentReplayTests(unittest.TestCase):
    def test_isolated_main_loads_checked_in_helpers(self):
        result = subprocess.run(
            [sys.executable, "-IB", probe.__file__, "--help"], capture_output=True, timeout=15,
        )
        self.assertEqual(result.returncode, 0, result.stderr.decode("utf-8", "replace"))

    def run_controlled(self, *, bad_member=False, missing_diagnostic=False, omit_missing_map=None):
        with tempfile.TemporaryDirectory() as directory:
            scratch = Path(directory)
            package = scratch / "移設 bundle"
            incomplete = scratch / "移設 missing maps"
            incomplete.mkdir()
            commands = []
            for tool, filename in probe.MISSING_MAPS:
                resource = package / DOCUMENT_TOOLS / "share" / tool / filename
                resource.parent.mkdir(parents=True)
                resource.write_text("controlled map fixture", encoding="ascii")

            def execute(argv, *, cwd, env, timeout):
                name = cwd.parent.name
                profile = cwd.parent / "profile"
                self.assertEqual(argv[1:3], ["-c", str(profile)])
                active_package = incomplete if name == "missing-maps" else package
                self.assertEqual(Path(argv[0]).parent, active_package)
                self.assertEqual(env["PATH"].split(os.pathsep), [str(active_package), str(scratch / "system/System32")])
                self.assertNotIn("RECOLL_DATADIR", env)
                self.assertNotIn("RECOLL_CONFDIR", env)
                self.assertEqual(timeout, 17)
                commands.append((name, Path(argv[0]).name))
                if Path(argv[0]).name == probe.INDEX:
                    stderr = b""
                    if name == "explicit":
                        self.assertIn("epubcatenate = 1", (profile / "recoll.conf").read_text())
                    if name == "missing":
                        self.assertIn(probe.MISSING_STYLESHEET, (profile / "mimeconf").read_text())
                        if not missing_diagnostic:
                            stderr = f"MimeHandlerXslt: file_scan error for: {probe.MISSING_STYLESHEET} : absent".encode()
                    if name == "missing-maps":
                        for tool, filename in probe.MISSING_MAPS:
                            relative = DOCUMENT_TOOLS / "share" / tool / filename
                            self.assertTrue((package / relative).is_file())
                            self.assertFalse((active_package / relative).exists())
                            if tool != omit_missing_map:
                                stderr += f"RECFILTERROR HELPERNOTFOUND {tool}: {active_package / relative}\n".encode()
                    return subprocess.CompletedProcess(argv, 0, b"", stderr)
                fixture = next(entry for entry in fixtures.DOCUMENTS if entry.token == argv[-1])
                header = b"Recoll query: text\n"
                if name == "missing" and fixture == fixtures.DOCX:
                    return subprocess.CompletedProcess(argv, 0, header + b"0 results\n", b"")
                if name == "missing-maps" and fixture in (fixtures.DOC, fixtures.RTF):
                    return subprocess.CompletedProcess(argv, 0, header + b"0 results\n", b"")
                url = f"file://{(cwd.parent / 'documents' / fixture.filename).as_posix()}"
                fields = b"url " + base64.b64encode(url.encode("utf-8"))
                internal_path = "" if name == "explicit" else fixture.member
                if bad_member and fixture == fixtures.NESTED_ATTACHMENT:
                    internal_path = "1"
                if internal_path:
                    fields += b" ipath " + base64.b64encode(internal_path.encode())
                return subprocess.CompletedProcess(argv, 0, header + b"1 results\n" + fields, b"")

            checks = []
            with patch.dict(os.environ, {"SystemRoot": str(scratch / "system"), "RECOLL_DATADIR": "foreign"}, clear=True):
                with patch.object(probe, "run_bounded", side_effect=execute):
                    hashes = probe.run_documents(
                        package, scratch / "probe", checks, "relocation-1", 17, missing_maps_package=incomplete,
                    )
            return checks, commands, hashes

    def test_all_document_and_profile_assertions_execute(self):
        checks, commands, hashes = self.run_controlled()
        self.assertEqual([row["id"] for row in checks], [f"relocation-1.{case}" for case in probe.CASE_IDS])
        self.assertEqual(Counter(row["status"] for row in checks), {"pass": len(probe.CASE_IDS)})
        self.assertEqual(sum(name == probe.INDEX for _, name in commands), 4)
        self.assertEqual(set(hashes), {entry.filename for entry in fixtures.DOCUMENTS})

    def test_nested_identity_and_missing_stylesheet_diagnostic_are_required(self):
        checks, _, _ = self.run_controlled(bad_member=True, missing_diagnostic=True)
        self.assertEqual([row["id"] for row in checks if row["status"] == "fail"], [
            "relocation-1.defaults.eml.nested", "relocation-1.missing.index",
        ])
        self.assertNotIn("relocation-1.missing.text", [row["id"] for row in checks])

    def test_missing_map_diagnostics_name_each_converter_and_resource(self):
        for tool, filename in probe.MISSING_MAPS:
            with self.subTest(tool=tool):
                checks, _, _ = self.run_controlled(omit_missing_map=tool)
                failures = [row for row in checks if row["status"] == "fail"]
                self.assertEqual([row["id"] for row in failures], ["relocation-1.missing-maps.index"])
                self.assertIn(filename, failures[0]["error"])


if __name__ == "__main__":
    unittest.main()
