"""Controlled host tests for Windows runtime staging and replay assertions."""

import base64
from contextlib import redirect_stdout
from io import StringIO
import json
import os
from pathlib import Path
import stat
import struct
import subprocess
import sys
import tarfile
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from zipfile import ZipFile

import archive_probe
import native_link
import ocr_probe
import runtime_probe
import specialist_probe
import stage_runtime
from distribution_provenance import native_review


def write_pe(path, machine):
    path.parent.mkdir(parents=True, exist_ok=True)
    dos = bytearray(64)
    dos[:2] = b"MZ"
    struct.pack_into("<I", dos, 60, 64)
    path.write_bytes(dos + b"PE\0\0" + struct.pack("<H", machine) + bytes(18))


class RuntimeStagingTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.source = Path(__file__).resolve().parents[2]
        self.installed = self.root / "installed"
        self.crt = self.root / "crt"
        self.output = self.root / "stage" / "移設 tree"
        self.machine = stage_runtime.MACHINES["arm64"]

        self.imports = {
            "recollindex.exe": ["mainlib.dll", "KERNEL32.dll"],
            "recollq.exe": ["mainlib.dll"],
            "mainlib.dll": ["nested.dll", "api-ms-win-crt-runtime-l1-1-0.dll"],
            "_recoll.cp311-win_arm64.pyd": ["python311.dll", "mainlib.dll", "msvcp140.dll"],
            "python.exe": ["python311.dll"],
            "python311.dll": ["vcruntime140.dll"],
        }
        for directory, names in (
            ("build", ("recollindex.exe", "recollq.exe")),
            ("build/python/recoll", ("_recoll.cp311-win_arm64.pyd",)),
            ("installed/bin", ("mainlib.dll", "nested.dll", "unused.dll")),
            ("crt", ("msvcp140.dll", "vcruntime140.dll")),
            ("python", ("python.exe", "python311.dll")),
        ):
            for name in names:
                write_pe(self.root / directory / name, self.machine)

        python = self.root / "python"
        write_pe(python / "vcruntime140_1.dll", stage_runtime.MACHINES["x86_64"])
        (python / "python311.zip").write_bytes(b"fixture stdlib")
        (python / "LICENSE.txt").write_text("fixture license", encoding="ascii")
        self.embedded = self.root / "embedded.zip"
        with ZipFile(self.embedded, "w") as archive:
            for path in python.iterdir():
                archive.write(path, path.name)
        magic = self.installed / "share/libmagic/misc/magic.mgc"
        magic.parent.mkdir(parents=True)
        magic.write_bytes(b"\x1c\x04\x1e\xf1fixture database")

        lock = self.root / "lock.json"
        lock.write_text(json.dumps({
            "version": "3.11.9",
            "targets": {"arm64": {"embedded": {"sha256": stage_runtime.sha256(self.embedded)}}},
        }), encoding="utf-8")
        lock_mock = patch.object(stage_runtime, "LOCK", lock)
        lock_mock.start()
        self.addCleanup(lock_mock.stop)

    def fake_readobj(self, args, **kwargs):
        path = args[-1]
        output = "Format: COFF-ARM64\n" + "".join(
            f"{'DelayImport' if name == 'nested.dll' else 'Import'} {{\n  Name: {name}\n}}\n"
            for name in self.imports.get(path.name, ())
        )
        return subprocess.CompletedProcess(args, 0, output, "")

    def stage(self, **native_options):
        documents = {name: {"version": "fixture"} for name in ("antiword", "unrtf", "pyyaml")}
        archives = {"7zip": {"version": "fixture"}, "python": {"py7zr": {"version": "fixture"}}}
        media = {"python": {name: {"version": "fixture"} for name in ("pillow", "mutagen")}}
        with (
            patch.object(stage_runtime.subprocess, "run", side_effect=self.fake_readobj),
            patch.object(stage_runtime, "stage_poppler", return_value=({"version": "fixture"}, {})),
            patch.object(stage_runtime, "extract_document_compiler", return_value=(None, None, {})),
            patch.object(stage_runtime, "stage_lxml", return_value=({}, {})),
            patch.object(stage_runtime, "stage_documents", return_value=(documents, {})),
            patch.object(stage_runtime, "stage_archives", return_value=(archives, {})),
            patch.object(stage_runtime, "stage_media", return_value=(media, {})),
        ):
            stage_runtime.stage_runtime(
                source=self.source, build=self.root / "build", installed=self.installed,
                crt=self.crt, embedded=self.embedded, output=self.output, arch="arm64", readobj="fixture-readobj",
                pdf_inputs=self.root, doc_inputs=self.root, archive_inputs=self.root, media_inputs=self.root,
                tar="fixture-tar", **native_options,
            )

    def test_isolated_python_and_transitive_dlls(self):
        self.stage()
        api = self.output / "python/recoll"
        interpreter = self.output / stage_runtime.INTERPRETER
        self.assertTrue((api / "recoll.py").is_file())
        self.assertTrue((self.output / "Share/examples/recoll.conf").is_file())
        self.assertTrue((self.output / "Share/magic.mgc").is_file())
        expected_pth = ["python311.zip", ".", "..", "../../../python", "Lib/site-packages"]
        self.assertEqual((interpreter / "python311._pth").read_text().splitlines(), expected_pth)
        self.assertEqual({path.name for path in self.output.glob("*.dll")}, {"mainlib.dll", "nested.dll"})
        self.assertEqual({path.name for path in api.glob("*.dll")}, {"mainlib.dll", "nested.dll", "msvcp140.dll"})
        self.assertEqual({path.name for path in interpreter.glob("*.dll")}, {"python311.dll", "vcruntime140.dll"})
        report = json.loads((self.output / "runtime-inputs.json").read_bytes())
        self.assertEqual(report["pe"]["mainlib.dll"]["imports"], [
            "api-ms-win-crt-runtime-l1-1-0.dll", "nested.dll",
        ])
        self.assertEqual(report["pe"]["mainlib.dll"]["sha256"], stage_runtime.sha256(self.output / "mainlib.dll"))
        capabilities = report["capabilities"]
        self.assertEqual(capabilities["schema"], 1)
        self.assertTrue((self.output / capabilities["entrypoint"]).is_file())
        self.assertEqual(capabilities["resources"]["Share/capabilities/catalog.json"],
                         stage_runtime.sha256(self.output / "Share/capabilities/catalog.json"))
        from recoll_capabilities import conf_reader

        mimemap = conf_reader(self.output)(self.output / "Share/examples/mimemap")
        formats = json.loads((self.output / "Share/capabilities/catalog.json").read_bytes())["formats"]
        for name, suffix, mime, section, alias in (
            ("rtf", ".rtf", "text/rtf", "index", "application/rtf"),
            ("odt", ".odt", "application/vnd.sun.xml.writer", "index", "application/vnd.oasis.opendocument.text"),
            ("gzip", ".gz", "application/x-gzip", "", "application/gzip"),
        ):
            self.assertEqual(mimemap.get(suffix), mime)
            self.assertEqual(formats[name]["dispatch"], {"mime": mime, "section": section})
            self.assertEqual(formats[name]["mime_types"], [mime, alias])
        self.assertEqual(formats["tar.gzip"]["dispatch"], {"mime": mimemap.get(".tar.gz"), "section": "index"})
        self.assertEqual(formats["tar.gzip"]["requires"], [])

    def test_missing_transitive_import_does_not_publish(self):
        (self.installed / "bin/nested.dll").unlink()
        with self.assertRaisesRegex(ValueError, "mainlib.dll: unresolved local dependency nested.dll"):
            self.stage()
        self.assertFalse(self.output.exists())

    def test_archive_fixtures_are_stable_across_build_directories_and_times(self):
        outputs = []
        for label, clock in (("first", 1700000000), ("rebuilt", 1800000000)):
            documents, work = self.root / label / "documents", self.root / label / "work"
            documents.mkdir(parents=True)
            with patch("time.time", return_value=clock):
                archive_probe.generate_fixtures(documents, work)
            outputs.append({fixture.name: fixture.read_bytes() for fixture in documents.iterdir()})
            with tarfile.open(documents / "archive.tar.gz", "r:gz") as archive:
                with archive.extractfile("café/entry.txt") as entry:
                    self.assertEqual(entry.read(), b"targzipamaranth\n")
        self.assertEqual(outputs[0], outputs[1])
        self.assertEqual(outputs[0]["archive.tar.gz"][4:8], bytes(4))

    def test_native_receipts_link_installed_ports_and_msvc_notices(self):
        metadata = self.installed.parent / "vcpkg"
        (metadata / "info").mkdir(parents=True)
        (metadata / "status").write_text(
            "Package: libmagic\nVersion: 1.2\nPort-Version: 3\nArchitecture: installed\n"
            "Status: install ok installed\n\n"
            "Package: libmagic\nFeature: feature\nArchitecture: installed\nStatus: install ok installed\n\n"
            "Package: dirent\nVersion: 1.26\nArchitecture: installed\nStatus: install ok installed\n",
            encoding="utf-8",
        )
        (metadata / "info/libmagic_1.2#3_installed.list").write_text(
            "installed/bin/mainlib.dll\ninstalled/bin/nested.dll\ninstalled/share/libmagic/misc/magic.mgc\n",
            encoding="utf-8",
        )
        (metadata / "info/dirent_1.26_installed.list").write_text(
            "installed/include/dirent.h\n", encoding="utf-8",
        )
        copyright_path = self.installed / "share/libmagic/copyright"
        copyright_path.parent.mkdir(parents=True, exist_ok=True)
        copyright_path.write_bytes(b"fixture copyright")
        dirent_copyright = self.installed / "share/dirent/copyright"
        dirent_copyright.parent.mkdir(parents=True)
        dirent_copyright.write_bytes(b"fixture header copyright")
        terms, redist = self.root / "terms.txt", self.root / "redist.txt"
        terms.write_bytes(b"synthetic terms")
        redist.write_bytes(b"synthetic redistributable list")
        self.stage(crt_version="14.50.0", crt_terms=terms, crt_redist_list=redist)
        report = json.loads((self.output / "runtime-inputs.json").read_bytes())
        vcpkg = report["native"]["vcpkg"]
        self.assertEqual(vcpkg["owners"]["bin/mainlib.dll"], "libmagic")
        self.assertEqual(report["libmagic_database"]["port"], "libmagic")
        self.assertEqual(vcpkg["ports"]["libmagic"]["port_version"], "3")
        self.assertEqual((self.output / vcpkg["ports"]["libmagic"]["notice"]["path"]).read_bytes(),
                         copyright_path.read_bytes())
        self.assertEqual((self.output / vcpkg["ports"]["dirent"]["notice"]["path"]).read_bytes(),
                         dirent_copyright.read_bytes())
        self.assertEqual(report["pe"]["mainlib.dll"]["embedded_ports"], ["dirent"])
        ownership = {}
        self.assertEqual(native_review(report, {}, ownership), [])
        self.assertEqual(ownership["mainlib.dll"], ["vcpkg:libmagic", "vcpkg:dirent"])
        self.assertEqual(ownership["Share/magic.mgc"], ["vcpkg:libmagic"])
        vcpkg["ports"]["dirent"]["notice"] = None
        self.assertIn("vcpkg:dirent: missing installed file list or copyright", native_review(report, {}, {}))
        msvc = report["native"]["msvc"]
        self.assertIn("Share/filters/python/vcruntime140.dll", msvc["files"])
        self.assertEqual(msvc["version"], "14.50.0")
        self.assertEqual((self.output / msvc["terms"]["path"]).read_bytes(), terms.read_bytes())
        self.assertEqual((self.output / msvc["redist_list"]["path"]).read_bytes(), redist.read_bytes())

    def test_wrong_machine_does_not_publish(self):
        write_pe(self.installed / "bin/nested.dll", stage_runtime.MACHINES["x86_64"])
        with self.assertRaisesRegex(ValueError, "nested.dll: expected PE machine 0xaa64, found 0x8664"):
            self.stage()
        self.assertFalse(self.output.exists())

    def test_rejects_modified_python_archive(self):
        with self.embedded.open("ab") as archive:
            archive.write(b"changed")
        with self.assertRaisesRegex(ValueError, "embedded CPython SHA-256 mismatch"):
            self.stage()
        self.assertFalse(self.output.exists())

    def test_refuses_to_replace_existing_output(self):
        self.output.mkdir(parents=True)
        sentinel = self.output / "preserve.txt"
        sentinel.write_text("existing output", encoding="ascii")
        with self.assertRaisesRegex(ValueError, "package output already exists"):
            self.stage()
        self.assertEqual(sentinel.read_text(encoding="ascii"), "existing output")


class OptionalProbeTests(unittest.TestCase):
    def test_msvc_link_records_searched_library_hash_and_reported_member(self):
        with tempfile.TemporaryDirectory() as directory:
            compiler = Path(directory) / "MSVC toolset"
            lib = compiler / "lib/x64/libcmt.lib"
            lib.parent.mkdir(parents=True)
            lib.write_bytes(b"CRT library fixture")
            log = f'    Bibliothèque "{lib}":\n'
            link_map = ("  0001:0000bb00   _start  000000014001cb00 f LIBCMT:exe_main.obj\n"
                        "  0001:0000bb00   _startup  000000014001cb00 f libcmt:exe_main.obj\n")
            self.assertEqual(native_link.msvc_link_inputs(log, link_map, {"msvc": compiler}), [
                {"origin": "msvc", "path": "lib/x64/libcmt.lib", "sha256": stage_runtime.sha256(lib),
                 "members": ["exe_main.obj"]},
            ])
            with self.assertRaisesRegex(ValueError, "missing its searched path"):
                native_link.msvc_link_inputs("", link_map, {"msvc": compiler})
            duplicate = compiler / "duplicate" / lib.name
            duplicate.parent.mkdir()
            duplicate.write_bytes(b"competing library fixture")
            with self.assertRaisesRegex(ValueError, "ambiguous MSVC"):
                native_link.msvc_link_inputs(f"{log}    {duplicate}:\n", link_map, {"msvc": compiler})

    def test_native_link_uses_relative_archive_paths_and_preserves_loaded_members(self):
        with tempfile.TemporaryDirectory() as directory:
            outputs = []
            for checkout in ("first build", "second build"):
                root = Path(directory) / checkout
                compiler, sdk = root / "compiler", root / "sdk"
                runtime, other = compiler / "lib/libmingwex.a", sdk / "lib/iconv.a"
                runtime.parent.mkdir(parents=True)
                other.parent.mkdir(parents=True)
                runtime.write_bytes(b"runtime")
                other.write_bytes(b"iconv")
                trace = "\n".join((f"ld.lld: Reading {runtime}", f"ld.lld: Reading {other}",
                                   f"ld.lld: Reading {root / 'scratch-helper-92.o'}",
                                   "ld.lld: Loaded libmingwex.a(fopen.o) for fopen",
                                   "ld.lld: Loaded iconv.a(dos.o) for libiconv"))
                outputs.append(native_link.link_inputs(trace, root, {"llvm-mingw": compiler, "libiconv": sdk}))
            self.assertEqual(outputs[0], outputs[1])
            self.assertEqual([(row["origin"], row["path"], row["members"]) for row in outputs[0]],
                             [("libiconv", "lib/iconv.a", ["dos.o"]),
                              ("llvm-mingw", "lib/libmingwex.a", ["fopen.o"])])

    def test_ocr_temp_cleanup_accepts_only_empty_rcltmp(self):
        with tempfile.TemporaryDirectory() as directory:
            scratch = Path(directory)
            rcltmp = scratch / "rcltmp"
            self.assertTrue(ocr_probe.clean_temporary_directory(scratch))
            rcltmp.mkdir()
            self.assertTrue(ocr_probe.clean_temporary_directory(scratch))
            leak = rcltmp / "leftover"
            leak.mkdir()
            self.assertFalse(ocr_probe.clean_temporary_directory(scratch))
            leak.rmdir()
            (scratch / "unexpected").mkdir()
            self.assertFalse(ocr_probe.clean_temporary_directory(scratch))
            (scratch / "unexpected").rmdir()
            original_stat = Path.lstat
            for mode, attrs in ((stat.S_IFLNK, 0), (stat.S_IFDIR, stat.FILE_ATTRIBUTE_REPARSE_POINT)):
                for linked in (scratch, rcltmp):
                    with patch.object(Path, "lstat", lambda path: SimpleNamespace(st_mode=mode, st_file_attributes=attrs)
                                      if path == linked else original_stat(path)):
                        self.assertFalse(ocr_probe.clean_temporary_directory(scratch))
            rcltmp.rmdir()
            rcltmp.touch()
            self.assertFalse(ocr_probe.clean_temporary_directory(scratch))

    def test_specialist_broken_helper_requires_worker_error_instead_of_missing_report(self):
        invalid = b"CreateProcess : err: 193\nRECFILTERROR WORKER external filter failed\n"
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            variants = (("malformed", invalid, False, "pass"),
                        ("wrong-machine", invalid.replace(b"193", b"216"), False, "pass"),
                        ("absent", b"CreateProcess : err: 2", True, "fail"),
                        ("misclassified", invalid, True, "fail"),
                        ("partial-code", invalid.replace(b"193", b"1930"), False, "fail"))
            for label, stderr, missing, expected in variants:
                def index(args, *, cwd, env, timeout):
                    helpers = Path(env["PATH"].split(os.pathsep)[0])
                    self.assertEqual(helpers.name, "München helpers")
                    self.assertTrue((helpers / "wpd/wpd2html.exe").is_file())
                    if missing:
                        report = Path(args[2]) / "cache/missing"
                        report.write_text("wpd/wpd2html (application/vnd.wordperfect)\n", encoding="utf-8")
                    return subprocess.CompletedProcess(args, 0, stdout=b"", stderr=stderr)

                checks = []
                with (patch.dict(os.environ, {"SystemRoot": str(root)}),
                      patch.object(specialist_probe, "run_bounded", side_effect=index)):
                    specialist_probe.run_broken_helper(root / "package", root / label, checks, 15)
                self.assertEqual(checks[0]["status"], expected)


class RelocationTests(unittest.TestCase):
    def test_isolated_script_invocation_resolves_companion_modules(self):
        script = Path(runtime_probe.__file__).resolve()
        with tempfile.TemporaryDirectory() as work:
            result = subprocess.run(
                [sys.executable, "-IB", script, "--help"], cwd=work, capture_output=True, text=True, timeout=15,
            )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("--build-check", result.stdout)

    def test_requires_two_independent_unicode_locations_with_spaces(self):
        a = Path("/fixture/移設 first")
        b = Path("/fixture/搬送 second")
        runtime_probe.verify_relocation_paths([a, b])
        for pair in ((a, a), (a, a / "child"), (a, Path("/fixture/ascii only")), (a, Path("/fixture/搬送"))):
            with self.subTest(pair=pair), self.assertRaises(ValueError):
                runtime_probe.verify_relocation_paths(pair)

    def test_runs_packaged_python_and_queries_with_only_runtime_environment(self):
        with tempfile.TemporaryDirectory() as directory:
            scratch = Path(directory)
            package = scratch / "移設 package"
            root = scratch / "probe"
            expected_python = str(package / stage_runtime.INTERPRETER / "python.exe")
            calls = []
            checks = []

            def execute(args, *, cwd, env, timeout):
                calls.append(args)
                self.assertEqual(cwd, root / "work")
                self.assertEqual(set(env), {
                    "SystemRoot", "WINDIR", "PATH", "HOME", "USERPROFILE", "APPDATA",
                    "LOCALAPPDATA", "TEMP", "TMP", "PYTHONDONTWRITEBYTECODE", "PYTHONNOUSERSITE",
                })
                self.assertEqual(timeout, 19)
                if args[-1] == "-h":
                    result = f"{Path(args[0]).stem} -c config".encode("ascii")
                elif args[0] == expected_python and args[-1] != runtime_probe.TEXT_TOKEN:
                    self.assertIn(runtime_probe.IMPORT_CHECK, args)
                    self.assertEqual(args[1:3], ["-IBS", "-c"])
                    self.assertEqual(args[4:7], ["3.11.9", expected_python, str(package / "python/recoll")])
                    result = b"3.11.9\n"
                elif args[0] == expected_python:
                    self.assertIn(runtime_probe.QUERY_CHECK, args)
                    self.assertEqual(args[1:3], ["-IBS", "-c"])
                    self.assertEqual(args[4:7], ["3.11.9", expected_python, str(package / "python/recoll")])
                    url = f"file://{(root / 'documents' / runtime_probe.TEXT_NAME).as_posix()}"
                    result = json.dumps(url).encode("ascii")
                elif args[0].endswith("recollq.exe"):
                    url = f"file://{(root / 'documents' / runtime_probe.TEXT_NAME).as_posix()}"
                    result = b"Recoll query: text\n1 results\nurl " + base64.b64encode(url.encode("utf-8"))
                else:
                    result = b""
                return subprocess.CompletedProcess(args, 0, result, b"")

            with patch.dict("os.environ", {"SystemRoot": str(scratch / "system"), "PYTHONHOME": "invalid"}):
                with patch.object(runtime_probe, "run_bounded", side_effect=execute):
                    runtime_probe.run_cases(package, root, checks, "relocation-1", 19)

            self.assertEqual([row["id"] for row in checks], [
                f"relocation-1.{case}" for case in runtime_probe.CASE_IDS
            ])
            self.assertTrue(all(row["status"] == "pass" for row in checks), checks)
            self.assertEqual(sum(call[0] == expected_python for call in calls), 2)

    def test_build_check_runs_no_fixture(self):
        with tempfile.TemporaryDirectory() as directory:
            scratch = Path(directory)
            package = scratch / "stage"
            root = scratch / "build"
            checks = []

            def execute(args, **kwargs):
                if args[-1] == "-h":
                    output = f"{Path(args[0]).stem} -c config".encode("ascii")
                else:
                    self.assertEqual(args[0], str(package / stage_runtime.INTERPRETER / "python.exe"))
                    self.assertIn(runtime_probe.IMPORT_CHECK, args)
                    output = b"3.11.9\n"
                return subprocess.CompletedProcess(args, 0, output, b"")

            with patch.dict("os.environ", {"SystemRoot": str(scratch / "system")}):
                with patch.object(runtime_probe, "run_bounded", side_effect=execute):
                    runtime_probe.run_cases(package, root, checks, "build", 19, build_check=True)
            self.assertEqual([row["id"] for row in checks], [
                f"build.{case}" for case in runtime_probe.BUILD_CASE_IDS
            ])
            self.assertTrue(all(row["status"] == "pass" for row in checks), checks)
            self.assertEqual(list((root / "documents").iterdir()), [])

    def test_offline_replay_checks_both_package_acls_before_running_cases(self):
        with tempfile.TemporaryDirectory() as directory:
            scratch = Path(directory)
            a, b = scratch / "搬送 one", scratch / "移設 two"
            report = scratch / "report.json"
            args = ["runtime_probe.py", "--arch", "arm64", "--report", str(report),
                    "--zip", str(scratch / "reviewed.zip"), "--sha256", "a" * 64,
                    "--package", str(a), "--package", str(b)]
            with (
                patch.object(sys, "argv", args),
                patch.object(runtime_probe, "require_native_environment"),
                patch.object(runtime_probe.ctypes, "WinDLL", create=True) as win_dll,
                patch.object(runtime_probe, "verify_archive") as verify_archive,
                patch.object(runtime_probe, "windows_write_access") as write_access,
                patch.object(runtime_probe, "validate_package",
                             side_effect=[None, ValueError("second package is writable")]) as validate,
                patch.object(runtime_probe, "run_cases") as run_cases,
                redirect_stdout(StringIO()),
            ):
                win_dll.return_value.IsUserAnAdmin.return_value = 0
                self.assertEqual(runtime_probe.main(), 1)
            run_cases.assert_not_called()
            self.assertEqual([call.args for call in validate.call_args_list], [
                (package, verify_archive.return_value, write_access.return_value) for package in (a, b)
            ])
            result = json.loads(report.read_bytes())
            self.assertEqual(result["mode"], "offline-replay")
            self.assertEqual(result["error"], "second package is writable")
            self.assertEqual(result["counts"], {"pass": 0, "fail": 0, "skip": 12})


if __name__ == "__main__":
    unittest.main()
