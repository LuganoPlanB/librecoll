"""Verify the offline build route and fail-closed native input preflight."""

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
from zipfile import ZipFile

import native_distribution as native


class NativeDistributionTests(unittest.TestCase):
    def test_isolated_input_lists_pin_a_native_toolchain(self):
        source = Path(native.__file__)
        for arch, suffix in (("x86_64", "amd64"), ("arm64", "arm64")):
            result = subprocess.run([sys.executable, "-IB", source, "inputs", "--arch", arch],
                                    check=True, capture_output=True, text=True)
            pins = json.loads(result.stdout)
            self.assertIn(f"python-3.11.9-{suffix}.zip", pins)
            self.assertIn(f"ninja-1.13.2-py3-none-win_{suffix}.whl", pins)
            self.assertIn("meson-1.7.2-py3-none-any.whl", pins)
            self.assertIn("llvm-mingw-20261215-ucrt-" + ("x86_64" if arch == "x86_64" else "aarch64") + ".zip",
                          pins)

    def test_missing_provisioning_is_reported_before_build(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            config = {"schema": 1, "architecture": "x86_64", **dict.fromkeys(native.LOCAL_PATHS, str(root))}
            config.update({"vcpkg": str(root / "absent-vcpkg"), "crt_terms": str(root / "absent-terms")})
            path = root / "config.json"
            path.write_bytes(native.json_bytes(config))
            output = root / "out.json"
            result = subprocess.run([sys.executable, "-IB", native.__file__, "probe",
                                     "--config", path, "--output", output],
                                    capture_output=True, text=True)
            self.assertEqual(result.returncode, 1)
            self.assertIn("vcpkg (", result.stderr)
            self.assertIn("crt_terms (", result.stderr)
            self.assertFalse(output.exists())

    def test_rejects_wrong_architecture_and_vcpkg_revision(self):
        with patch.object(native, "native_machine", return_value=native.MACHINES["arm64"]):
            with self.assertRaisesRegex(ValueError, "does not match x86_64"):
                native.inspect_inputs({"architecture": "x86_64"}, {})
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "vcpkg").mkdir()
            (root / "vcpkg/status").write_bytes(b"fixture")
            (root / "vcpkg.json").write_text('{"builtin-baseline":"expected"}', encoding="utf-8")
            paths = {"source": root, "msvc": root, "sdk": root, "git": root, "vcpkg": root,
                     "installed": root / "x64-windows-release"}
            with (patch.object(native, "native_machine", return_value=native.MACHINES["x86_64"]),
                  patch.object(native, "git_read", side_effect=["", "", "unexpected"])):
                with self.assertRaisesRegex(ValueError, "builtin-baseline"):
                    native.inspect_inputs({"architecture": "x86_64", "sdk_version": "10.0.26100.0"}, paths)

    def test_child_environment_preserves_windows_loader_root(self):
        source = Path.cwd()
        paths = {key: source for key in ("installed", "sdk", "msvc", "python_dev")}
        with patch.dict(os.environ, {"SystemRoot": str(source), "RECOLL_CONFDIR": "ambient"}, clear=True):
            environment = native.build_environment(
                paths, {"architecture": "x86_64", "sdk_version": "10.0.26100.0", "msvc_version": "fixture"},
                source / "scratch",
            )
        self.assertEqual(environment["SystemRoot"], str(source))
        self.assertEqual(environment["WINDIR"], str(source))
        self.assertEqual(environment["PATH"].split(os.pathsep)[0], str(source))
        self.assertNotIn("RECOLL_CONFDIR", environment)

    def test_child_host_detection_uses_validated_native_architecture(self):
        source = Path.cwd()
        paths = {key: source for key in ("installed", "sdk", "msvc", "python_dev")}
        for arch, machine in (("x86_64", "AMD64"), ("arm64", "ARM64")):
            with self.subTest(arch=arch):
                with patch.dict(os.environ, {"SystemRoot": str(source), "PROCESSOR_ARCHITECTURE": "x86",
                                             "PROCESSOR_ARCHITEW6432": "AMD64"}, clear=True):
                    environment = native.build_environment(
                        paths, {"architecture": arch, "sdk_version": "10.0.26100.0", "msvc_version": "fixture"},
                        source / "scratch",
                    )
                self.assertEqual(environment["PROCESSOR_ARCHITECTURE"], machine)
                self.assertNotIn("PROCESSOR_ARCHITEW6432", environment)

    def test_prepared_python_must_match_the_locked_archive(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            archive = root / "input.zip"
            headers = "Include/cpython/tupleobject.h"
            with ZipFile(archive, "w") as source:
                source.writestr("python.exe", b"pinned interpreter")
                source.writestr(headers, b"pinned header")
            pinned_sha = native.sha256(archive)
            development = root / "python-dev"
            with patch.object(native, "python_dev_archive", side_effect=lambda *args: ZipFile(archive)):
                native.prepare_python(root, "x86_64", development)
                self.assertEqual(native.verify_python_dev(root, "x86_64", development),
                                 native.tree_digest(development))
                (development / "unexpected.pth").write_bytes(b"unexpected")
                (development / headers).write_bytes(b"altered header")
                with self.assertRaisesRegex(ValueError, "tupleobject.h, unexpected.pth"):
                    native.verify_python_dev(root, "x86_64", development)
            self.assertEqual(native.sha256(archive), pinned_sha)

    def test_build_dispatches_offline_staging_and_keeps_distinct_receipts(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            immutable = root / "source"
            immutable.mkdir()
            paths = dict.fromkeys(native.LOCAL_PATHS, immutable)
            lock = b"reviewed controlled input lock"
            receipt = {"architecture": "arm64", "source_revision": "a" * 40, "source_tree": "b" * 40,
                       "candidate_worktree": True, "msvc_version": "fixture",
                       "trees": {"python_dev": native.tree_digest(immutable)}}

            def controlled_run(argv, **kwargs):
                if Path(argv[2]).name == "stage_runtime.py":
                    package = Path(argv[argv.index("--output") + 1])
                    package.mkdir()
                    (package / "fixture.txt").write_bytes(b"controlled staged payload")
                elif Path(argv[2]).name in ("ocr_pack.py", "specialist_pack.py"):
                    archive = Path(argv[argv.index("--output") + 1])
                    with ZipFile(archive, "w") as package:
                        package.writestr("fixture.txt", b"controlled overlay")
                elif Path(argv[2]).name == "distribution_audit.py":
                    package = Path(argv[argv.index("--packages") + 1])
                    output = Path(argv[argv.index("--output") + 1])
                    output.write_bytes(native.json_bytes({"archives": {
                        path.name: native.sha256(path) for path in package.glob("*.zip")
                    }}))

            with (patch.object(native, "build_environment", return_value={}),
                  patch.object(native, "extract_tools", return_value=(Path("meson.py"), Path("llvm-readobj.exe"))),
                  patch.object(native, "reconstruct_source", return_value=receipt["source_tree"]),
                  patch.object(native.subprocess, "run", side_effect=controlled_run) as called):
                for name in ("first", "second"):
                    native.build(paths, receipt, root / name, lock)
                self.assertEqual(called.call_count, 16)
                calls = [call.args[0] for call in called.call_args_list[:8]]
                self.assertIn("nodownload", calls[0])
                self.assertIn(root / "first/build", calls[0])
                self.assertIn(immutable / "src", calls[0])
                self.assertTrue(all(call.args[0][0] == immutable / "python.exe" for call in called.call_args_list))
                self.assertIn("--crt-terms", calls[2])
                self.assertIn("--crt-redist-list", calls[2])
                self.assertTrue(all("--acquire" not in argv for argv in calls))
            first, second = [json.loads((root / name / "packages/native-build.json").read_bytes())
                             for name in ("first", "second")]
            self.assertEqual(first["archives"], second["archives"])
            self.assertEqual(len(first["archives"]), 5)
            self.assertEqual(first["input_lock_sha256"], second["input_lock_sha256"])
            self.assertNotEqual(first["build_id"], second["build_id"])
            self.assertEqual(list(immutable.iterdir()), [])
