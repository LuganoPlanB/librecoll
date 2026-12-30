"""Portable assertions using synthetic ZIP bytes and controlled subprocesses."""

import io
import os
from pathlib import Path
import stat
import struct
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from zipfile import ZipFile

import pristine_probe as probe


def coff_header(machine):
    dos = bytearray(64)
    dos[:2] = b"MZ"
    struct.pack_into("<I", dos, 60, len(dos))
    return dos + struct.pack("<4sH18x", b"PE\0\0", machine)


def build_zip(machine, **overrides):
    binary = coff_header(machine)
    files = {
        probe.INDEX: binary,
        probe.QUERY: binary,
        "python/recoll/_recoll.pyd": binary,
        "python/recoll/__init__.py": b"synthetic module",
        "python/recoll/recoll.py": b"synthetic module",
        "README-windows-build.txt": b"synthetic ZIP",
        "docs/FAQ.txt": b"synthetic docs",
        **{f"sampleconf/{name}": b"synthetic config" for name in probe.CONFIG},
        **overrides,
    }
    buffer = io.BytesIO()
    with ZipFile(buffer, "w") as archive:
        for path, data in files.items():
            archive.writestr(path, data)
    return ZipFile(buffer)


class PristineProbeTests(unittest.TestCase):
    def test_inventory_preserves_known_missing_resources_on_both_targets(self):
        for architecture, machine in probe.MACHINES.items():
            with self.subTest(architecture=architecture), build_zip(machine) as archive:
                report = probe.inspect_archive(archive, machine)
                self.assertEqual(report["errors"], [])
                self.assertIn("Share/examples/recoll.conf", report["missing_runtime_resources"])
                self.assertIn("Share/magic.mgc", report["missing_runtime_resources"])
                self.assertEqual(report["extensions"], ["python/recoll/_recoll.pyd"])
                self.assertEqual(len(report["files"]), len(probe.CONFIG) + 7)
                self.assertTrue(all(len(row["sha256"]) == 64 for row in report["files"]))

    def test_wrong_machine_or_invalid_pe_is_an_error(self):
        machine = probe.MACHINES["arm64"]
        replacements = {probe.INDEX: coff_header(probe.MACHINES["x86_64"]), probe.QUERY: b"bad"}
        with build_zip(machine, **replacements) as archive:
            errors = probe.inspect_archive(archive, machine)["errors"]
        self.assertEqual(len(errors), 2)
        self.assertIn("expected machine 0xaa64, found 0x8664", errors[0])
        self.assertIn("missing DOS header", errors[1])

    def test_compares_source_members_and_requires_source_files(self):
        machine = probe.MACHINES["x86_64"]
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            sampleconf = root / "src/sampleconf"
            sampleconf.mkdir(parents=True)
            docs = root / "docs"
            docs.mkdir()
            python_modules = root / probe.PYTHON_SOURCE
            python_modules.mkdir(parents=True)
            for name in ("__init__.py", "recoll.py", "rclextract.py"):
                (python_modules / name).write_bytes(b"synthetic module")
            (python_modules / "conftree.py").write_bytes(b"pristine conftree")
            for name in probe.CONFIG:
                (sampleconf / name).write_bytes(b"synthetic config")
            (sampleconf / "mimeconf").write_bytes(b"line\n")
            (docs / "FAQ.txt").write_bytes(b"more synthetic docs")
            (docs / "missing.txt").write_bytes(b"extra source file")
            with build_zip(machine, **{
                "sampleconf/mimeconf": b"line\r\n",
                "python/recoll/conftree.py": b"changed conftree",
                "python/recoll/extra.py": b"unrecognized module",
            }) as archive:
                report = probe.inspect_archive(archive, machine, source=root)
        self.assertEqual(report["errors"], [
            "docs/FAQ.txt: differs from the pristine source",
            "python/recoll/conftree.py: differs from the pristine source",
            "python/recoll/extra.py: differs from the pristine source",
            "missing docs/missing.txt", "missing python/recoll/rclextract.py",
        ])
        rows = {row["path"]: row for row in report["files"]}
        self.assertEqual(rows["sampleconf/mimeconf"]["source_match"], "line-endings")

    def test_rejects_unsafe_and_duplicate_members(self):
        machine = probe.MACHINES["arm64"]
        for name in ("../escape", "C:/escape", "recollindex.exe:stream", "RECOLLINDEX.EXE", "aux.txt"):
            with self.subTest(name=name), build_zip(machine, **{name: b"bad"}) as archive:
                with self.assertRaises(ValueError):
                    probe.inspect_archive(archive, machine)

    def test_native_preflight_rejects_writable_or_mismatched_package(self):
        machine = probe.MACHINES["x86_64"]
        scenarios = {
            "writable root": "writable package: write data/add file",
            "writable file": "writable package: append data/add subdirectory",
            "writable parent": "writable package: parent permits deleting",
            "changed bytes": "ZIP/package content mismatch",
            "extra file": "unexpected package file",
            "extra directory": "unexpected package directory",
            "missing file": "ZIP/package entries missing",
            "hard link": "non-regular file or hard link",
            "reparse point": "link or reparse point",
        }
        for scenario, diagnostic in scenarios.items():
            with (
                self.subTest(scenario=scenario), tempfile.TemporaryDirectory() as directory,
                build_zip(machine) as archive, patch.object(probe, "native_machine", return_value=(0, machine)),
                patch.object(probe.sys, "version_info", (3, 11)),
                patch.object(probe.subprocess, "run") as process,
            ):
                root = Path(directory).resolve()
                package = root / "baseline package"
                archive.extractall(package)
                program = package / probe.INDEX
                info = probe.inspect_archive(archive, machine)
                if scenario == "changed bytes":
                    program.write_bytes(b"\0" * program.stat().st_size)
                if scenario == "extra file":
                    (package / "extra.txt").touch()
                if scenario == "extra directory":
                    (package / "extra").mkdir()
                if scenario == "missing file":
                    program.unlink()
                if scenario == "hard link":
                    os.link(program, root / "second-name.exe")

                permitted = {
                    "writable root": (package, 0x0002),
                    "writable file": (program, 0x0004),
                    "writable parent": (package.parent, probe.FILE_DELETE_CHILD),
                }.get(scenario)
                real_stat = Path.lstat

                def lstat(path):
                    if scenario == "reparse point" and path == program:
                        return SimpleNamespace(
                            st_mode=stat.S_IFREG, st_file_attributes=stat.FILE_ATTRIBUTE_REPARSE_POINT,
                        )
                    return real_stat(path)

                with (
                    patch.object(probe, "windows_write_access", return_value=lambda path, right: (path, right) == permitted),
                    patch.object(Path, "lstat", lstat), self.assertRaisesRegex(ValueError, diagnostic),
                ):
                    probe.native_cases(package, machine, root, info, 5, [])
                process.assert_not_called()
                self.assertFalse((root / "profile").exists())

    def test_native_baseline_requires_result_from_the_fixture(self):
        machine = probe.MACHINES["x86_64"]
        for query_result in ("fixture", "empty", "wrong"):
            with (
                self.subTest(query_result=query_result), build_zip(machine) as archive,
                tempfile.TemporaryDirectory() as directory,
                patch.object(probe, "native_machine", return_value=(0, machine)),
                patch.object(probe, "windows_write_access", return_value=lambda *_: False),
                patch.object(probe.sys, "version_info", (3, 11)),
                patch.dict(os.environ, {"SystemRoot": r"C:\Windows"}, clear=True),
            ):
                root = Path(directory).resolve()
                package = root / "baseline package"
                archive.extractall(package)
                fixture = root / "documents" / probe.TEXT_NAME
                cases = []

                def controlled_run(args, *, cwd, env, capture_output, timeout):
                    self.assertEqual(cwd, root / "work")
                    self.assertEqual(timeout, 5)
                    self.assertNotIn("RECOLL_DATADIR", env)
                    self.assertEqual(env["USERPROFILE"], str(root / "home"))
                    self.assertEqual(env["PATH"].split(os.pathsep)[0], str(root / "baseline package"))
                    self.assertTrue(capture_output)
                    if args[-1] == "-h":
                        return subprocess.CompletedProcess(args, 1, args[0].stem.encode() + b" -c ", b"")
                    if args[1] == "-IBS":
                        return subprocess.CompletedProcess(args, 0, b"3.11.9\n", b"")
                    if args[0].name == probe.INDEX:
                        self.assertEqual(fixture.read_text(), probe.TEXT_TOKEN + "\n")
                        self.assertNotIn(probe.TEXT_TOKEN, str(fixture))
                        config = (root / "profile/recoll.conf").read_text()
                        self.assertIn(f'cachedir = {(root / "profile/cache").as_posix()}\n', config)
                        self.assertTrue((root / "profile/cache").is_dir())
                        return subprocess.CompletedProcess(args, 0, b"", b"")
                    self.assertEqual(args[-1], probe.TEXT_TOKEN)
                    output = {
                        "fixture": fixture.as_uri() + "\n",
                        "empty": "",
                        "wrong": fixture.with_name("wrong.txt").as_uri() + "\n",
                    }[query_result]
                    return subprocess.CompletedProcess(args, 0, output.encode(), b"")

                info = probe.inspect_archive(archive, machine)
                with patch.object(probe.subprocess, "run", side_effect=controlled_run):
                    probe.native_cases(package, machine, root, info, 5, cases)
                self.assertEqual(tuple(row["id"] for row in cases), probe.NATIVE_CASES)
                self.assertTrue(all(row["status"] == "pass" for row in cases[:-1]))
                self.assertEqual(cases[-1]["status"], "pass" if query_result == "fixture" else "fail")


if __name__ == "__main__":
    unittest.main()
