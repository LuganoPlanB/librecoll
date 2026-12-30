"""Portable fixture and report assertions with controlled Windows inputs."""

import base64
from contextlib import contextmanager
import ctypes
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch
from urllib.parse import unquote
from zipfile import ZipFile

import bounded_process
import offline_fixtures as runner
from test_pristine_probe import coff_header


def bundle(machine, *, omit=None, wrong_machine=None, empty=None):
    files = {path: b"controlled resource" for path in runner.REQUIRED_RESOURCES}
    files.update({
        runner.INDEX: coff_header(wrong_machine or machine),
        runner.QUERY: coff_header(machine),
        "python/recoll/_recoll.pyd": coff_header(machine),
        "python/recoll/__init__.py": b"controlled module",
        "python/recoll/recoll.py": b"controlled module",
        "Share/filters/python/python.exe": coff_header(machine),
        "Share/filters/python/python311.dll": coff_header(machine),
    })
    if omit:
        del files[omit]
    if empty:
        files[empty] = b""
    stream = io.BytesIO()
    with ZipFile(stream, "w") as archive:
        for name, data in files.items():
            archive.writestr(name, data)
    stream.seek(0)
    return stream


class FixtureRunnerTests(unittest.TestCase):
    def setUp(self):
        windows = patch.object(runner, "require_native_environment")
        acl = patch.object(runner, "windows_write_access", return_value=lambda *_: False)
        env = patch.dict(os.environ, {"SystemRoot": r"C:\Windows", "PYTHONPATH": "foreign"}, clear=True)
        self.addCleanup(windows.stop)
        self.addCleanup(acl.stop)
        self.addCleanup(env.stop)
        windows.start()
        self.acl = acl.start()
        env.start()

    def run_controlled(self, arch, *, absent=None, wrong_machine=None, empty=None,
                       query_failure=None, corrupt=False, writable=False):
        machine = runner.MACHINES[arch]
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            package = root / "installed bundle"
            work_root = root / "private workspace"
            work_root.mkdir()
            stream = bundle(machine, omit=absent, wrong_machine=wrong_machine, empty=empty)
            with ZipFile(stream) as archive:
                archive.extractall(package)
            if corrupt:
                (package / runner.ZIP_FILTER).write_text("edited after extraction")
            if writable:
                self.acl.return_value = lambda path, right: path == package and right == 0x0002
            report = runner.new_report(arch)
            indexed = {}

            def command(argv, *, cwd, env, timeout):
                docs = work_root / "documents"
                self.assertEqual(cwd, work_root / "work")
                self.assertEqual(timeout, 4)
                self.assertEqual(Path(argv[0]).parent, package)
                self.assertEqual(env["PATH"].split(os.pathsep)[0], str(package))
                self.assertNotIn("foreign", str(env))
                self.assertNotIn("RECOLL_DATADIR", env)
                self.assertEqual(Path(argv[2]), work_root / "profile")
                self.assertNotIn(package, Path(env["TEMP"]).parents)
                if Path(argv[0]).name == runner.INDEX:
                    self.assertEqual(argv[1:], ["-c", str(work_root / "profile")])
                    for fixture in runner.FIXTURES:
                        target = docs / fixture.filename
                        self.assertNotIn(fixture.token, fixture.filename + fixture.member)
                        if fixture.member:
                            with ZipFile(target) as archive:
                                text = archive.read(fixture.member)
                        else:
                            text = target.read_bytes()
                        self.assertIn(fixture.token.encode(), text)
                        indexed[fixture.token] = (target.as_uri(), fixture.member)
                    return subprocess.CompletedProcess(argv, 0, b"", b"")
                self.assertEqual(Path(argv[0]).name, runner.QUERY)
                self.assertEqual(argv[1:-1], [
                    "-c", str(work_root / "profile"), "-E", "-n", "0", "-F", "url ipath", "-N",
                ])
                token = argv[-1]
                url, member = indexed[token]
                fields = b"url " + base64.b64encode(unquote(url).encode()) + b" "
                if member:
                    fields += b"ipath " + base64.b64encode(member.encode()) + b" "
                header = b"Recoll query: (" + token.encode() + b")\r\n"
                output = header + b"1 results\r\n" + fields + b"\r\n"
                if token == runner.FIXTURES[-1].token:
                    if query_failure == "empty":
                        output = header + b"0 results\r\n"
                    elif query_failure == "wrong ipath":
                        output = header + b"1 results\r\n" + fields.split(b"ipath ")[0]
                        output += b"ipath " + base64.b64encode(b"first/entry.txt") + b" \r\n"
                    elif query_failure == "duplicate hit":
                        output = header + b"2 results\r\n" + (fields + b"\r\n") * 2
                return subprocess.CompletedProcess(argv, 0, output, b"")

            with patch.object(runner, "run_bounded", side_effect=command) as invocations:
                if runner.check_inputs(stream, package, machine, report):
                    runner.run_fixtures(package, work_root, report, 4)
            outcome = runner.finish_report(report)
            self.assertEqual(tuple(row["id"] for row in report["checks"]), runner.CHECK_IDS)
            self.assertEqual(json.loads(json.dumps(report))["arch"], arch)
            return outcome, report, invocations.call_count

    def test_good_bundle_requires_all_checks_on_both_targets(self):
        for arch in runner.MACHINES:
            with self.subTest(arch=arch):
                status, report, runs = self.run_controlled(arch)
                self.assertEqual(status, 0)
                self.assertEqual(report["counts"], {"pass": 8, "fail": 0, "skip": 0})
                self.assertEqual(runs, 5)
                self.assertEqual(report["checks"][-1]["hits"][0][1], "second/entry.txt")
                self.assertEqual(report["checks"][-1]["result_count"], 1)
                self.assertEqual(len(report["archive"]["sha256"]), 64)

    def test_missing_helper_and_empty_resource_block_indexing(self):
        for options, key, expected in (
            ({"absent": runner.ZIP_FILTER}, "missing", runner.ZIP_FILTER),
            ({"empty": "Share/magic.mgc"}, "empty", "Share/magic.mgc"),
        ):
            with self.subTest(key=key):
                status, report, runs = self.run_controlled("x86_64", **options)
                self.assertEqual(status, 1)
                self.assertEqual(report["checks"][1][key], [expected])
                self.assertEqual(report["checks"][1]["status"], "fail")
                self.assertEqual(runs, 0)

    def test_wrong_architecture_blocks_indexing(self):
        status, report, runs = self.run_controlled("x86_64", wrong_machine=runner.MACHINES["arm64"])
        self.assertEqual(status, 1)
        self.assertIn("expected machine 0x8664, found 0xaa64", report["checks"][0]["errors"][0])
        self.assertEqual(runs, 0)

    def test_writable_or_corrupted_package_blocks_indexing(self):
        for options, expected in (
            ({"corrupt": True}, "ZIP/package content mismatch"),
            ({"writable": True}, "writable package"),
        ):
            with self.subTest(expected=expected):
                status, report, runs = self.run_controlled("arm64", **options)
                self.assertEqual(status, 1)
                self.assertIn(expected, report["checks"][2]["error"])
                self.assertEqual(runs, 0)

    def test_empty_wrong_or_duplicate_query_hits_are_failures(self):
        for reason, count in (("empty", 0), ("wrong ipath", 1), ("duplicate hit", 2)):
            with self.subTest(reason=reason):
                status, report, runs = self.run_controlled("arm64", query_failure=reason)
                self.assertEqual(status, 1)
                self.assertEqual(report["checks"][-1]["status"], "fail")
                self.assertEqual(report["checks"][-1]["exit"], 0)
                self.assertEqual(report["checks"][-1]["result_count"], count)
                self.assertEqual(report["counts"], {"pass": 7, "fail": 1, "skip": 0})
                self.assertEqual(runs, 5)

    def test_parser_rejects_malformed_headers_counts_and_fields(self):
        url = b"url " + base64.b64encode(b"file:///C:/Test/document.txt") + b" \r\n"
        header = b"Recoll query: (saffroncaraway)\r\n"
        cases = (
            (b"", "expected Recoll query header"),
            (url, "expected Recoll query header"),
            (b"Recoll query: \r\n1 results\r\n" + url, "expected Recoll query header"),
            (header, "expected exact Recoll result count"),
            (header + b"1 result\r\n" + url, "expected exact Recoll result count"),
            (header + b"2 results\r\n" + url, "reported 2 results but emitted 1"),
            (header + b"1 results\r\n", "reported 1 results but emitted 0"),
            (header + b"1 results\r\nurl %%% \r\n", "invalid result field encoding"),
        )
        for output, diagnostic in cases:
            with self.subTest(diagnostic=diagnostic), self.assertRaisesRegex(ValueError, diagnostic):
                runner.query_hits(output)

    def test_expected_archive_digest_is_checked_before_zip_inspection(self):
        stream = io.BytesIO(b"no ZIP here")
        report = runner.new_report("x86_64")
        self.assertFalse(runner.check_inputs(stream, Path("unused"), runner.MACHINES["x86_64"],
                                             report, expected_sha256="0" * 64))
        self.assertEqual(report["checks"][0]["error"], "ZIP SHA-256 differs from expected digest")

    def test_cli_writes_report_for_wrong_machine_and_missing_helper(self):
        arch = "x86_64"
        machine = runner.MACHINES[arch]
        for options, failed in (
            ({"wrong_machine": runner.MACHINES["arm64"]}, "bundle.archive"),
            ({"omit": runner.ZIP_FILTER}, "bundle.resources"),
        ):
            with self.subTest(failed=failed), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                archive, report = root / "input.zip", root / "report.json"
                archive.write_bytes(bundle(machine, **options).getvalue())
                result = subprocess.run(
                    [sys.executable, "-B", runner.__file__, "--arch", arch, "--zip", archive,
                     "--package", root / "never opened", "--report", report],
                    capture_output=True, timeout=5,
                )
                self.assertEqual(result.returncode, 1, result.stderr)
                evidence = json.loads(report.read_bytes())
                self.assertEqual([row["id"] for row in evidence["checks"] if row["status"] == "fail"], [failed])
                self.assertTrue(all(row["status"] == "skip" for row in evidence["checks"][3:]))


class BoundedProcessTests(unittest.TestCase):
    def test_wrapper_starts_target_only_after_job_attachment(self):
        self.assertEqual(ctypes.sizeof(bounded_process.ExtendedLimits), 144)
        with tempfile.TemporaryDirectory() as directory:
            marker = Path(directory) / "attached"
            events = []

            @contextmanager
            def controlled_job():
                def attach(pid):
                    self.assertGreater(pid, 0)
                    marker.write_text("attached")
                    events.append("attach")

                yield attach
                events.append("close")

            command = [
                sys.executable, "-IBS", "-c",
                "import pathlib, sys; print(pathlib.Path(sys.argv[1]).read_text())", str(marker),
            ]
            with patch.object(bounded_process, "windows_job", controlled_job):
                result = bounded_process.run_bounded(
                    command, cwd=directory, env={**os.environ, "TEMP": directory}, timeout=5,
                )
            self.assertEqual(result.returncode, 0)
            self.assertEqual(result.stdout.strip(), b"attached")
            self.assertEqual(events, ["attach", "close"])

    def test_timeout_closes_job_before_settling_wrapper(self):
        events = []
        wrapper = Mock(pid=42, returncode=None)
        wrapper.poll.return_value = None

        def wait(*, timeout):
            events.append(("wait", timeout))
            if timeout == 1:
                raise subprocess.TimeoutExpired(["wrapper"], 1)

        wrapper.wait.side_effect = wait

        @contextmanager
        def controlled_job():
            yield lambda pid: events.append(("attach", pid))
            events.append(("close",))

        with (
            tempfile.TemporaryDirectory() as directory, patch.object(bounded_process, "windows_job", controlled_job),
            patch.object(bounded_process.subprocess, "Popen", return_value=wrapper),
            self.assertRaises(subprocess.TimeoutExpired),
        ):
            bounded_process.run_bounded(["fixture"], cwd=directory, env={"TEMP": directory}, timeout=1)
        self.assertEqual(events, [("attach", 42), ("wait", 1), ("close",), ("wait", 5)])
        wrapper.kill.assert_called_once()


if __name__ == "__main__":
    unittest.main()
