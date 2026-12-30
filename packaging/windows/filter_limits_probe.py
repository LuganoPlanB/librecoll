#!/usr/bin/env python3
"""Verify archive limits, worker cleanup, and recovery in a disposable profile."""

import argparse
from contextlib import nullcontext
from datetime import datetime, timezone
import ctypes
import gzip
from io import BytesIO
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import tempfile
import time
from zipfile import BadZipFile, ZIP_DEFLATED, ZipFile

if sys.flags.isolated and __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent))

from archive_inputs import ARCHIVE_TOOLS, SEVENZIP
from bounded_process import run_bounded, windows_job
from offline_fixtures import query_hits
from pdf_fixtures import text_pdf
from pristine_probe import INDEX, MACHINES, QUERY, isolated_profile, require_native_environment
from runtime_probe import validate_offline_relocations


GOOD = "filterrecoveryturnstone"
DENIED = "archiveunprocessedkinglet"
WORKER = "RECOLL-LIMIT-WORKER "
CASES = {
    "oversized": "expanded-byte limit",
    "bytes": "expanded-byte limit",
    "entries": "entry limit",
    "depth": "nesting depth",
    "malformed": "ZIP open failed",
    "encrypted": "7z member extraction failed",
    "path": "unsafe archive member path",
    "metadata-only": "expanded-byte limit",
    "metadata-mixed": "expanded-byte limit",
    "metadata-exact": None,
    "pdf-attachment": "expanded-byte limit",
    "stream-oversized": "expanded-byte limit",
    "stream-malformed": "decompression failed",
    "timeout-exec": "item time limit",
    "timeout-execm": "item time limit",
}


def still_running(pid):
    if sys.platform == "win32":
        from ctypes import wintypes

        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        kernel.OpenProcess.restype = wintypes.HANDLE
        kernel.GetExitCodeProcess.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
        kernel.CloseHandle.argtypes = [wintypes.HANDLE]
        process = kernel.OpenProcess(0x1000, False, pid)
        if not process:
            if ctypes.get_last_error() == 87:
                return False
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            result = wintypes.DWORD()
            if not kernel.GetExitCodeProcess(process, ctypes.byref(result)):
                raise ctypes.WinError(ctypes.get_last_error())
            return result.value == 259  # STILL_ACTIVE
        finally:
            kernel.CloseHandle(process)
    if Path("/proc").is_dir():
        try:
            stat = Path(f"/proc/{pid}/stat").read_text()
        except FileNotFoundError:
            return False
        return stat.rsplit(") ", 1)[1][0] != "Z"
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    return True


def check_worker_cleanup(logfile, temp):
    signals = [json.loads(line[len(WORKER):]) for line in logfile.read_text(encoding="utf-8").splitlines()
               if line.startswith(WORKER)]
    if len(signals) != 1:
        raise ValueError("the worker and its descendant did not both start")
    marker = signals[0]
    root = Path(marker["workspace"])
    if root == temp or not root.is_relative_to(temp):
        raise ValueError("the worker ran outside its private temporary directory")
    if root.exists() or any(still_running(pid) for pid in marker["pids"]):
        raise ValueError("the filter kept temporary files or processes after timeout")


def worker(args):
    mode, logfile, temp = args[:3]
    if mode.startswith("metadata"):
        token = DENIED.encode("ascii")
        if mode == "metadata-only":
            frames = [(token.ljust(1700), b"", True)]
        elif mode == "metadata-exact":
            # 1014 metadata bytes + 10 MIME bytes. Empty EOF framing is free.
            frames = [(token.ljust(1014), b"", True)]
        else:
            frames = [(b"a " * 100, b"b " * 125, False), (token.ljust(800), b"", True)]
        for title, body, last in frames:
            if last:
                sys.stdout.buffer.write(b"Eofnext: 0\n")
            for name, value in ((b"Mimetype", b"text/plain"), (b"Title", title), (b"Document", body)):
                sys.stdout.buffer.write(name + b": " + str(len(value)).encode("ascii") + b"\n" + value)
            sys.stdout.buffer.write(b"\n")
        sys.stdout.buffer.flush()
        return 0
    if mode == "witness":
        check_worker_cleanup(Path(logfile), Path(temp))
        print(GOOD)
        return 0
    workspace = Path(tempfile.gettempdir()).resolve()
    if workspace != Path.cwd().resolve():
        raise ValueError("filter working and temporary directories disagree")
    (workspace / "scratch.txt").write_text("temporary filter data", encoding="ascii")
    with subprocess.Popen(
        [sys.executable, "-IB", "-c", "import time; print('ready', flush=True); time.sleep(20)"],
        stdout=subprocess.PIPE,
    ) as child:
        if child.stdout.readline().strip() != b"ready":
            raise ValueError("test descendant did not start")
        print(WORKER + json.dumps({"workspace": str(workspace), "pids": [os.getpid(), child.pid]}),
              file=sys.stderr, flush=True)
        if mode == "timeout-execm":
            # Hold a partial answer, exercising the body-read watchdog.
            sys.stdout.buffer.write(b"Document: 64\npartial")
            sys.stdout.buffer.flush()
        child.wait(timeout=21)
    return 1


def write_zip(output, contents):
    with ZipFile(output, "w", compression=ZIP_DEFLATED) as archive:
        for name, data in contents.items():
            archive.writestr(name, data)


def inner_zip(contents):
    output = BytesIO()
    write_zip(output, contents)
    return output.getvalue()


def generate_case(case, documents, work):
    target = documents / "bad.zip"
    token = (DENIED + "\n").encode("ascii")
    padding = b"x" * (20 * 1024)
    if case == "malformed":
        target.write_bytes(b"PK\x03\x04" + token)
    elif case == "path":
        write_zip(target, {"../alias.txt": token})
    elif case == "oversized":
        write_zip(target, {"large.txt": token + padding * 3})
    elif case == "bytes":
        write_zip(target, {"first.zip": inner_zip({"first.txt": padding}),
                           "second.zip": inner_zip({"second.txt": token + padding})})
    elif case == "entries":
        write_zip(target, {"first.zip": inner_zip({"one.txt": b"a", "two.txt": b"b"}),
                           "second.zip": inner_zip({"three.txt": token, "four.txt": b"c"})})
    elif case == "depth":
        write_zip(target, {"inner.zip": inner_zip({"deep.txt": token})})
    elif case == "encrypted":
        target = documents / "bad.7z"
        (work / "document.txt").write_bytes(token)
    elif case.startswith("metadata"):
        target = documents / "bad.metadata"
        target.write_bytes(b"synthetic extraction response\n")
    elif case == "pdf-attachment":
        target = documents / "bad.pdf"
        target.write_bytes(text_pdf(token + padding))
    elif case.startswith("stream-"):
        target = documents / "bad.txt.gz"
        compressed = gzip.compress(token + padding, mtime=0)
        target.write_bytes(compressed if case == "stream-oversized" else compressed[:22])
    else:
        target = documents / "bad.stall"
        target.write_bytes(token)
    return target


def start_cancel_index(arguments, *, cwd, env, log, flags):
    return subprocess.Popen(arguments, cwd=cwd, env=env, stdin=subprocess.PIPE, stdout=log, stderr=log,
                            creationflags=flags)


def run_cancelled(package, root, checks, label, timeout):
    root.mkdir()
    profile, documents, work, env = isolated_profile(root, package)
    logfile = root / "worker.log"
    temp = Path(env["TEMP"])
    target = generate_case("cancel", documents, work)
    command = f'"{Path(sys.executable).as_posix()}" -IB "{Path(__file__).resolve().as_posix()}"'
    with (profile / "recoll.conf").open("a", encoding="utf-8") as file:
        file.write(f"filtermaxseconds = 60\nhandlerlogfilename = {logfile.as_posix()}\n")
    (profile / "mimemap").write_text(".stall = application/x-limit-stall\n", encoding="utf-8")
    (profile / "mimeconf").write_text(
        f'[index]\napplication/x-limit-stall = execm {command} --worker timeout-execm '
        f'"{logfile.as_posix()}" "{temp.as_posix()}"\n', encoding="utf-8",
    )
    arguments = list(map(str, (package / INDEX, "-c", profile, "-i")))
    row = {"id": f"{label}.cancel.index", "argv": arguments, "exit": None}
    native = sys.platform == "win32"
    group = subprocess.CREATE_NEW_PROCESS_GROUP if native else 0
    process = None
    output = root / "index.log"
    try:
        with output.open("wb") as stream, (windows_job() if native else nullcontext()) as attach:
            process = start_cancel_index(arguments, cwd=work, env=env, log=stream, flags=group)
            if native:
                attach(process.pid)
            process.stdin.write(target.as_posix().encode("utf-8") + b"\n")
            process.stdin.close()
            deadline = time.monotonic() + min(timeout, 12)
            while (
                process.poll() is None and time.monotonic() < deadline and
                (not logfile.exists() or WORKER.encode() not in logfile.read_bytes())
            ):
                time.sleep(0.02)
            if process.poll() is not None or not logfile.exists() or WORKER.encode() not in logfile.read_bytes():
                raise ValueError("the cancellation worker never reached its hold point")
            process.send_signal(signal.CTRL_BREAK_EVENT if native else signal.SIGINT)
            row["exit"] = process.wait(timeout=timeout)
            # Inspect before the outer replay job closes, so its fallback
            # cleanup cannot hide survivors of the indexer's cancellation.
            check_worker_cleanup(logfile, temp)
        if b"registering stop request" not in output.read_bytes():
            raise ValueError("the indexer did not report cancellation")
    except (OSError, ValueError, subprocess.TimeoutExpired) as error:
        row["error"] = str(error)
    finally:
        if process is not None and process.poll() is None:
            process.kill()
            process.wait(timeout=5)
        if output.exists():
            row["stderr"] = output.read_text(encoding="utf-8", errors="replace")
    row["status"] = "fail" if "error" in row else "pass"
    checks.append(row)


def run_limits(package, root, checks, label, timeout):
    root.mkdir()
    for case, reason in CASES.items():
        scenario = root / case
        scenario.mkdir()
        profile, documents, work, env = isolated_profile(scenario, package)
        target = generate_case(case, documents, work)
        good = documents / ("good.witness" if case.startswith("timeout") else "good.txt")
        good.write_text(GOOD + "\n", encoding="ascii")
        logfile = scenario / "worker.log"
        temp = Path(env["TEMP"])
        config = "idxloglevel = 4\nidxlogfilename = stderr\n"
        if case in ("bytes", "oversized"):
            config += "filtermaxexpandedkbs = 32\n"
        if case in ("pdf-attachment", "stream-oversized"):
            config += "filtermaxexpandedkbs = 16\n"
        if case.startswith("metadata"):
            config += "filtermaxexpandedkbs = 1\n"
            command = f'"{Path(sys.executable).as_posix()}" -IB "{Path(__file__).resolve().as_posix()}"'
            (profile / "mimemap").write_text(".metadata = application/x-limit-metadata\n", encoding="utf-8")
            (profile / "mimeconf").write_text(
                f'[index]\napplication/x-limit-metadata = execm {command} --worker {case} '
                f'"{logfile.as_posix()}" "{temp.as_posix()}"\n', encoding="utf-8",
            )
        if case == "entries":
            config += "filtermaxentries = 4\n"
        if case == "depth":
            config += "filtermaxdepth = 2\n"
        if case.startswith("timeout"):
            config += f"filtermaxseconds = 3\nhandlerlogfilename = {logfile.as_posix()}\n"
            command = f'"{Path(sys.executable).as_posix()}" -IB "{Path(__file__).resolve().as_posix()}"'
            worker_args = f'"{logfile.as_posix()}" "{temp.as_posix()}"'
            (profile / "mimemap").write_text(
                ".stall = application/x-limit-stall\n.witness = application/x-limit-witness\n", encoding="utf-8",
            )
            (profile / "mimeconf").write_text(
                f"[index]\napplication/x-limit-stall = {case.split('-')[1]} "
                f"{command} --worker {case} {worker_args};mimetype=text/plain\n"
                f"application/x-limit-witness = exec {command} --worker witness {worker_args};mimetype=text/plain\n",
                encoding="utf-8",
            )
        with (profile / "recoll.conf").open("a", encoding="utf-8") as file:
            file.write(config)

        def run(test_id, arguments, verify):
            row = {"id": f"{label}.{case}.{test_id}", "argv": list(map(str, arguments)), "exit": None}
            try:
                result = run_bounded(row["argv"], cwd=work, env=env, timeout=timeout)
                row.update(exit=result.returncode, stdout=result.stdout.decode("utf-8", "replace"),
                           stderr=result.stderr.decode("utf-8", "replace"))
                verify(result)
            except (OSError, ValueError, subprocess.TimeoutExpired) as error:
                row["error"] = str(error)
            row["status"] = "fail" if "error" in row else "pass"
            checks.append(row)
            return row["status"] == "pass"

        if case == "encrypted":
            def validate_generation(result):
                if result.returncode or not target.is_file():
                    raise ValueError("could not generate the encrypted test archive")

            if not run("fixture", [
                package / ARCHIVE_TOOLS / SEVENZIP, "a", "-t7z", "-pfixture-only",
                "--", target, "document.txt",
            ], validate_generation):
                continue

        def validate_index(result):
            detail = (result.stdout + result.stderr).decode("utf-8", "replace")
            if reason is None:
                if result.returncode or "RECFILTERROR" in detail:
                    raise ValueError("the exact-budget item was rejected")
            elif result.returncode not in (0, 1) or reason not in detail or target.name not in detail:
                raise ValueError(f"index did not diagnose {reason} for {target.name}")
            if list(temp.rglob("scratch.txt")):
                raise ValueError("index left temporary filter data")
            if case == "path" and next(scenario.rglob("alias.txt"), None) is not None:
                raise ValueError("index materialized an unsafe archive member")
            if case.startswith("timeout"):
                check_worker_cleanup(logfile, temp)

        run("index", [package / INDEX, "-c", profile, "-i", target, good], validate_index)
        target_hit = (1, [(target.as_posix().lstrip("/").casefold(), "")])
        for kind, token, expected in (
            ("exact" if reason is None else "denied", DENIED, target_hit if reason is None else (0, [])),
            ("recovery", GOOD, (1, [(good.as_posix().lstrip("/").casefold(), "")])),
        ):
            def validate_query(result):
                if result.returncode or query_hits(result.stdout) != expected:
                    raise ValueError(f"unexpected {kind} query result")

            run(kind, [package / QUERY, "-c", profile, "-E", "-n", "0", "-F", "url ipath", "-N", token],
                validate_query)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--arch", required=True, choices=MACHINES)
    parser.add_argument("--package", required=True, action="append", type=Path)
    parser.add_argument("--zip", required=True, type=Path)
    parser.add_argument("--sha256", required=True)
    parser.add_argument("--report", required=True, type=Path)
    parser.add_argument("--timeout", type=int, default=45)
    args = parser.parse_args()
    packages = [path.resolve() for path in args.package]
    if len(packages) != 2 or not re.fullmatch(r"[a-fA-F0-9]{64}", args.sha256) or args.timeout < 10:
        parser.error("provide two package directories, the ZIP SHA-256, and at least 10 seconds per command")
    if any(args.report.resolve().is_relative_to(path) for path in packages):
        parser.error("the report must be outside the package directories")
    checks = []
    report = {
        "schema": 1, "arch": args.arch, "zip": str(args.zip.resolve()), "zip_sha256": args.sha256.lower(),
        "observed_at": datetime.now(timezone.utc).isoformat(), "packages": list(map(str, packages)), "checks": checks,
    }
    try:
        machine = MACHINES[args.arch]
        require_native_environment(machine)
        validate_offline_relocations(packages, args.zip, report["zip_sha256"], machine)
        with tempfile.TemporaryDirectory(prefix="recoll-filter-limits-") as directory:
            for slot, package in enumerate(packages, 1):
                label = f"relocation-{slot}"
                run_limits(package, Path(directory) / label, checks, label, args.timeout)
                run_cancelled(package, Path(directory) / f"{label}-cancel", checks, label, args.timeout)
    except (OSError, ValueError, BadZipFile, RuntimeError) as error:
        report["error"] = str(error)
    expected = 2 * (len(CASES) * 3 + 2)
    passed = sum(row["status"] == "pass" for row in checks)
    report["counts"] = {"pass": passed, "fail": len(checks) - passed, "skip": expected - len(checks)}
    args.report.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return 0 if not report.get("error") and passed == expected else 1


if __name__ == "__main__":
    if sys.argv[1:2] == ["--worker"]:
        sys.exit(worker(sys.argv[2:]))
    sys.exit(main())
