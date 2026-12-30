"""Run a Windows command inside a kill-on-close job."""

from contextlib import contextmanager
import ctypes
from ctypes import wintypes
import subprocess
import sys
import tempfile
import time


class BasicLimits(ctypes.Structure):
    _fields_ = [
        ("process_time", ctypes.c_int64), ("job_time", ctypes.c_int64),
        ("flags", ctypes.c_uint32),
        ("min_working_set", ctypes.c_size_t), ("max_working_set", ctypes.c_size_t),
        ("active_process_limit", ctypes.c_uint32), ("affinity", ctypes.c_size_t),
        ("priority", ctypes.c_uint32), ("scheduling_class", ctypes.c_uint32),
    ]


class ExtendedLimits(ctypes.Structure):
    _fields_ = [
        ("basic", BasicLimits),
        ("io_counters", ctypes.c_uint64 * 6),
        ("process_memory", ctypes.c_size_t), ("job_memory", ctypes.c_size_t),
        ("peak_process_memory", ctypes.c_size_t), ("peak_job_memory", ctypes.c_size_t),
    ]


class BasicAccounting(ctypes.Structure):
    _fields_ = [
        ("user_time", ctypes.c_int64), ("kernel_time", ctypes.c_int64),
        ("period_user_time", ctypes.c_int64), ("period_kernel_time", ctypes.c_int64),
        ("page_faults", ctypes.c_uint32), ("total_processes", ctypes.c_uint32),
        ("active_processes", ctypes.c_uint32), ("terminated_processes", ctypes.c_uint32),
    ]


@contextmanager
def windows_job():
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.CreateJobObjectW.argtypes = [ctypes.c_void_p, wintypes.LPCWSTR]
    kernel.CreateJobObjectW.restype = wintypes.HANDLE
    kernel.SetInformationJobObject.argtypes = [
        wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD,
    ]
    kernel.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    kernel.OpenProcess.restype = wintypes.HANDLE
    kernel.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
    kernel.TerminateJobObject.argtypes = [wintypes.HANDLE, wintypes.UINT]
    kernel.QueryInformationJobObject.argtypes = [
        wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD, ctypes.c_void_p,
    ]
    kernel.CloseHandle.argtypes = [wintypes.HANDLE]

    job = kernel.CreateJobObjectW(None, None)
    if not job:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        limits = ExtendedLimits()
        limits.basic.flags = 0x2000  # JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        if not kernel.SetInformationJobObject(job, 9, ctypes.byref(limits), ctypes.sizeof(limits)):
            raise ctypes.WinError(ctypes.get_last_error())

        def attach(pid):
            process = kernel.OpenProcess(0x0101, False, pid)  # SET_QUOTA | TERMINATE
            if not process:
                raise ctypes.WinError(ctypes.get_last_error())
            try:
                if not kernel.AssignProcessToJobObject(job, process):
                    raise ctypes.WinError(ctypes.get_last_error())
            finally:
                kernel.CloseHandle(process)

        try:
            yield attach
        finally:
            if not kernel.TerminateJobObject(job, 1):
                raise ctypes.WinError(ctypes.get_last_error())
            accounting = BasicAccounting()
            deadline = time.monotonic() + 5
            while True:
                if not kernel.QueryInformationJobObject(job, 1, ctypes.byref(accounting),
                                                        ctypes.sizeof(accounting), None):
                    raise ctypes.WinError(ctypes.get_last_error())
                if accounting.active_processes == 0:
                    break
                if time.monotonic() >= deadline:
                    raise ValueError("Windows job did not settle within 5 seconds")
                time.sleep(0.02)
    finally:
        kernel.CloseHandle(job)


# Wait for job assignment before starting the process under test.
LAUNCH = (
    "import subprocess, sys; "
    "sys.exit(subprocess.call(sys.argv[1:], stdin=subprocess.DEVNULL) "
    "if sys.stdin.buffer.read(1) == b'1' else 125)"
)
OUTPUT_LIMIT = 1024 * 1024


def run_bounded(args, *, cwd, env, timeout):
    """Return bounded output and terminate all job processes on exit."""
    process = None
    timed_out = False
    with tempfile.TemporaryFile(dir=env["TEMP"]) as stdout, tempfile.TemporaryFile(dir=env["TEMP"]) as stderr:
        try:
            with windows_job() as attach:
                process = subprocess.Popen(
                    [sys.executable, "-IBS", "-c", LAUNCH, *args], cwd=cwd, env=env,
                    stdin=subprocess.PIPE, stdout=stdout, stderr=stderr,
                )
                try:
                    attach(process.pid)
                    process.stdin.write(b"1")
                finally:
                    process.stdin.close()
                try:
                    process.wait(timeout=timeout)
                except subprocess.TimeoutExpired:
                    timed_out = True
        finally:
            if process is not None:
                # The job has closed. Also settle a wrapper that failed to join it.
                if process.poll() is None:
                    process.kill()
                process.wait(timeout=5)

        stdout.seek(0)
        stderr.seek(0)
        out, err = stdout.read(OUTPUT_LIMIT + 1), stderr.read(OUTPUT_LIMIT + 1)
        if timed_out:
            raise subprocess.TimeoutExpired(args, timeout, output=out[:OUTPUT_LIMIT], stderr=err[:OUTPUT_LIMIT])
        if len(out) > OUTPUT_LIMIT or len(err) > OUTPUT_LIMIT:
            raise ValueError(f"command output exceeded {OUTPUT_LIMIT} bytes per stream")
        return subprocess.CompletedProcess(args, process.returncode, out, err)
