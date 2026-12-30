#!/usr/bin/env python3
"""Inventory a pristine headless release ZIP and replay its native baseline."""

import argparse
import ctypes
import hashlib
import json
import ntpath
import os
from pathlib import Path, PureWindowsPath
import stat
import struct
import subprocess
import sys
import tempfile
from urllib.parse import unquote
from zipfile import BadZipFile, ZipFile


MACHINES = {"x86_64": 0x8664, "arm64": 0xAA64}
CONFIG = ("recoll.conf", "fields", "mimemap", "mimeconf", "mimeview", "backends")
PYTHON_MODULES = "python/recoll"
PYTHON_SOURCE = "src/python/recoll/recoll"
FILE_DELETE_CHILD = 0x0040
MUTATION_RIGHTS = {
    "write data/add file": 0x0002,
    "append data/add subdirectory": 0x0004,
    "write extended attributes": 0x0010,
    "write attributes": 0x0100,
    "delete": 0x00010000,
    "change permissions": 0x00040000,
    "change owner": 0x00080000,
}
INDEX = "recollindex.exe"
QUERY = "recollq.exe"
TEXT_TOKEN = "gleamingquartz"
TEXT_NAME = "document.txt"
NATIVE_CASES = (
    "pristine.recollindex.help", "pristine.recollq.help", "pristine.python311.import",
    "pristine.text.index", "pristine.text.query",
)
RESOURCES = (
    *(f"Share/examples/{name}" for name in CONFIG),
    *(f"Share/examples/windows/{name}" for name in ("recoll.conf", "mimeconf", "mimeview")),
    *(f"Share/filters/{name}" for name in (
        "conftree.py", "rclconfig.py", "openxml-word-body.xsl", "opendoc-body.xsl",
        "msodump.zip", "recollepub.zip",
    )),
    "Share/filters/python/python.exe",
    "Share/magic.mgc",
    "COPYING.txt",
)


def pe_machine(stream):
    header = stream.read(64)
    if len(header) != 64 or header[:2] != b"MZ":
        raise ValueError("missing DOS header")
    offset = struct.unpack_from("<I", header, 60)[0]
    stream.seek(offset)
    header = stream.read(24)
    if offset < 64 or len(header) != 24 or header[:4] != b"PE\0\0":
        raise ValueError("missing PE/COFF header")
    return struct.unpack_from("<H", header, 4)[0]


def archive_members(archive):
    reserved = getattr(ntpath, "isreserved", lambda part: PureWindowsPath(part).is_reserved())
    seen = set()
    for member in archive.infolist():
        name = member.filename.removesuffix("/")
        components = name.split("/")
        if (
            any(not part or part in (".", "..") or part.endswith((".", " "))
                or reserved(part) for part in components)
            or any(char in '\\:*?"<>|' or ord(char) < 32 for char in name)
            or stat.S_ISLNK(member.external_attr >> 16)
            or member.orig_filename != member.filename
        ):
            raise ValueError(f"unsafe ZIP member {name!r}")
        key = name.casefold()
        if key in seen:
            raise ValueError(f"duplicate ZIP member {name!r}")
        seen.add(key)
        yield member


def inspect_archive(archive, machine, source=None, llvm_readobj=None, *, pristine=True):
    files = []
    directories = set()
    errors = []
    for member in archive_members(archive):
        name = member.filename.removesuffix("/")
        path = PureWindowsPath(name)
        directories.update(parent.as_posix() for parent in path.parents if parent.parts)
        if member.is_dir():
            directories.add(name)
            continue
        with archive.open(member) as stream:
            row = {
                "path": name,
                "size": member.file_size,
                "sha256": hashlib.file_digest(stream, "sha256").hexdigest(),
            }
        if path.suffix.casefold() in (".exe", ".dll", ".pyd"):
            try:
                with archive.open(member) as stream:
                    actual = pe_machine(stream)
                row["machine"] = f"0x{actual:04x}"
                if actual != machine:
                    errors.append(f"{name}: expected machine 0x{machine:04x}, found {row['machine']}")
                if llvm_readobj:
                    read = subprocess.run(
                        [llvm_readobj, "--coff-imports", "--coff-resources", "-"],
                        input=archive.read(member), capture_output=True, timeout=30, check=False,
                    )
                    row["coff"] = {
                        "exit": read.returncode,
                        "stdout": read.stdout.decode("utf-8", "replace"),
                        "stderr": read.stderr.decode("utf-8", "replace"),
                    }
                    if read.returncode:
                        errors.append(f"{name}: llvm-readobj exited {read.returncode}")
            except ValueError as exc:
                errors.append(f"{name}: {exc}")
        reference = None
        if source is not None and path.parent == PureWindowsPath(PYTHON_MODULES) and path.suffix == ".py":
            reference = source / PYTHON_SOURCE / path.name
        elif source is not None and path.parts[0] in ("sampleconf", "docs"):
            source_root = source / "src" if path.parts[0] == "sampleconf" else source
            reference = source_root.joinpath(*path.parts)
        if reference is not None:
            data = archive.read(member)
            row["source_match"] = "missing"
            if reference.is_file():
                expected = reference.read_bytes()
                row["source_sha256"] = hashlib.sha256(expected).hexdigest()
                if expected == data:
                    row["source_match"] = "exact"
                elif expected.replace(b"\r\n", b"\n") == data.replace(b"\r\n", b"\n"):
                    row["source_match"] = "line-endings"
                else:
                    row["source_match"] = "different"
            if row["source_match"] in ("missing", "different"):
                errors.append(f"{name}: differs from the pristine source")
        files.append(row)

    names = {row["path"].casefold() for row in files}
    expected_names = {
        INDEX, QUERY, "python/recoll/__init__.py", "python/recoll/recoll.py",
    }
    if pristine:
        expected_names.update(("README-windows-build.txt", *(f"sampleconf/{name}" for name in CONFIG)))
    if source is not None:
        expected_names.update(
            item.relative_to(source / "src").as_posix()
            for item in (source / "src/sampleconf").rglob("*") if item.is_file()
        )
        expected_names.update(
            item.relative_to(source).as_posix()
            for item in (source / "docs").rglob("*") if item.is_file()
        )
        expected_names.update(
            f"{PYTHON_MODULES}/{item.name}"
            for item in (source / PYTHON_SOURCE).glob("*.py") if item.is_file()
        )
    errors.extend(f"missing {name}" for name in sorted(expected_names) if name.casefold() not in names)
    extensions = [
        row["path"] for row in files
        if PureWindowsPath(row["path"]).parent == PureWindowsPath("python/recoll")
        and PureWindowsPath(row["path"]).match("_recoll*.pyd")
    ]
    if len(extensions) != 1:
        errors.append("expected exactly one packaged _recoll*.pyd")
    if pristine and not any(name.startswith("docs/") for name in names):
        errors.append("missing docs")
    errors.extend(f"{name}: ZIP file/directory collision" for name in sorted(
        names.intersection(directory.casefold() for directory in directories)
    ))
    return {
        "files": sorted(files, key=lambda row: row["path"]),
        "directories": sorted(directories),
        "extensions": extensions,
        "missing_runtime_resources": [name for name in RESOURCES if name.casefold() not in names],
        "errors": errors,
    }


def native_machine():
    if sys.platform != "win32":
        raise ValueError("native probes require matching Windows")
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.GetCurrentProcess.restype = ctypes.c_void_p
    query = kernel.IsWow64Process2
    query.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_ushort), ctypes.POINTER(ctypes.c_ushort)]
    process, native = ctypes.c_ushort(), ctypes.c_ushort()
    if not query(kernel.GetCurrentProcess(), ctypes.byref(process), ctypes.byref(native)):
        raise ctypes.WinError(ctypes.get_last_error())
    return process.value, native.value


def windows_write_access():
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    open_existing = kernel.CreateFileW
    open_existing.argtypes = [
        ctypes.c_wchar_p, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p,
        ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p,
    ]
    open_existing.restype = ctypes.c_void_p
    kernel.CloseHandle.argtypes = [ctypes.c_void_p]
    invalid_handle = ctypes.c_void_p(-1).value

    def request_access(path, right):
        # Share read, write and delete. Open an existing file or directory as-is.
        handle = open_existing(str(path), right, 7, None, 3, 0x02200000, None)
        if handle != invalid_handle:
            kernel.CloseHandle(handle)
            return True
        error = ctypes.get_last_error()
        if error in (5, 19):  # Access Denied, Write Protect
            return False
        raise ctypes.WinError(error)

    return request_access


def checked_stat(path):
    info = path.lstat()
    if stat.S_ISLNK(info.st_mode) or (
        getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
    ):
        raise ValueError(f"link or reparse point in package path: {path}")
    return info


def validate_package(package, package_info, request_access):
    for path in reversed((package, *package.parents)):
        if not stat.S_ISDIR(checked_stat(path).st_mode):
            raise ValueError(f"package directory expected: {path}")
    if request_access(package.parent, FILE_DELETE_CHILD):
        raise ValueError(f"writable package: parent permits deleting the package directory: {package.parent}")

    expected_files = {file["path"]: file for file in package_info["files"]}
    expected_dirs = set(package_info["directories"])
    pending = [package]
    while pending:
        path = pending.pop()
        relative = path.relative_to(package).as_posix()
        info = checked_stat(path)
        directory = stat.S_ISDIR(info.st_mode)
        if directory and path != package:
            if relative not in expected_dirs:
                raise ValueError(f"unexpected package directory: {relative}")
            expected_dirs.remove(relative)
        elif not directory:
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                raise ValueError(f"non-regular file or hard link in package: {relative}")
            if relative not in expected_files:
                raise ValueError(f"unexpected package file: {relative}")
            expected = expected_files.pop(relative)
            with path.open("rb") as stream:
                digest = hashlib.file_digest(stream, "sha256").hexdigest()
            if info.st_size != expected["size"] or digest != expected["sha256"]:
                raise ValueError(f"ZIP/package content mismatch: {relative}")
        rights = MUTATION_RIGHTS.items()
        if directory:
            rights = (*rights, ("delete child", FILE_DELETE_CHILD))
        for label, right in rights:
            if request_access(path, right):
                raise ValueError(f"writable package: {label} permitted on {path}")
        if directory:
            pending.extend(sorted(path.iterdir(), reverse=True))
    missing = sorted(expected_files.keys() | expected_dirs)
    if missing:
        raise ValueError(f"ZIP/package entries missing: {', '.join(missing)}")


def require_native_environment(machine):
    if native_machine() != (0, machine):
        raise ValueError("emulated process or mismatched native Windows architecture")
    if sys.implementation.name != "cpython" or sys.version_info[:2] != (3, 11):
        raise ValueError("native probes require CPython 3.11")
    for fallback in ("C:/Program Files (x86)/Recoll", "C:/Program Files/Recoll"):
        if (Path(fallback) / "Share/examples/recoll.conf").is_file():
            raise ValueError(f"clean Windows baseline required: found {fallback}")


def isolated_profile(root, package):
    profile, documents, work = (root / name for name in ("profile", "documents", "work"))
    home, appdata, scratch = (root / name for name in ("home", "appdata", "temp"))
    for directory in (profile, documents, work, home, appdata, scratch):
        directory.mkdir()
    cache = profile / "cache"
    cache.mkdir()
    system_root = Path(os.environ["SystemRoot"])
    env = {
        "SystemRoot": str(system_root), "WINDIR": str(system_root),
        "PATH": os.pathsep.join(map(str, (package, system_root / "System32"))),
        "HOME": str(home), "USERPROFILE": str(home), "APPDATA": str(appdata),
        "LOCALAPPDATA": str(appdata), "TEMP": str(scratch), "TMP": str(scratch),
        "PYTHONDONTWRITEBYTECODE": "1", "PYTHONNOUSERSITE": "1",
    }
    (profile / "recoll.conf").write_text(
        f'topdirs = "{documents.as_posix()}"\n'
        f'cachedir = {cache.as_posix()}\ndbdir = xapiandb\n',
        encoding="utf-8",
    )
    return profile, documents, work, env


def native_cases(package, machine, root, package_info, timeout, cases):
    require_native_environment(machine)
    validate_package(package, package_info, windows_write_access())
    profile, documents, work, env = isolated_profile(root, package)
    fixture = documents / TEXT_NAME
    fixture.write_text(f"{TEXT_TOKEN}\n", encoding="ascii")

    def run(test_id, args, expected_exit, validate):
        try:
            result = subprocess.run(args, cwd=work, env=env, capture_output=True, timeout=timeout)
            cases.append({
                "id": test_id, "argv": list(map(str, args)), "exit": result.returncode,
                "stdout": result.stdout.decode("utf-8", "replace"),
                "stderr": result.stderr.decode("utf-8", "replace"),
                "status": "pass" if result.returncode in expected_exit and validate(result) else "fail",
            })
        except subprocess.TimeoutExpired as exc:
            cases.append({
                "id": test_id, "argv": list(map(str, args)), "exit": None, "status": "fail",
                "error": f"timed out after {exc.timeout} seconds",
                "stdout": (exc.stdout or b"").decode("utf-8", "replace"),
                "stderr": (exc.stderr or b"").decode("utf-8", "replace"),
            })
        except OSError as exc:
            cases.append({"id": test_id, "argv": list(map(str, args)), "exit": None,
                          "status": "fail", "error": str(exc)})

    for program in (INDEX, QUERY):
        run(
            f"pristine.{Path(program).stem}.help", [package / program, "-h"], (0, 1),
            lambda result: b"-c " in result.stdout + result.stderr
            and Path(program).stem.encode("ascii") in result.stdout + result.stderr,
        )
    import_code = (
        "import os, sys; from pathlib import Path; root = Path(sys.argv[1]); "
        "dll_directory = os.add_dll_directory(str(root)); sys.path.insert(0, str(root / 'python')); "
        "import recoll.recoll, recoll._recoll; "
        "assert Path(recoll.recoll.__file__).resolve().is_relative_to(root / 'python'); "
        "assert Path(recoll._recoll.__file__).resolve() == root / sys.argv[2]; "
        "print(sys.version)"
    )
    run(
        "pristine.python311.import",
        [sys.executable, "-IBS", "-c", import_code, package, package_info["extensions"][0]],
        (0,), lambda result: result.stdout.startswith(b"3.11."),
    )
    run("pristine.text.index", [package / INDEX, "-c", profile], (0,), lambda _: True)
    run(
        "pristine.text.query",
        [package / QUERY, "-c", profile, "-b", "-e", TEXT_TOKEN],
        (0,),
        lambda result: [
            unquote(line[7:]).replace("\\", "/").lstrip("/").casefold()
            for line in result.stdout.decode("ascii", "replace").splitlines()
            if line.startswith("file://")
        ] == [fixture.as_posix().lstrip("/").casefold()],
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--arch", required=True, choices=MACHINES)
    parser.add_argument("--zip", required=True, type=Path)
    parser.add_argument("--report", required=True, type=Path)
    parser.add_argument("--source", type=Path, help="disposable pristine librecoll source tree")
    parser.add_argument("--llvm-readobj", help="absolute executable path for PE imports and resources")
    parser.add_argument("--native", action="store_true", help="run native Windows cases")
    parser.add_argument("--package", type=Path, help="independently extracted, read-only ZIP contents")
    parser.add_argument("--timeout", type=int, default=60, help="native per-command seconds")
    args = parser.parse_args()
    if args.timeout <= 0:
        parser.error("--timeout must be positive")
    if args.native != (args.package is not None):
        parser.error("--native and --package must be supplied together")
    if args.source is not None and not all((args.source / name).is_file() for name in (
        "src/sampleconf/recoll.conf", f"{PYTHON_SOURCE}/__init__.py",
    )):
        parser.error("--source must contain the pristine sampleconf and Python sources")
    if args.llvm_readobj and not Path(args.llvm_readobj).is_absolute():
        parser.error("--llvm-readobj must be an absolute executable path")
    machine = MACHINES[args.arch]
    package = Path(os.path.abspath(args.package)) if args.package is not None else None
    if package is not None and args.report.resolve().is_relative_to(package):
        parser.error("--report must be outside --package")
    report = {
        "schema": 1, "arch": args.arch, "zip": str(args.zip.resolve()),
        "source": str(args.source.resolve()) if args.source else None,
        "pe_imports_and_resources_requested": bool(args.llvm_readobj),
        "native_requested": args.native, "package": str(package) if package else None,
        "package_verified": False, "cases": [], "errors": [],
    }
    try:
        with args.zip.open("rb") as stream:
            report["zip_sha256"] = hashlib.file_digest(stream, "sha256").hexdigest()
            stream.seek(0)
            with ZipFile(stream) as archive:
                archive_info = inspect_archive(archive, machine, args.source, args.llvm_readobj)
                report.update(archive_info)
                if args.native and not report["errors"]:
                    with tempfile.TemporaryDirectory(prefix="recoll-pristine-") as directory:
                        native_cases(package, machine, Path(directory).resolve(), archive_info,
                                     args.timeout, report["cases"])
                        report["package_verified"] = True
    except (OSError, ValueError, BadZipFile, subprocess.TimeoutExpired) as exc:
        report["errors"].append(str(exc))
    attempted = {case["id"] for case in report["cases"]}
    report["cases"].extend({
        "id": test_id, "status": "skip",
        "reason": "native prerequisite failed" if args.native else "native execution not requested",
    } for test_id in NATIVE_CASES if test_id not in attempted)
    args.report.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return int(bool(report["errors"]) or (
        args.native and any(row["status"] != "pass" for row in report["cases"])
    ))


if __name__ == "__main__":
    sys.exit(main())
