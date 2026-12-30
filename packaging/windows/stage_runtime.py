#!/usr/bin/env python3
"""Stage a Windows headless runtime from local, architecture-matched build inputs."""

import argparse
from collections import deque
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
from zipfile import BadZipFile, ZipFile

from pristine_probe import INDEX, MACHINES, PYTHON_MODULES, PYTHON_SOURCE, QUERY, archive_members, pe_machine


LOCK = Path(__file__).with_name("python311.lock.json")
INTERPRETER = Path("Share/filters/python")
PYTHON_DLL = "python311.dll"
PE_SUFFIXES = {".dll", ".exe", ".pyd"}
EMBEDDED_CRT = {"vcruntime140.dll", "vcruntime140_1.dll"}

# Windows 10+ supplies these DLLs and the API set contracts. Resolve every
# other import against the selected vcpkg, CPython or MSVC redistributable inputs.
WINDOWS_DLLS = frozenset("""
    advapi32 avrt bcrypt bcryptprimitives cabinet cfgmgr32 comctl32 comdlg32
    crypt32 cryptbase cryptsp dnsapi dwmapi gdi32 imagehlp imm32 iphlpapi
    kernel32 kernelbase mpr msi msimg32 msvcrt ncrypt netapi32 normaliz ntdll
    ole32 oleacc oleaut32 pathcch powrprof propsys psapi rpcrt4 secur32 setupapi shell32
    shlwapi user32 userenv ucrtbase usp10 version winhttp wininet winmm wintrust
    ws2_32 wsock32 wtsapi32
""".split())
API_SET = re.compile(r"(?:api|ext)-ms-win-[a-z0-9-]+-l[0-9]+-[0-9]+-[0-9]+\.dll")
DLL_NAME = re.compile(r"[a-z0-9_.+-]+\.dll")


def sha256(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def read_imports(path, machine, readobj):
    with path.open("rb") as stream:
        actual = pe_machine(stream)
    if actual != machine:
        raise ValueError(f"{path.name}: expected PE machine 0x{machine:04x}, found 0x{actual:04x}")

    result = subprocess.run(
        [readobj, "--coff-imports", path], capture_output=True, timeout=30, check=False,
        text=True, encoding="utf-8", errors="replace",
    )
    if result.returncode:
        raise ValueError(f"cannot inspect imports for {path.name}: {result.stderr.strip()}")
    names = re.findall(r"^  Name: (.+)$", result.stdout, re.M)
    sections = re.findall(r"^(?:Delay)?Import \{$", result.stdout, re.M)
    if not re.search(r"^Format: COFF-", result.stdout, re.M) or len(names) != len(sections):
        raise ValueError(f"{path.name}: unrecognized LLVM import table")
    imports = sorted({name.casefold() for name in names})
    if any(not DLL_NAME.fullmatch(name) for name in imports):
        raise ValueError(f"{path.name}: unexpected DLL name in import table")
    return imports


def is_windows_dll(name):
    return name.removesuffix(".dll") in WINDOWS_DLLS or API_SET.fullmatch(name) is not None


def dlls_at(directory):
    dlls = {}
    for path in sorted(directory.iterdir()):
        if path.suffix.casefold() != ".dll" or not path.is_file():
            continue
        name = path.name.casefold()
        if name in dlls:
            raise ValueError(f"ambiguous DLL providers in {directory}: {name}")
        dlls[name] = path
    return dlls


def copy_closure(seeds, destination, providers, supplied, *, machine, readobj):
    """Populate and describe one loader search directory."""
    pending = deque(seeds)
    installed = {}
    imports_by_file = {}
    while pending:
        path = pending.popleft()
        name = path.name.casefold()
        if name in installed:
            if path != installed[name]:
                raise ValueError(f"conflicting providers for {path.name}")
            continue
        installed[name] = path
        imports = read_imports(path, machine, readobj)
        imports_by_file[path.name] = imports
        if path.parent != destination:
            shutil.copyfile(path, destination / path.name)
        for dependency in imports:
            if dependency in supplied or is_windows_dll(dependency):
                continue
            provider = providers.get(dependency)
            if provider is None:
                raise ValueError(f"{path.name}: unresolved local dependency {dependency}")
            pending.append(provider)
    return imports_by_file


def extract_python(archive_path, pin, destination):
    skipped = EMBEDDED_CRT | {"__install__.json", "python.cat", "python311._pth"}
    with archive_path.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
        if digest != pin["sha256"]:
            raise ValueError(f"{archive_path.name}: embedded CPython SHA-256 mismatch")
        stream.seek(0)
        with ZipFile(stream) as archive:
            for member in archive_members(archive):
                if member.is_dir() or "/" in member.filename:
                    raise ValueError(f"unexpected embeddable CPython layout: {member.filename}")
                # The catalog and metadata describe the original archive. Use the build's
                # matching redist for CRT imports (ARM64 CPython also ships an x64 CRT file).
                if member.filename.casefold() in skipped:
                    continue
                with archive.open(member) as source, (destination / member.filename).open("xb") as target:
                    shutil.copyfileobj(source, target)
    for name in ("python.exe", PYTHON_DLL, "python311.zip", "LICENSE.txt"):
        if not (destination / name).is_file():
            raise ValueError(f"embedded CPython is missing {name}")
    # Isolated mode ignores user site, registry and PYTHONPATH. Include the
    # filters directory for their sibling imports and the existing Python API.
    (destination / "python311._pth").write_text(
        "python311.zip\n.\n..\n../../../python\nLib/site-packages\n", encoding="ascii",
    )


def magic_database(installed):
    files = sorted(
        path for directory in ("share/libmagic", "tools/libmagic", "bin")
        for path in (installed / directory).rglob("magic.mgc") if path.is_file()
    )
    if not files:
        raise ValueError(f"vcpkg libmagic did not install magic.mgc under {installed}")
    if len({sha256(path) for path in files}) != 1:
        raise ValueError("vcpkg libmagic installed conflicting magic databases")
    with files[0].open("rb") as stream:
        if stream.read(4) not in (b"\x1c\x04\x1e\xf1", b"\xf1\x1e\x04\x1c"):
            raise ValueError(f"invalid compiled magic database: {files[0]}")
    return files[0]


def stage_configuration(source, package):
    examples = package / "Share/examples"
    shutil.copytree(source / "src/sampleconf", examples)
    overrides = examples / "windows"
    overrides.mkdir()
    for name in ("recoll.conf", "mimeconf", "mimeview"):
        shutil.copyfile(source / "src/windows" / name, overrides / name)

    filters = package / "Share/filters"
    filters.mkdir(exist_ok=True)
    compatibility_modules = {"conftree.py", "rclconfig.py"}
    for path in sorted((source / "src/filters").iterdir()):
        if path.name not in compatibility_modules and path.suffix in {".py", ".xsl", ".zip"}:
            shutil.copy(path, filters / path.name)
    # Windows checkouts may materialize these symlinks as plain path text.
    for name in sorted(compatibility_modules):
        shutil.copyfile(source / PYTHON_SOURCE / name, filters / name)


def stage_runtime(*, source, build, installed, crt, embedded, output, arch, readobj):
    lock = json.loads(LOCK.read_bytes())
    pin = lock["targets"][arch]["embedded"]
    machine = MACHINES[arch]
    if output.exists():
        raise ValueError(f"package output already exists: {output}")
    output.parent.mkdir(parents=True, exist_ok=True)

    extensions = sorted((build / "python/recoll").glob("_recoll*.pyd"))
    if len(extensions) != 1:
        raise ValueError("expected exactly one built _recoll*.pyd")
    extension = extensions[0]
    vcpkg_dlls = dlls_at(installed / "bin")
    crt_dlls = dlls_at(crt)
    if "vcruntime140.dll" not in crt_dlls or "msvcp140.dll" not in crt_dlls:
        raise ValueError("the MSVC redistributable CRT directory is incomplete")
    if vcpkg_dlls.keys() & crt_dlls.keys():
        raise ValueError("vcpkg and MSVC provide competing DLLs")
    native_dlls = vcpkg_dlls | crt_dlls
    magic = magic_database(installed)
    vcpkg_baseline = json.loads((source / "vcpkg.json").read_bytes())["builtin-baseline"]

    with tempfile.TemporaryDirectory(prefix=".recoll-stage-", dir=output.parent) as scratch:
        package = Path(scratch) / "package"
        interpreter = package / INTERPRETER
        interpreter.mkdir(parents=True)
        python_api = package / PYTHON_MODULES
        python_api.mkdir(parents=True)
        extract_python(embedded, pin, interpreter)

        python_dlls = dlls_at(interpreter)
        if python_dlls.keys() & native_dlls.keys():
            raise ValueError("CPython and native dependencies provide competing DLLs")
        python_seeds = sorted(path for path in interpreter.iterdir() if path.suffix.casefold() in PE_SUFFIXES)

        copy_args = {"machine": machine, "readobj": readobj}
        cli_imports = copy_closure(
            [build / INDEX, build / QUERY], package, native_dlls, (), **copy_args,
        )
        python_imports = copy_closure(
            python_seeds, interpreter, native_dlls | python_dlls, (), **copy_args,
        )
        extension_imports = copy_closure(
            [extension], python_api, native_dlls, {PYTHON_DLL}, **copy_args,
        )
        if PYTHON_DLL not in extension_imports[extension.name]:
            raise ValueError(f"{extension.name} does not import the CPython 3.11 ABI")
        for module in sorted((source / PYTHON_SOURCE).glob("*.py")):
            shutil.copyfile(module, python_api / module.name)

        stage_configuration(source, package)
        shutil.copytree(source / "docs", package / "docs")
        shutil.copyfile(source / "src/COPYING", package / "COPYING.txt")
        shutil.copyfile(source / "packaging/windows/RUNTIME.md", package / "README-windows-build.txt")
        shutil.copyfile(magic, package / "Share/magic.mgc")
        evidence = {
            "architecture": arch, "machine": f"0x{machine:04x}",
            "cpython": {"version": lock["version"], **lock["targets"][arch]},
            "vcpkg_baseline": vcpkg_baseline,
            "libmagic_database": {"vcpkg_path": magic.relative_to(installed).as_posix(), "sha256": sha256(magic)},
            "pe": {
                (Path(prefix) / name).as_posix(): {"imports": imports, "sha256": sha256(package / prefix / name)}
                for prefix, rows in (("", cli_imports), (INTERPRETER, python_imports), (PYTHON_MODULES, extension_imports))
                for name, imports in sorted(rows.items())
            },
        }
        (package / "runtime-inputs.json").write_text(json.dumps(evidence, indent=2) + "\n", encoding="utf-8")
        package.rename(output)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--arch", required=True, choices=MACHINES)
    for name in ("source", "build", "installed", "crt", "embedded", "output", "readobj"):
        parser.add_argument(f"--{name}", type=Path, required=True)
    args = parser.parse_args()
    paths = {key: value.resolve() if isinstance(value, Path) else value for key, value in vars(args).items()}
    try:
        stage_runtime(**paths)
    except (OSError, ValueError, BadZipFile, subprocess.TimeoutExpired) as exc:
        print(f"runtime staging failed: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
