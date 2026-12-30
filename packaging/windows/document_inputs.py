#!/usr/bin/env python3
"""Acquire pinned build inputs for Antiword, UnRTF and PyYAML."""

import argparse
import json
import platform
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tarfile

from pdf_inputs import acquire_pins
from pristine_probe import MACHINES

LOCK = Path(__file__).with_name("document-inputs.lock.json")
DOCUMENT_TOOLS = Path("Share/filters/document-tools")


def build_host():
    machine = platform.machine().lower()
    arch = {"amd64": "x86_64", "x86_64": "x86_64", "aarch64": "arm64", "arm64": "arm64"}.get(machine)
    if arch is None or sys.platform not in ("win32", "linux"):
        raise ValueError(f"unsupported document build host: {sys.platform}/{machine}")
    return f"{'windows' if sys.platform == 'win32' else 'linux'}-{arch}"


def document_pins(arch):
    lock = json.loads(LOCK.read_bytes())
    host = build_host()
    if host not in lock["llvm_mingw"]["hosts"]:
        raise ValueError(f"no pinned LLVM-MinGW compiler for {host}")
    return lock, lock["targets"][arch], lock["llvm_mingw"]["hosts"][host]


def extract_from_source(archive_path, names, output):
    """Copy the requested regular files from a verified upstream tarball."""
    with tarfile.open(archive_path, "r:*") as archive:
        for origin, relative in names.items():
            description = archive.getmember(origin)
            if not description.isfile():
                raise ValueError(f"{archive_path.name}: {origin} is not a regular file")
            path = output / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            with archive.extractfile(description) as source, path.open("xb") as target:
                shutil.copyfileobj(source, target)


def edit_unrtf_source(source):
    """Keep 0.21.14's Win32 implementation usable as C with MinGW."""
    changes = {
        "Windows/config.h": {
            "0.21.12": "0.21.14",
            "#ifdef _MSC_VER": (
                "extern char *strcasestr(const char *, const char *);\n"
                "extern unsigned int unrtf_ntohl(unsigned int);\n\n"
                "#ifdef _MSC_VER"
            ),
            "const char *unrtfDataDir": "char *unrtfDataDir",
        },
        "Windows/unrtf_w.c": {"<Windows.h>": "<windows.h>", "const char *unrtfDataDir": "char *unrtfDataDir"},
        "src/execdir.c": {"<Shlwapi.h>": "<shlwapi.h>", "::WideCharToMultiByte": "WideCharToMultiByte", "nullptr": "NULL"},
        "src/path.c": {
            '#include "execdir.h"': '#include "execdir.h"\n#ifdef _WIN32\n#undef X_OK\n#define X_OK R_OK\n#endif',
        },
    }
    for relative, substitutions in changes.items():
        path = source / relative
        text = path.read_text(encoding="utf-8")
        for old, new in substitutions.items():
            if old not in text:
                raise ValueError(f"UnRTF portability edit did not match {relative}: {old}")
            text = text.replace(old, new)
        path.write_text(text, encoding="utf-8")


def build_unrtf(source, compiler, iconv, output):
    edit_unrtf_source(source)
    units = sorted((source / "src").glob("*.c"))
    command = [
        compiler, "-std=gnu17", "-O2", "-DNDEBUG", "-DHAVE_CONFIG_H",
        "-I", source / "Windows", "-I", source / "src", "-I", iconv / "include",
        *units, source / "Windows/unrtf_w.c", iconv / "lib/libiconv.a",
        "-lshlwapi", "-o", output,
    ]
    result = subprocess.run(command, cwd=source, capture_output=True, timeout=180, check=False)
    if result.returncode:
        raise ValueError(f"UnRTF compilation failed: {result.stderr.decode('utf-8', 'replace').strip()}")


def stage_pyyaml(source, version, site):
    leading = f"pyyaml-{version}/"
    with tarfile.open(source, "r:gz") as archive:
        names = {
            name: name.removeprefix(leading + "lib/")
            for name in archive.getnames()
            if re.fullmatch(re.escape(leading) + r"lib/yaml/[a-z_]+\.py", name)
        }
    if leading + "lib/yaml/__init__.py" not in names:
        raise ValueError(f"{source.name}: missing PyYAML package")
    names[leading + "LICENSE"] = f"yaml/licenses/PyYAML-{version}.txt"
    extract_from_source(source, names, site)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--arch", required=True, choices=MACHINES)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    try:
        lock, target, toolchain = document_pins(args.arch)
        acquire_pins(
            (target["antiword"], toolchain, *(lock[name]["source"] for name in ("antiword", "unrtf", "pyyaml"))),
            args.output,
        )
    except (OSError, ValueError) as exc:
        print(f"document input acquisition failed: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
