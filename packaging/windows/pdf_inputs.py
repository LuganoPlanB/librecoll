#!/usr/bin/env python3
"""Acquire hash-pinned PDF build inputs or verify an existing offline cache."""

import argparse
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile
import urllib.request

from pristine_probe import MACHINES


LOCK = Path(__file__).with_name("pdf-inputs.lock.json")
POPPLER = Path("Share/filters/poppler/Library")
POPPLER_TOOLS = ("pdftotext.exe", "pdfinfo.exe", "pdftohtml.exe", "pdfdetach.exe", "pdftoppm.exe")


def build_streaming_pdfdetach(source, version, compiler, sdk, work, output):
    """Build the pinned Poppler CLI with binary stdout for an individual attachment."""
    work.mkdir()
    units = ("pdfdetach.cc", "parseargs.cc", "Win32Console.cc")
    with tarfile.open(source, "r:xz") as archive:
        for name in (*units, "parseargs.h", "Win32Console.h"):
            member = archive.getmember(f"poppler-{version}/utils/{name}")
            if not member.isfile():
                raise ValueError(f"{source.name}: unexpected Poppler source member {name}")
            with archive.extractfile(member) as stream, (work / name).open("xb") as target:
                shutil.copyfileobj(stream, target)
    (work / "config.h").write_text(f'#define PACKAGE_VERSION "{version}"\n', encoding="ascii")
    path = work / "pdfdetach.cc"
    text = path.read_text(encoding="utf-8")
    edits = {
        "#include <cstdio>": "#include <cstdio>\n#include <fcntl.h>\n#include <io.h>",
        "        if (!embFile->save(targetPath)) {": """        if (targetPath == "-") {
            if (_setmode(_fileno(stdout), _O_BINARY) < 0)
                return 2;
            auto *data = embFile->stream();
            if (!data || !data->rewind())
                return 3;
            unsigned char bytes[16384];
            for (int count; (count = data->doGetChars(sizeof(bytes), bytes)) > 0;) {
                if (fwrite(bytes, 1, count, stdout) != static_cast<size_t>(count))
                    return 2;
            }
            return fflush(stdout) == 0 ? 0 : 2;
        }
        if (!embFile->save(targetPath)) {""",
    }
    for find, replace in edits.items():
        if text.count(find) != 1:
            raise ValueError("the streaming pdfdetach source edit did not match the pinned source")
        text = text.replace(find, replace)
    path.write_text(text, encoding="utf-8")
    include = sdk / "include/poppler"
    # Use the package's C++ runtime and Poppler import library. The compiler's
    # unwind library is linked statically so the existing DLL set suffices.
    command = [
        compiler, "-std=c++20", "-O2", "-Wno-ignored-attributes", "-unwindlib=none",
        "-I", include, "-I", include / "goo", *(work / name for name in units),
        sdk / "lib/libpoppler.dll.a", "-Wl,-Bstatic", "-lunwind", "-Wl,-Bdynamic", "-lshell32",
        "-o", output,
    ]
    result = subprocess.run(command, cwd=work, capture_output=True, timeout=180, check=False)
    if result.returncode:
        detail = result.stderr.decode("utf-8", "replace")
        raise ValueError(f"streaming pdfdetach failed to build:\n{detail[-4096:]}")


def input_path(pin, directory):
    return directory / pin["url"].rsplit("/", 1)[-1]


def verified_input(pin, directory):
    path = input_path(pin, directory)
    with path.open("rb") as stream:
        if hashlib.file_digest(stream, "sha256").hexdigest() != pin["sha256"]:
            raise ValueError(f"{path.name}: dependency input SHA-256 mismatch")
    return path


def pins_for(arch):
    lock = json.loads(LOCK.read_bytes())
    return lock["poppler"], lock["lxml"], lock["targets"][arch]


def acquire_pins(pins, output):
    output.mkdir(parents=True, exist_ok=True)
    for pin in pins:
        destination = input_path(pin, output)
        if destination.exists():
            verified_input(pin, output)
            continue
        with tempfile.TemporaryDirectory(prefix=".download-", dir=output) as scratch:
            pending = Path(scratch) / destination.name
            with urllib.request.urlopen(pin["url"], timeout=60) as response, pending.open("xb") as stream:
                shutil.copyfileobj(response, stream)
            verified_input(pin, Path(scratch)).replace(destination)


def acquire(arch, output):
    poppler, _, target = pins_for(arch)
    acquire_pins((*target["archives"].values(), target["wheel"], poppler["source"]), output)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--arch", required=True, choices=MACHINES)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    try:
        acquire(args.arch, args.output)
    except (OSError, ValueError) as exc:
        print(f"PDF input acquisition failed: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
