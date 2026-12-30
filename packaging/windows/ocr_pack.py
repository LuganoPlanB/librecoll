#!/usr/bin/env python3
"""Acquire or assemble the independent Windows Tesseract overlay."""

import argparse
import json
from pathlib import Path, PurePosixPath
import shutil
import subprocess
import sys
import tempfile
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo

from distribution_source import copy_msys_source_notices, source_pins
from pdf_inputs import acquire_pins, verified_input
from pristine_probe import MACHINES
from stage_runtime import copy_closure, dlls_at, run_tar, sha256, stage_utf8_manifest


LOCK = Path(__file__).with_name("ocr-inputs.lock.json")
PACK = Path("Share/filters/ocr-tools")
MANIFEST = PACK / "ocr-inputs.json"
PROGRAM = "tesseract.exe"
LANGUAGES = ("eng", "ita", "fra", "deu")


def extract_package(archive, dest, prefix, tar, data_file=None, *, programs=(PROGRAM,), resources=()):
    members = []
    for member in run_tar(tar, "-tf", archive):
        if member.endswith("/"):
            continue
        path = PurePosixPath(member)
        if path.is_absolute() or "\\" in member or ":" in member or ".." in path.parts:
            raise ValueError(f"{archive.name}: unsafe tar member {member!r}")
        if (member == ".PKGINFO" or member.startswith(f"{prefix}/share/licenses/")
                or any(member.startswith(f"{prefix}/{directory}/") for directory in resources)
                or (data_file and member == f"{prefix}/share/tessdata/{data_file}")
                or (not data_file and path.parts[:-1] == (prefix, "bin")
                    and (path.suffix.casefold() == ".dll" or path.name in programs))):
            members.append(member)
    if ".PKGINFO" not in members or len(members) != len({name.casefold() for name in members}):
        raise ValueError(f"{archive.name}: missing metadata or conflicting tar members")
    dest.mkdir()
    run_tar(tar, "-xf", archive, "-C", dest, *members)
    for member in members:
        path = dest / member
        if path.is_symlink() or not path.is_file() or not path.resolve().is_relative_to(dest):
            raise ValueError(f"{archive.name}: expected a regular file for {member}")
    return dest / prefix


def copy_notices(expanded, installed, notice):
    notice.mkdir()
    shutil.copyfile(expanded / ".PKGINFO", notice / "PACKAGE.txt")
    if (installed / "share/licenses").is_dir():
        shutil.copytree(installed / "share/licenses", notice, dirs_exist_ok=True)
    copy_msys_source_notices(expanded / ".PKGINFO", notice)


def stage(inputs, dest, scratch, lock, arch, readobj, tar):
    target = lock["targets"][arch]
    root = dest / PACK
    binary_dir = root / "bin"
    binary_dir.mkdir(parents=True)
    (root / "licenses").mkdir()
    (root / "tessdata").mkdir()
    providers = {}
    origins = {}
    for name, pin in target["archives"].items():
        expanded = scratch / name
        installed = extract_package(verified_input(pin, inputs), expanded, target["prefix"], tar)
        copy_notices(expanded, installed, root / "licenses" / name)
        if (installed / "bin").is_dir():
            dlls = dlls_at(installed / "bin")
            if providers.keys() & dlls.keys():
                raise ValueError(f"{name}: competing OCR DLL providers")
            providers.update(dlls)
            origins.update({dll: name for dll in dlls})

    program = scratch / "tesseract-ocr" / target["prefix"] / "bin" / PROGRAM
    machine = MACHINES[arch]
    imports = copy_closure([program], binary_dir, providers, (), machine=machine, readobj=readobj)
    stage_utf8_manifest(binary_dir / PROGRAM, Path(__file__).resolve().parents[2], readobj)
    origins[PROGRAM] = "tesseract-ocr"

    for code in LANGUAGES:
        pin = lock["languages"][code]
        name = f"{code}.traineddata"
        expanded = scratch / code
        installed = extract_package(verified_input(pin, inputs), expanded, "clang64", tar, data_file=name)
        model = installed / "share/tessdata" / name
        if sha256(model) != pin["sha256_data"]:
            raise ValueError(f"{name}: language model content SHA-256 mismatch")
        shutil.copyfile(model, root / "tessdata" / name)
        copy_notices(expanded, installed, root / "licenses" / code)

    evidence = {
        "schema": 1, "architecture": arch, "machine": f"0x{machine:04x}",
        "source": source_pins(Path(__file__).resolve().parents[2]),
        "engine_version": lock["engine_version"], "targets": target, "languages": lock["languages"],
        "pe": {
            (PACK / "bin" / name).as_posix(): {
                "imports": dependencies, "sha256": sha256(binary_dir / name), "archive": origins[name.casefold()],
            }
            for name, dependencies in sorted(imports.items())
        },
        "resources": {
            path.relative_to(dest).as_posix(): sha256(path)
            for path in sorted(root.rglob("*")) if path.is_file() and path.name not in imports
        },
    }
    (dest / MANIFEST).write_text(json.dumps(evidence, indent=2) + "\n", encoding="utf-8")


def build(inputs, output, lock, arch, readobj, tar):
    if output.exists():
        raise ValueError(f"OCR pack output already exists: {output}")
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=".recoll-ocr-", dir=output.parent) as directory:
        scratch = Path(directory)
        dest = scratch / "package"
        stage(inputs, dest, scratch, lock, arch, readobj, tar)
        pending = scratch / "ocr.zip"
        with ZipFile(pending, "w", compression=ZIP_DEFLATED) as archive:
            for path in sorted(dest.rglob("*")):
                if path.is_file():
                    member = ZipInfo(path.relative_to(dest).as_posix())
                    member.compress_type = ZIP_DEFLATED
                    with path.open("rb") as source, archive.open(member, "w") as target:
                        shutil.copyfileobj(source, target)
        pending.rename(output)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--arch", required=True, choices=MACHINES)
    parser.add_argument("--inputs", required=True, type=Path)
    parser.add_argument("--acquire", action="store_true", help="download and verify the build inputs only")
    parser.add_argument("--output", type=Path)
    parser.add_argument("--readobj", type=Path)
    parser.add_argument("--tar", type=Path)
    args = parser.parse_args()
    lock = json.loads(LOCK.read_bytes())
    try:
        if args.acquire:
            pins = (*lock["targets"][args.arch]["archives"].values(), *lock["languages"].values())
            acquire_pins(pins, args.inputs)
        else:
            if None in (args.output, args.readobj, args.tar):
                parser.error("building requires --output, --readobj and --tar")
            build(args.inputs.resolve(), args.output.resolve(), lock, args.arch,
                  args.readobj.resolve(), args.tar.resolve())
    except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
        print(f"OCR pack failed: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
