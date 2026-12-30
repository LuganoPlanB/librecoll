#!/usr/bin/env python3
"""Build independently removable Windows specialist reader overlays."""

import argparse
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo

if sys.flags.isolated and __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent))

from distribution_source import source_pins, stage_nested_notices
from native_link import link_helper
from document_inputs import document_pins, extract_from_source
from ocr_pack import copy_notices, extract_package
from pdf_inputs import acquire_pins, verified_input
from pristine_probe import MACHINES, archive_members
from stage_runtime import (
    copy_closure, dlls_at, extract_document_compiler, run_tar, sha256, stage_utf8_manifest,
)

SOURCE = Path(__file__).resolve().parents[2]
LOCK = Path(__file__).with_name("specialist-inputs.lock.json")
CHM_SOURCE = Path("src/python/pychm")
FILTERS = Path("Share/filters")
ROOTS = {"chm": FILTERS / "chm-tools", "djvu": FILTERS / "djvu-tools", "wordperfect": FILTERS / "wpd"}
COMMANDS = {
    "djvu": ("djvutxt.exe", "djvused.exe"),
    "wordperfect": ("wpd2html.exe",),
}
CHM_MODULE = Path("recollchm/_chmlib.pyd")
PYTHON_LOCK = Path(__file__).with_name("python311.lock.json")
DJVU_MESSAGES = Path("share/djvu/osi/en")


def manifest_path(pack):
    return ROOTS[pack] / "pack-inputs.json"


def inputs_for(lock, pack, arch, host=None):
    if pack == "chm":
        python = json.loads(PYTHON_LOCK.read_bytes())["targets"][arch]["development"]
        _, _, compiler = document_pins(arch, host)
        return {"cpython_development": python, "compiler": compiler}
    component = lock["packs"][pack]
    target = lock["targets"][arch]
    return {"sources": component["sources"], "binaries": {
        name: target["archives"][name] for name in component["archives"]
    }}


def acquire(lock, pack, arch, directory):
    inputs = inputs_for(lock, pack, arch)
    pins = inputs.values() if pack == "chm" else (
        *inputs["sources"].values(), *inputs["binaries"].values(),
    )
    acquire_pins(pins, directory)


def stage_chm(root, scratch, inputs, pins, arch, machine, readobj, tar):
    sdk = scratch / "cpython"
    compiler, _, _ = extract_document_compiler(inputs, scratch, arch, tar)
    with ZipFile(verified_input(pins["cpython_development"], inputs)) as archive:
        for member in archive_members(archive):
            path = Path(member.filename)
            if member.is_dir() or (path.parts[0] != "include" and path.as_posix() != "libs/python311.lib"):
                continue
            destination = sdk / path
            destination.parent.mkdir(parents=True, exist_ok=True)
            with archive.open(member) as stream, destination.open("xb") as output:
                shutil.copyfileobj(stream, output)

    source = SOURCE / CHM_SOURCE
    module_source = source / "recollchm"
    module = root / CHM_MODULE
    module.parent.mkdir()
    units = ("swig_chm.c", "chm_lib.c", "lzx.c")
    link_inputs = link_helper([
        compiler, "-shared", "-O2", "-DSWIG_COBJECT_TYPES", "-Dffs=__builtin_ffs",
        "-Wl,--no-insert-timestamp", f"-ffile-prefix-map={SOURCE}=.",
        "-I", "cpython/include", *(module_source / unit for unit in units),
        sdk / "libs/python311.lib", "-o", module,
    ], scratch, label="CHM bindings", extra_roots={"cpython-development": sdk})
    imports = copy_closure([module], module.parent, {}, {"python311.dll"}, machine=machine, readobj=readobj)
    if "python311.dll" not in imports[module.name]:
        raise ValueError("CHM binding does not import the CPython 3.11 ABI")
    for name in ("__init__.py", "chm.py", "chmlib.py"):
        shutil.copyfile(module_source / name, module.parent / name)
    notice = root / "licenses"
    notice.mkdir()
    for name in ("AUTHORS", "COPYING", "README-RECOLL.txt"):
        shutil.copyfile(source / name, notice / name)
    shutil.copyfile(compiler.parent.parent / "LICENSE.TXT", notice / "LLVM-runtime.txt")
    pins["local_source"] = {
        (CHM_SOURCE / "recollchm" / name).as_posix(): sha256(module_source / name)
        for name in sorted((*units, "chm_lib.h", "lzx.h", "swig_chm.i"))
    }
    pins["link_inputs"] = link_inputs
    return {CHM_MODULE: imports[module.name]}


def stage_commands(root, scratch, inputs, pins, lock, pack, arch, machine, readobj, tar):
    component = lock["packs"][pack]
    prefix = lock["targets"][arch]["prefix"]
    programs = COMMANDS[pack]
    provider = component["program_provider"]
    binary_dir = root / "bin" if pack == "djvu" else root
    binary_dir.mkdir(exist_ok=True)
    (root / "licenses").mkdir()
    providers = {}
    origins = {}
    installed = {}
    for name, pin in pins["binaries"].items():
        expanded = scratch / name
        installed[name] = extract_package(
            verified_input(pin, inputs), expanded, prefix, tar, programs=programs,
            resources=(DJVU_MESSAGES.as_posix(),) if name == "djvulibre" else (),
        )
        copy_notices(expanded, installed[name], root / "licenses" / name)
        dlls = dlls_at(installed[name] / "bin")
        if providers.keys() & dlls.keys():
            raise ValueError(f"{name}: competing DLL providers for {pack}")
        providers.update(dlls)
        origins.update({dll: name for dll in dlls})

    for pin in pins["sources"].values():
        verified_input(pin, inputs)
    if pack == "djvu":
        shutil.copytree(installed[provider] / DJVU_MESSAGES, root / DJVU_MESSAGES)
        # This MSYS2 binary archive omits the upstream notices. Read them
        # directly from its corresponding source and matching build recipe.
        pin = pins["sources"][provider]
        source = verified_input(pin, inputs)
        version = component["version"].split("-", 1)[0]
        inner = f"djvulibre-{version}.tar.gz"
        expanded = scratch / "source"
        expanded.mkdir()
        run_tar(tar, "-xf", source, "-C", expanded, f"mingw-w64-djvulibre/{inner}")
        extract_from_source(expanded / "mingw-w64-djvulibre" / inner, {
            f"djvulibre-{version}/{name}": name for name in ("COPYING", "COPYRIGHT")
        }, root / "licenses" / provider)

    seeds = [installed[provider] / "bin" / name for name in programs]
    origins.update({name: provider for name in programs})
    imports = copy_closure(seeds, binary_dir, providers, (), machine=machine, readobj=readobj)
    for name in programs:
        stage_utf8_manifest(binary_dir / name, SOURCE, readobj, allow_version=pack == "wordperfect")
    return {binary_dir.relative_to(root) / name: {"imports": dlls, "archive": origins[name.casefold()]}
            for name, dlls in imports.items()}


def build(inputs, output, lock, pack, arch, readobj, tar):
    if output.exists():
        raise ValueError(f"pack output already exists: {output}")
    output.parent.mkdir(parents=True, exist_ok=True)
    machine = MACHINES[arch]
    pins = inputs_for(lock, pack, arch)
    with tempfile.TemporaryDirectory(prefix=".recoll-specialist-", dir=output.parent) as directory:
        scratch = Path(directory)
        package = scratch / "package"
        root = package / ROOTS[pack]
        root.mkdir(parents=True)
        if pack == "chm":
            imports = {path: {"imports": dlls} for path, dlls in
                       stage_chm(root, scratch, inputs, pins, arch, machine, readobj, tar).items()}
            stage_nested_notices(package, "chm", SOURCE)
        else:
            imports = stage_commands(root, scratch, inputs, pins, lock, pack, arch, machine, readobj, tar)

        evidence = {
            "schema": 1, "pack": pack, "version": lock["packs"][pack]["version"],
            "architecture": arch, "machine": f"0x{machine:04x}", "inputs": pins,
            "source": source_pins(SOURCE),
            "pe": {
                (ROOTS[pack] / path).as_posix(): {**record, "sha256": sha256(root / path)}
                for path, record in sorted(imports.items())
            },
            "resources": {
                path.relative_to(package).as_posix(): sha256(path)
                for path in sorted(root.rglob("*")) if path.is_file() and path.relative_to(root) not in imports
            },
        }
        (package / manifest_path(pack)).write_text(json.dumps(evidence, indent=2) + "\n", encoding="utf-8")
        pending = scratch / "overlay.zip"
        with ZipFile(pending, "w", compression=ZIP_DEFLATED) as archive:
            for path in sorted(root.rglob("*")):
                if path.is_file():
                    member = ZipInfo(path.relative_to(package).as_posix())
                    member.compress_type = ZIP_DEFLATED
                    with path.open("rb") as source, archive.open(member, "w") as target:
                        shutil.copyfileobj(source, target)
        pending.rename(output)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--arch", required=True, choices=MACHINES)
    parser.add_argument("--pack", required=True, choices=ROOTS)
    parser.add_argument("--inputs", required=True, type=Path)
    parser.add_argument("--acquire", action="store_true", help="download and verify the build inputs only")
    parser.add_argument("--output", type=Path)
    parser.add_argument("--readobj", type=Path)
    parser.add_argument("--tar", type=Path)
    args = parser.parse_args()
    lock = json.loads(LOCK.read_bytes())
    try:
        if args.acquire:
            acquire(lock, args.pack, args.arch, args.inputs)
        else:
            if None in (args.output, args.readobj, args.tar):
                parser.error("building requires --output, --readobj and --tar")
            build(args.inputs.resolve(), args.output.resolve(), lock, args.pack, args.arch,
                  args.readobj.resolve(), args.tar.resolve())
    except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
        print(f"Specialist pack failed: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
