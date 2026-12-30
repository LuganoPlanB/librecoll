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
import tarfile
import tempfile
from zipfile import BadZipFile, ZipFile

from archive_inputs import ARCHIVE_TOOLS, SEVENZIP, SEVENZIP_NOTICES, archive_pins, build_sevenzip
from distribution_source import copy_msys_source_notices, source_pins, stage_nested_notices
from document_inputs import DOCUMENT_TOOLS, build_unrtf, document_pins, extract_from_source, stage_pyyaml
from media_inputs import IMAGE_DISPATCH, IMAGE_HANDLER, IMAGE_MIMES, media_pins
from native_provenance import stage_native_provenance
from pristine_probe import INDEX, MACHINES, PYTHON_MODULES, PYTHON_SOURCE, QUERY, archive_members, pe_machine
from pdf_inputs import POPPLER, POPPLER_TOOLS, build_streaming_pdfdetach, pins_for, verified_input


LOCK = Path(__file__).with_name("python311.lock.json")
INTERPRETER = Path("Share/filters/python")
PYTHON_DLL = "python311.dll"
PE_SUFFIXES = {".dll", ".exe", ".pyd"}
EMBEDDED_CRT = {"vcruntime140.dll", "vcruntime140_1.dll"}

# Windows 10+ supplies these DLLs and the API set contracts. Resolve every
# other import against the selected vcpkg, CPython or MSVC redistributable inputs.
WINDOWS_DLLS = frozenset("""
    advapi32 avrt bcrypt bcryptprimitives cabinet cfgmgr32 comctl32 comdlg32
    crypt32 cryptbase cryptsp dnsapi dwmapi dwrite gdi32 imagehlp imm32 iphlpapi
    kernel32 kernelbase mpr msi msimg32 msvcrt mswsock ncrypt netapi32 normaliz ntdll
    ole32 oleacc oleaut32 pathcch pdh powrprof propsys psapi rpcrt4 secur32 setupapi shell32
    shlwapi user32 userenv ucrtbase usp10 version winhttp wininet winmm wintrust xmllite
    wldap32 ws2_32 wsock32 wtsapi32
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


def run_tar(tar, *args):
    result = subprocess.run(
        [tar, *args], capture_output=True, timeout=120, check=False,
        text=True, encoding="utf-8", errors="replace",
    )
    if result.returncode:
        raise ValueError(f"{tar} could not read dependency archive: {result.stderr.strip()}")
    return result.stdout.splitlines()


def extract_poppler_package(archive, output, prefix, name, tar):
    names = []
    for member in run_tar(tar, "-tf", archive):
        if member.endswith("/"):
            continue
        path = Path(member)
        if path.is_absolute() or "\\" in member or ":" in member or ".." in path.parts:
            raise ValueError(f"{archive.name}: unsafe tar member {member!r}")
        if (
            member == ".PKGINFO"
            or member.startswith(f"{prefix}/share/licenses/")
            or (name == "poppler-data" and member.startswith(f"{prefix}/share/poppler/"))
            or (name == "poppler" and (member.startswith(f"{prefix}/include/poppler/")
                                       or member == f"{prefix}/lib/libpoppler.dll.a"))
            or (path.parts[:-1] == (prefix, "bin") and (
                path.suffix.casefold() == ".dll" or (name == "poppler" and path.name in POPPLER_TOOLS)
            ))
        ):
            names.append(member)
    if ".PKGINFO" not in names or len(set(name.casefold() for name in names)) != len(names):
        raise ValueError(f"{archive.name}: missing metadata or conflicting tar members")
    output.mkdir()
    run_tar(tar, "-xf", archive, "-C", output, *names)
    for member in names:
        path = output / member
        if path.is_symlink() or not path.is_file() or not path.resolve().is_relative_to(output):
            raise ValueError(f"{archive.name}: expected a regular file for {member}")


def stage_utf8_manifest(executable, source, readobj, *, allow_version=False):
    # An embedded manifest would take precedence over this sidecar.
    result = subprocess.run(
        [readobj, "--coff-resources", executable], capture_output=True, timeout=30, check=False,
    )
    empty = re.search(rb"Resources \[\s*\]", result.stdout)
    types = [line.strip() for line in result.stdout.splitlines() if line.startswith(b"  Type: ")]
    version_only = allow_version and types == [b"Type: VERSIONINFO (ID 16) ["]
    if result.returncode or not (empty or version_only):
        raise ValueError(f"{executable.name}: unexpected PE resources before adding the UTF-8 manifest")
    template = (source / "packaging/windows/poppler.manifest").read_text(encoding="utf-8")
    manifest = template.replace("Recoll.Poppler", f"Recoll.Filters.{executable.stem}")
    executable.with_suffix(".exe.manifest").write_text(manifest, encoding="utf-8")


def stage_poppler(package, inputs, scratch, source, arch, tar, machine, readobj, compiler, compiler_pin):
    poppler, _, target = pins_for(arch)
    prefix = target["prefix"]
    licenses = package / POPPLER / "share/licenses"
    tools = package / POPPLER / "bin"
    tools.mkdir(parents=True)
    providers = {}
    origins = {}
    for name, pin in target["archives"].items():
        archive = verified_input(pin, inputs)
        expanded = scratch / f"poppler-{name}"
        extract_poppler_package(archive, expanded, prefix, name, tar)
        extracted = expanded / prefix
        notice = licenses / name
        notice.mkdir(parents=True)
        shutil.copyfile(expanded / ".PKGINFO", notice / "PACKAGE.txt")
        installed_licenses = extracted / "share/licenses"
        if installed_licenses.is_dir():
            shutil.copytree(installed_licenses, notice, dirs_exist_ok=True)
        copy_msys_source_notices(expanded / ".PKGINFO", notice)
        bindir = extracted / "bin"
        if bindir.is_dir():
            dlls = dlls_at(bindir)
            if providers.keys() & dlls.keys():
                raise ValueError(f"{archive.name}: competing Poppler DLL providers")
            providers.update(dlls)
            origins.update({dll: name for dll in dlls})

    source_archive = verified_input(poppler["source"], inputs)
    with tarfile.open(source_archive, "r:xz") as archive:
        for license_name in ("COPYING", "COPYING3"):
            license_file = archive.extractfile(f"poppler-{poppler['version']}/{license_name}")
            if license_file is None:
                raise ValueError(f"{source_archive.name} is missing {license_name}")
            with license_file, (licenses / "poppler" / license_name).open("xb") as output:
                shutil.copyfileobj(license_file, output)

    binary_dir = scratch / "poppler-poppler" / prefix / "bin"
    built = scratch / "pdfdetach.exe"
    link_inputs = build_streaming_pdfdetach(source_archive, poppler["version"], compiler,
                                            binary_dir.parent, scratch / "pdfdetach-build", built)
    shutil.copyfile(built, binary_dir / built.name)
    shutil.copyfile(compiler.parent.parent / "LICENSE.TXT", licenses / "poppler/LLVM-runtime.txt")
    seeds = [binary_dir / name for name in POPPLER_TOOLS]
    # NSS discovers these modules at runtime, outside the static import table.
    for name in ("freebl3.dll", "softokn3.dll", "nssckbi.dll"):
        if name not in providers:
            raise ValueError(f"Poppler NSS runtime is missing {name}")
        seeds.append(providers[name])
    origins.update({name: "poppler" for name in POPPLER_TOOLS})
    imports = copy_closure(seeds, tools, providers, (), machine=machine, readobj=readobj)
    for name in POPPLER_TOOLS:
        stage_utf8_manifest(tools / name, source, readobj)

    data = scratch / "poppler-poppler-data" / prefix / "share/poppler"
    for expected in ("cMap", "cidToUnicode", "nameToUnicode", "unicodeMap"):
        if not (data / expected).is_dir():
            raise ValueError(f"Poppler encoding data is missing {expected}")
    shutil.copytree(data, package / POPPLER / "share/poppler")
    resources = {
        path.relative_to(package).as_posix(): sha256(path)
        for path in sorted((package / POPPLER).rglob("*"))
        if path.is_file() and path.suffix.casefold() not in PE_SUFFIXES
    }
    return (
        {**poppler, "archives": target["archives"], "publisher_index": target["publisher_index"],
         "streaming_pdfdetach": {"compiler": compiler_pin, "source": poppler["source"], "link_inputs": link_inputs},
         "resources": resources},
        {name: {"imports": dependencies, "archive": origins[name.casefold()]}
         for name, dependencies in imports.items()},
    )


def stage_lxml(inputs, interpreter, arch, machine, readobj):
    _, lxml, target = pins_for(arch)
    pin = target["wheel"]
    wheel = verified_input(pin, inputs)
    site = interpreter / "Lib/site-packages"
    site.mkdir(parents=True)
    dist_info = f"lxml-{lxml['version']}.dist-info"
    members = []
    with ZipFile(wheel) as archive:
        for member in archive_members(archive):
            if member.filename.split("/")[0] not in ("lxml", dist_info):
                raise ValueError(f"{wheel.name}: unexpected wheel member {member.filename}")
            if not member.is_dir():
                path = site / member.filename
                path.parent.mkdir(parents=True, exist_ok=True)
                with archive.open(member) as original, path.open("xb") as copy:
                    shutil.copyfileobj(original, copy)
                members.append((INTERPRETER / path.relative_to(interpreter)).as_posix())
    if len(list((site / "lxml").glob("etree.cp311-win_*.pyd"))) != 1:
        raise ValueError(f"{wheel.name}: missing CPython 3.11 etree extension")
    imports = {}
    available = dlls_at(interpreter)
    for path in sorted(site.rglob("*.pyd")):
        dependencies = read_imports(path, machine, readobj)
        if PYTHON_DLL not in dependencies:
            raise ValueError(f"{path.name}: expected CPython 3.11 ABI")
        for dependency in dependencies:
            if dependency not in available and not is_windows_dll(dependency):
                raise ValueError(f"{path.name}: unresolved lxml dependency {dependency}")
        imports[path.relative_to(interpreter).as_posix()] = dependencies
    return {**lxml, "wheel": pin, "members": sorted(members)}, imports


def extract_document_compiler(inputs, scratch, arch, tar):
    _, target, toolchain = document_pins(arch)
    compiler_archive = verified_input(toolchain, inputs)
    toolchain_root = scratch / "llvm-mingw"
    toolchain_root.mkdir()
    run_tar(tar, "-xf", compiler_archive, "-C", toolchain_root)
    toolchain_dir = compiler_archive.name.removesuffix(".zip").removesuffix(".tar.xz")
    binary_dir = toolchain_root / toolchain_dir / "bin"
    suffix = ".exe" if sys.platform == "win32" else ""
    prefix = f"{target['triple']}-clang"
    return binary_dir / f"{prefix}{suffix}", binary_dir / f"{prefix}++{suffix}", toolchain


def stage_documents(package, interpreter, inputs, pdf_inputs, scratch, source, arch, tar, machine, readobj, compiler):
    lock, target, toolchain = document_pins(arch)
    prefixes = package / DOCUMENT_TOOLS
    bin_dir = prefixes / "bin"
    bin_dir.mkdir(parents=True)
    prefix = target["prefix"]
    antiword = verified_input(target["antiword"], inputs)
    antiword_root = scratch / "antiword"
    antiword_root.mkdir()
    members = run_tar(tar, "-tf", antiword)
    maps = [name for name in members if re.fullmatch(rf"{prefix}/share/antiword/[A-Za-z0-9._-]+", name)]
    if f"{prefix}/share/antiword/UTF-8.txt" not in maps:
        raise ValueError(f"{antiword.name}: missing UTF-8.txt character map")
    run_tar(tar, "-xf", antiword, "-C", antiword_root, ".PKGINFO", f"{prefix}/bin/antiword.exe", *maps)
    shutil.copyfile(antiword_root / prefix / "bin/antiword.exe", bin_dir / "antiword.exe")
    shutil.copytree(antiword_root / prefix / "share/antiword", prefixes / "share/antiword")
    antiword_source = verified_input(lock["antiword"]["source"], inputs)
    nested = "mingw-w64-antiword/antiword-0.37.tar.gz"
    run_tar(tar, "-xf", antiword_source, "-C", antiword_root, nested)
    extract_from_source(
        antiword_root / nested, {"antiword-0.37/Docs/COPYING": "share/licenses/antiword/COPYING"}, prefixes,
    )
    shutil.copyfile(antiword_root / ".PKGINFO", prefixes / "share/licenses/antiword/PACKAGE.txt")

    unrtf_archive = verified_input(lock["unrtf"]["source"], inputs)
    version = lock["unrtf"]["version"]
    unrtf_root = scratch / f"unrtf-{version}"
    run_tar(tar, "-xf", unrtf_archive, "-C", scratch)
    outputs = unrtf_root / "outputs"
    if not all((outputs / name).is_file() for name in ("html.conf", "SYMBOL.charmap")):
        raise ValueError(f"{unrtf_archive.name}: missing html.conf or SYMBOL.charmap")
    unrtf_data = prefixes / "share/unrtf"
    unrtf_data.mkdir(parents=True)
    for path in sorted(outputs.iterdir()):
        if path.suffix in (".conf", ".charmap"):
            shutil.copyfile(path, unrtf_data / path.name)
    shutil.copyfile(unrtf_root / "COPYING", prefixes / "share/licenses/UnRTF.txt")

    _, _, pdf_target = pins_for(arch)
    iconv_pin = pdf_target["archives"]["libiconv"]
    iconv_archive = verified_input(iconv_pin, pdf_inputs)
    iconv_root = scratch / "unrtf-iconv"
    iconv_root.mkdir()
    run_tar(tar, "-xf", iconv_archive, "-C", iconv_root, f"{prefix}/include/iconv.h", f"{prefix}/lib/libiconv.a")
    link_inputs = build_unrtf(unrtf_root, compiler, iconv_root / prefix, bin_dir / "unrtf.exe")

    yaml_source = verified_input(lock["pyyaml"]["source"], inputs)
    stage_pyyaml(yaml_source, lock["pyyaml"]["version"], interpreter / "Lib/site-packages")
    binaries = {}
    for exe in sorted(bin_dir.glob("*.exe")):
        imports = read_imports(exe, machine, readobj)
        if any(not is_windows_dll(name) for name in imports):
            raise ValueError(f"{exe.name}: unexpected non-system imports: {imports}")
        binaries[exe.relative_to(package).as_posix()] = {"imports": imports, "sha256": sha256(exe)}
        stage_utf8_manifest(exe, source, readobj)

    return {
        "antiword": {**lock["antiword"], "archive": target["antiword"]},
        "unrtf": {**lock["unrtf"], "compiler": toolchain, "static_iconv": iconv_pin, "link_inputs": link_inputs},
        "pyyaml": lock["pyyaml"],
        "owners": {
            path.relative_to(package).as_posix(): (
                "pyyaml" if not path.is_relative_to(prefixes) else
                "antiword" if "antiword" in path.relative_to(prefixes).as_posix().casefold() else "unrtf"
            )
            for directory in (prefixes, interpreter / "Lib/site-packages/yaml")
            for path in sorted(directory.rglob("*")) if path.is_file()
        },
        "resources": {
            path.relative_to(package).as_posix(): sha256(path)
            for directory in (prefixes, interpreter / "Lib/site-packages/yaml")
            for path in sorted(directory.rglob("*"))
            if path.is_file() and path.suffix.casefold() not in PE_SUFFIXES
        },
    }, binaries


def stage_archives(package, interpreter, inputs, scratch, arch, machine, readobj):
    sevenz, python = archive_pins(arch)
    tools = package / ARCHIVE_TOOLS
    tools.mkdir()
    executable, notices, build = build_sevenzip(
        verified_input(sevenz["source"], inputs), scratch / "7zip", sevenz["target"], arch,
    )
    executable_imports = copy_closure([executable], tools, {}, (), machine=machine, readobj=readobj)
    for notice in SEVENZIP_NOTICES:
        shutil.copyfile(notices / notice, tools / notice)
    binaries = {
        (ARCHIVE_TOOLS / SEVENZIP).as_posix(): {
            "imports": executable_imports[SEVENZIP], "sha256": sha256(tools / SEVENZIP),
        },
    }
    site = interpreter / "Lib/site-packages"
    interpreter_dlls = dlls_at(interpreter)
    resources = {
        (ARCHIVE_TOOLS / notice).as_posix(): sha256(tools / notice) for notice in SEVENZIP_NOTICES
    }
    owners = dict.fromkeys([*binaries, *resources], "7zip")
    for component, pin in python.items():
        wheel = verified_input(pin["wheel"], inputs)
        with ZipFile(wheel) as archive:
            for member in archive_members(archive):
                if member.is_dir():
                    continue
                path = site / member.filename
                if path.suffix.casefold() in {".pth", ".exe"} or member.filename.split("/")[0].endswith(".data"):
                    raise ValueError(f"{wheel.name}: unexpected wheel member {member.filename}")
                path.parent.mkdir(parents=True, exist_ok=True)
                with archive.open(member) as stream, path.open("xb") as target:
                    shutil.copyfileobj(stream, target)
                relative = path.relative_to(package).as_posix()
                owners[relative] = component
                if path.suffix.casefold() in PE_SUFFIXES:
                    imports = read_imports(path, machine, readobj)
                    for dependency in imports:
                        if dependency not in interpreter_dlls and not is_windows_dll(dependency):
                            raise ValueError(f"{path.name}: unresolved local dependency {dependency}")
                    binaries[relative] = {"imports": imports, "sha256": sha256(path)}
                else:
                    resources[relative] = sha256(path)
    return {"7zip": {**sevenz, "build": build}, "python": python, "resources": resources, "owners": owners}, binaries


def stage_media(package, interpreter, inputs, source, arch, machine, readobj):
    pins = media_pins(arch)
    site = interpreter / "Lib/site-packages"
    resources = {}
    binaries = {}
    owners = {}
    interpreter_dlls = dlls_at(interpreter)
    for name, pin in pins.items():
        wheel = verified_input(pin["wheel"], inputs)
        package_name = "PIL" if name == "pillow" else "mutagen"
        project_version = f"{name}-{pin['version']}"
        with ZipFile(wheel) as archive:
            for member in archive_members(archive):
                if member.is_dir():
                    continue
                if name == "mutagen" and member.filename.startswith((
                    f"{project_version}.data/scripts/", f"{project_version}.data/data/share/man/",
                )):
                    # The runtime uses the library, without the wheel's command-line programs.
                    continue
                path = site / member.filename
                if (member.filename.split("/")[0] not in {package_name, f"{project_version}.dist-info"}
                        or path.suffix.casefold() in {".pth", ".exe", ".dll"}):
                    raise ValueError(f"{wheel.name}: unexpected wheel member {member.filename}")
                path.parent.mkdir(parents=True, exist_ok=True)
                with archive.open(member) as original, path.open("xb") as target:
                    shutil.copyfileobj(original, target)
                relative = path.relative_to(package).as_posix()
                owners[relative] = name
                if path.suffix.casefold() == ".pyd":
                    if name != "pillow":
                        raise ValueError(f"{wheel.name}: unexpected native extension {member.filename}")
                    imports = read_imports(path, machine, readobj)
                    if PYTHON_DLL not in imports:
                        raise ValueError(f"{path.name}: expected CPython 3.11 ABI")
                    for dependency in imports:
                        if dependency not in interpreter_dlls and not is_windows_dll(dependency):
                            raise ValueError(f"{path.name}: unresolved local dependency {dependency}")
                    binaries[relative] = {"imports": imports, "sha256": sha256(path)}
                else:
                    resources[relative] = sha256(path)

    win_tag = {"x86_64": "win_amd64", "arm64": "win_arm64"}[arch]
    required = (
        site / f"PIL/_imaging.cp311-{win_tag}.pyd",
        site / f"pillow-{pins['pillow']['version']}.dist-info/licenses/LICENSE",
        site / "mutagen/__init__.py",
        site / f"mutagen-{pins['mutagen']['version']}.dist-info/licenses/COPYING",
    )
    for resource in required:
        if not resource.is_file():
            raise ValueError(f"media wheel missing {resource.relative_to(site)}")

    filters = package / "Share/filters"
    adapters = (IMAGE_HANDLER, "rclbundleocr.py")
    for adapter in adapters:
        shutil.copyfile(source / "packaging/windows" / adapter, filters / adapter)
    mimeconf = package / "Share/examples/windows/mimeconf"
    config = mimeconf.read_text(encoding="utf-8")
    for mime in IMAGE_MIMES:
        config, count = re.subn(
            rf"^{re.escape(mime)} = execm rclimg\.exe$", f"{mime} = execm {IMAGE_DISPATCH}", config, flags=re.M,
        )
        if count != 1:
            raise ValueError(f"expected exactly one Windows image handler for {mime}")
    mimeconf.write_text(config, encoding="utf-8", newline="\n")
    for resource in (mimeconf, *(filters / name for name in (*adapters, IMAGE_DISPATCH, "rclaudio.py"))):
        resources[resource.relative_to(package).as_posix()] = sha256(resource)
    return {"python": pins, "resources": resources, "owners": owners}, binaries


def stage_runtime(*, source, build, installed, crt, embedded, pdf_inputs, doc_inputs, archive_inputs, media_inputs,
                  output, arch, readobj, tar, crt_version=None, crt_terms=None, crt_redist_list=None):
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
        embedded_members = [
            path.relative_to(package).as_posix() for path in sorted(interpreter.iterdir())
            if path.name != "python311._pth"
        ]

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
        recoll_members = {
            path.relative_to(package).as_posix()
            for path in (*(package / "Share/examples").rglob("*"), *interpreter.parent.iterdir(), *python_api.glob("*.py"))
            if path.is_file()
        }
        compiler, cpp_compiler, compiler_pin = extract_document_compiler(doc_inputs, Path(scratch), arch, tar)
        poppler, poppler_imports = stage_poppler(
            package, pdf_inputs, Path(scratch), source, arch, tar, machine, readobj, cpp_compiler, compiler_pin,
        )
        lxml, lxml_imports = stage_lxml(pdf_inputs, interpreter, arch, machine, readobj)
        documents, document_binaries = stage_documents(
            package, interpreter, doc_inputs, pdf_inputs, Path(scratch), source, arch, tar, machine, readobj, compiler,
        )
        archives, archive_binaries = stage_archives(
            package, interpreter, archive_inputs, Path(scratch), arch, machine, readobj,
        )
        media, media_binaries = stage_media(package, interpreter, media_inputs, source, arch, machine, readobj)
        stage_nested_notices(package, "core", source)
        shutil.copytree(source / "docs", package / "docs")
        shutil.copyfile(source / "src/COPYING", package / "COPYING.txt")
        shutil.copyfile(source / "packaging/windows/RUNTIME.md", package / "README-windows-build.txt")
        shutil.copyfile(magic, package / "Share/magic.mgc")
        providers = (
            {name: "vcpkg" for name in vcpkg_dlls} |
            {name: "msvc-redist" for name in crt_dlls} |
            {path.name.casefold(): "cpython-embedded" for path in python_seeds} |
            {name.casefold(): "lxml-wheel" for name in lxml_imports}
        )
        evidence = {
            "architecture": arch, "machine": f"0x{machine:04x}",
            "source": source_pins(source),
            "cpython": {"version": lock["version"], **lock["targets"][arch]},
            "cpython_members": embedded_members,
            "vcpkg_baseline": vcpkg_baseline,
            "libmagic_database": {"vcpkg_path": magic.relative_to(installed).as_posix(), "sha256": sha256(magic)},
            "poppler": poppler,
            "lxml": lxml,
            "documents": documents,
            "archives": archives,
            "media": media,
            "pe": {
                (Path(prefix) / name).as_posix(): {
                    "imports": imports, "sha256": sha256(package / prefix / name),
                    "provider": providers.get(name.casefold(), "recoll-build"),
                }
                for prefix, rows in (
                    ("", cli_imports), (INTERPRETER, python_imports | lxml_imports), (PYTHON_MODULES, extension_imports),
                )
                for name, imports in sorted(rows.items())
            },
        }
        for name, record in poppler_imports.items():
            path = POPPLER / "bin" / name
            evidence["pe"][path.as_posix()] = {**record, "sha256": sha256(package / path)}
        evidence["pe"].update(document_binaries)
        evidence["pe"].update(archive_binaries)
        evidence["pe"].update(media_binaries)
        evidence["native"] = stage_native_provenance(
            package, installed, crt, crt_version, crt_terms, crt_redist_list, evidence["pe"],
            evidence["libmagic_database"],
        )
        from capability_assets import stage_capabilities
        evidence["capabilities"] = stage_capabilities(package, Path(scratch), source, arch, evidence)
        recoll_members.update(evidence["capabilities"]["resources"])
        recoll_members.update(("COPYING.txt", "README-windows-build.txt", "runtime-inputs.json",
                               (INTERPRETER / "python311._pth").as_posix()))
        recoll_members.update(path.relative_to(package).as_posix() for path in (package / "docs").rglob("*")
                              if path.is_file())
        recoll_members.update(f"Share/filters/{name}" for name in (IMAGE_HANDLER, "rclbundleocr.py")
                              if (package / "Share/filters" / name).is_file())
        evidence["recoll_members"] = sorted(recoll_members)
        (package / "runtime-inputs.json").write_text(json.dumps(evidence, indent=2) + "\n", encoding="utf-8")
        package.rename(output)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--arch", required=True, choices=MACHINES)
    for name in ("source", "build", "installed", "crt", "embedded", "pdf-inputs", "doc-inputs",
                 "archive-inputs", "media-inputs", "output", "readobj", "tar"):
        parser.add_argument(f"--{name}", type=Path, required=True)
    parser.add_argument("--crt-version")
    parser.add_argument("--crt-terms", type=Path)
    parser.add_argument("--crt-redist-list", type=Path)
    args = parser.parse_args()
    paths = {key: value.resolve() if isinstance(value, Path) else value for key, value in vars(args).items()}
    try:
        stage_runtime(**paths)
    except (OSError, ValueError, BadZipFile, KeyError, tarfile.TarError, subprocess.TimeoutExpired) as exc:
        print(f"runtime staging failed: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
