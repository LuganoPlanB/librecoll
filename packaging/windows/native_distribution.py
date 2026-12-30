#!/usr/bin/env python3
"""Build a Windows ZIP set offline from clean source and reviewed local inputs."""

import argparse
import ctypes
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import uuid
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo

if sys.flags.isolated and __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent))

from archive_inputs import archive_pins
from distribution_audit import json_bytes
from distribution_source import reconstruct_source, source_pins
from document_inputs import document_pins
from media_inputs import media_pins
import ocr_pack
from pdf_inputs import input_path, pins_for, verified_input
from pristine_probe import MACHINES, archive_members, pe_machine
import specialist_pack
from stage_runtime import LOCK as PYTHON_LOCK, sha256


ROOT = Path(__file__).resolve().parents[2]
TOOLS_LOCK = Path(__file__).with_name("native-build-tools.lock.json")
TARGET = {"x86_64": "x64", "arm64": "arm64"}
HEADLESS = {
    "qtgui": "false", "recollq": "true", "python-module": "true", "python-chm": "false",
    "python-aspell": "false", "aspell": "false", "semantic": "false", "x11mon": "false",
    "systemd": "false", "inotify": "false", "fam": "false", "fsevents": "false",
    "libmagic": "true", "idxthreads": "false",
}
LOCAL_PATHS = (
    "source", "upstream", "cache", "python_dev", "vcpkg", "installed", "msvc", "sdk", "crt",
    "crt_terms", "crt_redist_list", "git", "tar",
)


def input_pins(arch):
    tools = json.loads(TOOLS_LOCK.read_bytes())
    python = json.loads(PYTHON_LOCK.read_bytes())["targets"][arch]
    poppler, _, pdf = pins_for(arch)
    document, target, compiler = document_pins(arch, host=f"windows-{arch}")
    sevenzip, archive = archive_pins(arch)
    ocr = json.loads(ocr_pack.LOCK.read_bytes())
    specialist = json.loads(specialist_pack.LOCK.read_bytes())
    inputs = [
        python["development"], python["embedded"], tools["meson"]["wheel"], tools["ninja"][arch],
        poppler["source"], pdf["wheel"], *pdf["archives"].values(), compiler, target["antiword"],
        *(document[key]["source"] for key in ("antiword", "unrtf", "pyyaml")),
        sevenzip["source"], *(row["wheel"] for row in archive.values()),
        *(row["wheel"] for row in media_pins(arch).values()),
        *ocr["targets"][arch]["archives"].values(), *ocr["languages"].values(),
    ]
    for kind in ("djvu", "wordperfect"):
        pins = specialist_pack.inputs_for(specialist, kind, arch)
        inputs.extend((*pins["binaries"].values(), *pins["sources"].values()))
    by_name = {}
    for pin in inputs:
        name = input_path(pin, Path()).name
        previous = by_name.setdefault(name, {key: pin[key] for key in ("url", "sha256")})
        if previous["sha256"] != pin["sha256"]:
            raise ValueError(f"competing build input hashes for {name}")
    return by_name


def native_machine():
    if sys.platform != "win32":
        raise ValueError("use a matching native Windows machine")
    process, native = ctypes.c_ushort(), ctypes.c_ushort()
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.GetCurrentProcess.restype = ctypes.c_void_p
    identify = kernel.IsWow64Process2
    identify.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_ushort), ctypes.POINTER(ctypes.c_ushort)]
    if not identify(kernel.GetCurrentProcess(), ctypes.byref(process), ctypes.byref(native)):
        raise ctypes.WinError(ctypes.get_last_error())
    if process.value:
        raise ValueError("the bootstrap Python is running under Windows emulation")
    return native.value


def git_read(git, source, *args):
    return subprocess.check_output(
        [git, "--no-optional-locks", "-C", source, *args], text=True, timeout=90,
    ).strip()


def resolved_inputs(config):
    if config["schema"] != 1 or config["architecture"] not in TARGET:
        raise ValueError("unsupported native build configuration")
    paths = {}
    missing = []
    for key in LOCAL_PATHS:
        original = Path(config[key])
        if not original.is_absolute():
            raise ValueError(f"{key} must name an absolute local path")
        paths[key] = original.resolve()
        if not paths[key].exists():
            missing.append(f"{key} ({original})")
    if missing:
        raise ValueError("unavailable provisioned inputs: " + ", ".join(missing))
    if paths["source"] != ROOT:
        raise ValueError("run native_distribution.py from the configured source checkout")
    if any(paths["python_dev"].is_relative_to(paths[key]) for key in ("cache", "source")):
        raise ValueError("python_dev must be outside the cache and source")
    return paths


def propagate_walk_error(error):
    raise error


def tree_entries(root):
    if not root.is_dir():
        raise ValueError(f"missing immutable input directory: {root}")
    for parent, directories, files in os.walk(root, onerror=propagate_walk_error):
        directories.sort()
        for name in sorted(directories + files):
            path = Path(parent) / name
            info = path.lstat()
            if (path.is_symlink() or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT):
                raise ValueError(f"linked tree input: {path}")
            relative = path.relative_to(root).as_posix()
            if stat.S_ISREG(info.st_mode):
                yield relative, sha256(path)
            elif stat.S_ISDIR(info.st_mode):
                yield relative, None
            else:
                raise ValueError(f"nonregular tree input: {path}")


def entries_digest(entries):
    digest = hashlib.sha256()
    for relative, checksum in entries:
        name = relative.encode("utf-8") + b"\0"
        digest.update(b"D\0" + name if checksum is None else b"F\0" + name + bytes.fromhex(checksum))
    return digest.hexdigest()


def tree_digest(root):
    return entries_digest(tree_entries(root))


def python_dev_archive(cache, arch):
    pin = json.loads(PYTHON_LOCK.read_bytes())["targets"][arch]["development"]
    return ZipFile(verified_input(pin, cache))


def prepare_python(cache, arch, directory):
    with python_dev_archive(cache, arch) as archive:
        members = list(archive_members(archive))
        directory.mkdir()
        for member in members:
            path = directory / member.filename
            if member.is_dir():
                path.mkdir(parents=True, exist_ok=True)
            else:
                path.parent.mkdir(parents=True, exist_ok=True)
                with archive.open(member) as original, path.open("xb") as destination:
                    shutil.copyfileobj(original, destination)
    # The source Meson files look up python3 by name.
    with (directory / "python.exe").open("rb") as original, (directory / "python3.exe").open("xb") as alias:
        shutil.copyfileobj(original, alias)


def verify_python_dev(cache, arch, directory):
    expected = {}
    with python_dev_archive(cache, arch) as archive:
        for member in archive_members(archive):
            path = Path(member.filename)
            for parent in path.parents:
                if parent != Path("."):
                    expected[parent.as_posix()] = None
            if member.is_dir():
                expected[path.as_posix()] = None
            else:
                with archive.open(member) as stream:
                    expected[member.filename] = hashlib.file_digest(stream, "sha256").hexdigest()
    expected["python3.exe"] = expected["python.exe"]
    actual = dict(tree_entries(directory))
    if expected != actual:
        changed = sorted(name for name in expected.keys() | actual.keys()
                         if name not in expected or name not in actual or expected[name] != actual[name])
        raise ValueError(f"Python development tree differs from the pinned archive: {', '.join(changed[:5])}")
    return entries_digest(actual.items())


def inspect_inputs(config, paths):
    arch = config["architecture"]
    target = TARGET[arch]
    if native_machine() != MACHINES[arch]:
        raise ValueError(f"native host does not match {arch}")
    if config.get("sdk_version") is None or not re.fullmatch(r"\d+\.\d+\.\d+\.\d+", config["sdk_version"]):
        raise ValueError("sdk_version must be an exact Windows SDK version")
    sdk_version = config["sdk_version"]
    msvc_bin = paths["msvc"] / "bin" / f"Host{target}" / target
    sdk_bin = paths["sdk"] / "bin" / sdk_version / target
    installed = paths["installed"]
    triplet = f"{target}-windows-release"
    if installed.name != triplet or not (installed.parent / "vcpkg/status").is_file():
        raise ValueError(f"installed must name a complete {triplet} vcpkg snapshot")
    source = paths["source"]
    git = paths["git"]
    status = git_read(git, source, "status", "--porcelain", "--untracked-files=all", "--ignored")
    worktree = config.get("candidate_worktree", False)
    if not isinstance(worktree, bool):
        raise ValueError("candidate_worktree must be a boolean")
    if any(line.startswith("!!") for line in status.splitlines()) or status and not worktree:
        raise ValueError("use clean source inputs without ignored files, or opt in to a reviewed candidate worktree")
    if git_read(git, paths["vcpkg"], "status", "--porcelain", "--untracked-files=no"):
        raise ValueError("vcpkg tracked source must match the pinned commit")
    baseline = json.loads((source / "vcpkg.json").read_bytes())["builtin-baseline"]
    if git_read(git, paths["vcpkg"], "rev-parse", "HEAD") != baseline:
        raise ValueError("vcpkg checkout differs from the Recoll builtin-baseline")
    for directory, names in (
        (msvc_bin, ("cl.exe", "link.exe", "nmake.exe")),
        (sdk_bin, ("rc.exe", "mt.exe")),
        (installed / "tools/pkgconf", ("pkgconf.exe",)),
        (paths["crt"], ("msvcp140.dll", "vcruntime140.dll")),
    ):
        for name in names:
            if not (directory / name).is_file():
                raise ValueError(f"missing desktop build input: {directory / name}")
    pins = input_pins(arch)
    for pin in pins.values():
        verified_input(pin, paths["cache"])
    for key in ("crt_terms", "crt_redist_list"):
        if not paths[key].is_file() or not paths[key].stat().st_size:
            raise ValueError(f"{key} must name a nonempty file")
    receipt = {
        "schema": 1, "architecture": arch, "source_revision": git_read(git, source, "rev-parse", "HEAD"),
        "source_tree": reconstruct_source(source, paths["upstream"], worktree, git), "candidate_worktree": worktree,
        "windows": ".".join(str(value) for value in sys.getwindowsversion()[:3]),
        "msvc_version": paths["msvc"].name, "sdk_version": sdk_version,
        "python_dev_path": str(paths["python_dev"]),
        "source": source_pins(source), "vcpkg_baseline": baseline,
        "vcpkg_triplet_sha256": sha256(source / ".github/vcpkg-triplets" / f"{triplet}.cmake"),
        "files": {key: sha256(paths[key]) for key in ("git", "tar", "crt_terms", "crt_redist_list")},
        "trees": {key: tree_digest(path) for key, path in {
            "msvc": paths["msvc"], "sdk_bin": sdk_bin, "sdk_include": paths["sdk"] / "Include" / sdk_version,
            "sdk_lib": paths["sdk"] / "Lib" / sdk_version, "installed": installed,
            "installed_vcpkg": installed.parent / "vcpkg", "crt": paths["crt"],
        }.items()},
        "archive_inputs": pins,
    }
    receipt["trees"]["python_dev"] = verify_python_dev(paths["cache"], arch, paths["python_dev"])
    return receipt


def extract_tools(cache, arch, directory):
    tools = json.loads(TOOLS_LOCK.read_bytes())
    meson_home = directory / "meson"
    meson_home.mkdir(parents=True)
    with ZipFile(verified_input(tools["meson"]["wheel"], cache)) as archive:
        for member in archive_members(archive):
            if member.is_dir() or not member.filename.startswith("mesonbuild/"):
                continue
            path = meson_home / member.filename
            path.parent.mkdir(parents=True, exist_ok=True)
            with archive.open(member) as original, path.open("xb") as destination:
                shutil.copyfileobj(original, destination)
    launcher = meson_home / "meson.py"
    launcher.write_text(
        "import sys\nfrom pathlib import Path\n"
        "sys.path.insert(0, str(Path(__file__).resolve().parent))\n"
        "from mesonbuild.mesonmain import main\nraise SystemExit(main())\n", encoding="ascii",
    )
    ninja = tools["ninja"][arch]
    with ZipFile(verified_input(ninja, cache)) as archive, archive.open(ninja["executable"]) as original:
        if pe_machine(original) != MACHINES[arch]:
            raise ValueError("pinned Ninja has the wrong PE machine")
        original.seek(0)
        with (directory / "ninja.exe").open("xb") as destination:
            shutil.copyfileobj(original, destination)
    _, _, llvm = document_pins(arch, host=f"windows-{arch}")
    analyzer_home = directory / "llvm"
    analyzer_home.mkdir()
    with ZipFile(verified_input(llvm, cache)) as archive:
        for member in archive_members(archive):
            parts = member.filename.split("/")
            if (not member.is_dir() and len(parts) == 3 and parts[1] == "bin"
                    and (parts[2] == "llvm-readobj.exe" or parts[2].casefold().endswith(".dll"))):
                with archive.open(member) as original:
                    if pe_machine(original) != MACHINES[arch]:
                        raise ValueError(f"pinned LLVM tool member has the wrong PE machine: {parts[2]}")
                    original.seek(0)
                    with (analyzer_home / parts[2]).open("xb") as destination:
                        shutil.copyfileobj(original, destination)
    analyzer = analyzer_home / "llvm-readobj.exe"
    if not analyzer.is_file():
        raise ValueError("pinned LLVM-MinGW is missing llvm-readobj.exe")
    return launcher, analyzer


def build_environment(paths, receipt, output):
    arch = receipt["architecture"]
    target = TARGET[arch]
    installed = paths["installed"]
    sdk = paths["sdk"]
    version = receipt["sdk_version"]
    system = Path(os.environ["SystemRoot"])
    sdk_include = sdk / "Include" / version
    sdk_lib = sdk / "Lib" / version
    ms = paths["msvc"]
    tools = output / "tools"
    path = (paths["python_dev"], tools, installed / "bin", ms / "bin" / f"Host{target}" / target,
            sdk / "bin" / version / target, system / "System32", system)
    environment = {key: os.environ[key] for key in ("SystemRoot", "SystemDrive", "ComSpec", "ProgramFiles",
                                                    "ProgramFiles(x86)", "NUMBER_OF_PROCESSORS") if key in os.environ}
    environment.update({
        "WINDIR": str(system),
        "PROCESSOR_ARCHITECTURE": "AMD64" if arch == "x86_64" else "ARM64",
        "PATH": os.pathsep.join(map(str, path)),
        "INCLUDE": os.pathsep.join(map(str, (installed / "include", ms / "include",
                                            *(sdk_include / name for name in ("ucrt", "shared", "um", "winrt", "cppwinrt"))))),
        "LIB": os.pathsep.join(map(str, (installed / "lib", ms / "lib" / target,
                                        sdk_lib / "ucrt" / target, sdk_lib / "um" / target))),
        "PKG_CONFIG": str(installed / "tools/pkgconf/pkgconf.exe"),
        "PKG_CONFIG_PATH": os.pathsep.join(map(str, (installed / "lib/pkgconfig", installed / "share/pkgconfig"))),
        "CC": "cl.exe", "CXX": "cl.exe", "LINK": "/Brepro", "VCToolsVersion": receipt["msvc_version"],
        "VCToolsInstallDir": str(ms), "WindowsSdkDir": str(sdk), "WindowsSDKVersion": version,
        "VSCMD_ARG_HOST_ARCH": target, "VSCMD_ARG_TGT_ARCH": target,
        "NINJA": str(tools / "ninja.exe"), "TEMP": str(output / "temp"), "TMP": str(output / "temp"),
        "HOME": str(output / "profile"), "USERPROFILE": str(output / "profile"),
        "LOCALAPPDATA": str(output / "profile"), "APPDATA": str(output / "profile"),
        "PYTHONDONTWRITEBYTECODE": "1", "PYTHONNOUSERSITE": "1",
    })
    return environment


def write_zip(package, output):
    with ZipFile(output, "x", compression=ZIP_DEFLATED) as archive:
        for path in sorted(package.rglob("*")):
            if path.is_file():
                member = ZipInfo(path.relative_to(package).as_posix())
                member.compress_type = ZIP_DEFLATED
                with path.open("rb") as payload, archive.open(member, "w") as destination:
                    shutil.copyfileobj(payload, destination)


def build(paths, receipt, output, input_lock):
    output.mkdir()
    for name in ("temp", "profile", "packages"):
        (output / name).mkdir()
    (output / "input-lock.json").write_bytes(input_lock)
    commands = output / "commands.jsonl"
    env = build_environment(paths, receipt, output)

    def run(*argv, timeout=3600):
        line = {"cwd": str(output), "argv": [str(value) for value in argv]}
        with commands.open("a", encoding="utf-8") as stream:
            stream.write(json.dumps(line) + "\n")
        subprocess.run(argv, env=env, cwd=output, check=True, timeout=timeout)

    source, cache = paths["source"], paths["cache"]
    arch = receipt["architecture"]
    python = paths["python_dev"] / "python.exe"
    meson, readobj = extract_tools(cache, arch, output / "tools")
    scripts = source / "packaging/windows"
    build_dir, package = output / "build", output / "package"
    run(python, "-IB", meson, "setup", build_dir, source / "src", "--backend", "ninja",
        "--buildtype", "release", "--wrap-mode", "nodownload", "--prefix", "C:/recoll-headless",
        *(f"-D{key}={value}" for key, value in HEADLESS.items()))
    run(python, "-IB", meson, "compile", "-C", build_dir)
    embedded = json.loads(PYTHON_LOCK.read_bytes())["targets"][arch]["embedded"]
    run(python, "-B", scripts / "stage_runtime.py", "--arch", arch, "--source", source,
        "--build", build_dir, "--installed", paths["installed"], "--crt", paths["crt"],
        "--crt-version", receipt["msvc_version"], "--crt-terms", paths["crt_terms"],
        "--crt-redist-list", paths["crt_redist_list"], "--embedded", input_path(embedded, cache),
        "--output", package, "--readobj", readobj, "--tar", paths["tar"],
        *(flag for role in ("pdf", "doc", "archive", "media") for flag in (f"--{role}-inputs", cache)))
    packages = output / "packages"
    write_zip(package, packages / f"recoll-headless-windows-{arch}.zip")
    for kind in ("ocr", "chm", "djvu", "wordperfect"):
        program, suffix = ("ocr_pack.py", "ocr") if kind == "ocr" else ("specialist_pack.py", f"specialist-{kind}")
        isolated = "-B" if kind == "ocr" else "-IB"
        pack_args = () if kind == "ocr" else ("--pack", kind)
        run(python, isolated, scripts / program, *pack_args, "--arch", arch, "--inputs", cache,
            "--output", packages / f"recoll-headless-windows-{suffix}-{arch}.zip",
            "--readobj", readobj, "--tar", paths["tar"])
    inventory = output / "distribution-inventory.json"
    run(python, "-IB", scripts / "distribution_audit.py", "--arch", arch, "--packages", packages,
        "--readobj", readobj, "--output", inventory)
    package_info = json.loads(inventory.read_bytes())
    if reconstruct_source(source, paths["upstream"], receipt["candidate_worktree"], paths["git"]) != receipt["source_tree"]:
        raise ValueError("source tree changed during the native build")
    if tree_digest(paths["python_dev"]) != receipt["trees"]["python_dev"]:
        raise ValueError("Python development tree changed during the native build")
    (packages / "native-build.json").write_bytes(json_bytes({
        "schema": 1, "build_id": str(uuid.uuid4()), "architecture": arch,
        "input_lock_sha256": hashlib.sha256(input_lock).hexdigest(),
        "source_revision": receipt["source_revision"], "source_tree": receipt["source_tree"],
        "archives": package_info["archives"],
        "commands_sha256": sha256(commands), "inventory_sha256": sha256(inventory),
    }))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="action", required=True)
    inputs = commands.add_parser("inputs")
    inputs.add_argument("--arch", choices=TARGET, required=True)
    prepare = commands.add_parser("prepare-python")
    prepare.add_argument("--arch", choices=TARGET, required=True)
    prepare.add_argument("--cache", type=Path, required=True)
    prepare.add_argument("--output", type=Path, required=True)
    for action in ("probe", "build"):
        command = commands.add_parser(action)
        command.add_argument("--config", type=Path, required=True)
        command.add_argument("--output", type=Path, required=True)
        if action == "build":
            command.add_argument("--lock", type=Path, required=True)
    args = parser.parse_args()
    try:
        if args.action == "inputs":
            print(json_bytes(input_pins(args.arch)).decode(), end="")
            return 0
        if args.action == "prepare-python":
            cache, output = args.cache.resolve(), args.output.resolve()
            if output.exists() or output.is_relative_to(cache) or output.is_relative_to(ROOT):
                raise ValueError("Python development output must be a new path outside the cache and source")
            prepare_python(cache, args.arch, output)
            return 0
        config = json.loads(args.config.read_bytes())
        paths = resolved_inputs(config)
        output = args.output.resolve()
        if output.exists() or any(output.is_relative_to(path) for path in paths.values() if path.is_dir()):
            raise ValueError("output must be a new path outside the immutable input trees")
        receipt = inspect_inputs(config, paths)
        if args.action == "probe":
            with output.open("xb") as stream:
                stream.write(json_bytes(receipt))
            return 0
        approved = args.lock.read_bytes()
        if json.loads(approved) != receipt:
            raise ValueError("observed native inputs differ from the reviewed build input lock")
        build(paths, receipt, output, approved)
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as error:
        print(f"native distribution build failed: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
