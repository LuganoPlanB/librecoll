"""Capture stable LLVM-MinGW link inputs and extracted archive members."""

import hashlib
import os
from pathlib import Path
import re
import subprocess


TRACE = re.compile(r"^(?:ld\.lld|lld-link)(?:\.exe)?: (Reading|Loaded) (.+)$")
LOADED = re.compile(r"(.+)\(([^()]+)\) for .+")
SAFE_PART = re.compile(r"[A-Za-z0-9_.+-]+")
MSVC_LIBRARY = re.compile(r'(?<!\S)"?((?:[A-Za-z]:[\\/]|\\\\|/)[^"]+?\.lib)"?:?\s*$', re.IGNORECASE)
MSVC_MAP_MEMBER = re.compile(r"^\s*[a-f0-9]{4}:[a-f0-9]{8}\s+.+\s([\w.+-]+):([\w.+-]+\.obj)\s*$",
                             re.IGNORECASE | re.ASCII)
STATIC_MSVC_CRT = frozenset(("libcmt", "libcpmt", "libvcruntime", "libucrt"))


def link_inputs(log, cwd, roots):
    inputs = {}
    members = {}
    for line in log.splitlines():
        match = TRACE.fullmatch(line)
        if not match:
            continue
        event, text = match.groups()
        if event == "Loaded":
            match = LOADED.fullmatch(text)
            if match:
                archive, name = match.groups()
                if SAFE_PART.fullmatch(name):
                    members.setdefault(Path(archive).name.casefold(), set()).add(name)
            continue
        path = Path(os.path.abspath(cwd / text.strip('"')))
        if path.suffix.casefold() not in (".a", ".lib", ".o", ".obj"):
            continue
        for role, root in roots.items():
            if path.is_relative_to(root):
                relative = path.relative_to(root)
                if not all(SAFE_PART.fullmatch(part) and part not in (".", "..") for part in relative.parts):
                    raise ValueError(f"unsafe {role} link input name")
                with path.open("rb") as stream:
                    digest = hashlib.file_digest(stream, "sha256").hexdigest()
                inputs[role, relative.as_posix()] = (path.name.casefold(), digest)
                break

    # LLD reports loaded archive members by basename and full paths for the
    # opened archives. Reject an ambiguous basename instead of guessing.
    names = [name for name, _ in inputs.values()]
    if any(names.count(name) != 1 for name in members.keys() & set(names)):
        raise ValueError("ambiguous LLVM-MinGW link archive basename")
    if any(not any(origin == role for origin, _ in inputs) for role in roots):
        raise ValueError("LLVM-MinGW link trace omitted a declared input root")
    if not any(name in members for name in names):
        raise ValueError("LLVM-MinGW link trace omitted extracted archive members")
    return [{"origin": role, "path": path, "sha256": digest, "members": sorted(members.get(name, ()))}
            for (role, path), (name, digest) in sorted(inputs.items())]


def link_helper(command, cwd, *, label, extra_roots=None):
    compiler = Path(command[0])
    roots = {"llvm-mingw": compiler.parent.parent, **(extra_roots or {})}
    roots = {role: Path(os.path.abspath(path)) for role, path in roots.items()}
    result = subprocess.run([*command, "-Wl,-verbose"], cwd=cwd, stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, timeout=180, check=False)
    log = result.stdout.decode("utf-8", "replace")
    if result.returncode:
        raise ValueError(f"{label} failed to build:\n{log[-4096:]}")
    return link_inputs(log, cwd, roots)


def msvc_map_members(link_map):
    members = {}
    for line in link_map.splitlines():
        match = MSVC_MAP_MEMBER.fullmatch(line)
        if match:
            library, member = match.groups()
            members.setdefault(library.casefold().removesuffix(".lib"), set()).add(member)
    return members


def msvc_link_inputs(log, link_map, roots):
    members = msvc_map_members(link_map)
    libraries = {}
    for line in log.splitlines():
        match = MSVC_LIBRARY.search(line)
        if not match:
            continue
        path = Path(match.group(1))
        for role, root in roots.items():
            if path.is_absolute() and path.is_relative_to(root):
                libraries[path] = role, path.relative_to(root).as_posix()
                break

    # The map supplies the selected library stem and member. The search log
    # supplies the complete path used to identify and hash the library.
    names = [path.stem.casefold() for path in libraries]
    if any(names.count(name) != 1 for name in members.keys() & set(names)):
        raise ValueError("ambiguous MSVC linker-map library name")
    if (members.keys() & STATIC_MSVC_CRT) - set(names):
        raise ValueError("MSVC linker-map runtime library is missing its searched path")
    rows = []
    for path, (role, relative) in sorted(libraries.items(), key=lambda item: item[1]):
        with path.open("rb") as stream:
            rows.append({"origin": role, "path": relative, "sha256": hashlib.file_digest(stream, "sha256").hexdigest(),
                         "members": sorted(members.get(path.stem.casefold(), ()))})
    return rows
