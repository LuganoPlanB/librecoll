#!/usr/bin/env python3
"""Inventory Windows ZIPs and verify reviewed release inputs before handoff."""

import argparse
import hashlib
import json
import ntpath
from pathlib import Path, PurePosixPath, PureWindowsPath
import re
import stat
import subprocess
import sys
import tarfile
import tempfile
from urllib.parse import unquote, urlsplit
from zipfile import BadZipFile, ZipFile

if sys.flags.isolated and __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent))

from distribution_source import reconstruct_source, source_pins
from distribution_provenance import prepare_review
from ocr_pack import LANGUAGES, MANIFEST as OCR_MANIFEST, PACK as OCR_ROOT
from pristine_probe import MACHINES, RESOURCES, archive_members
from specialist_pack import COMMANDS, ROOTS, CHM_MODULE, manifest_path
from stage_runtime import PE_SUFFIXES, is_windows_dll, read_imports, sha256


SOURCE = Path(__file__).resolve().parents[2]
PACKS = {
    "core": Path("runtime-inputs.json"),
    "ocr": OCR_MANIFEST,
    **{kind: manifest_path(kind) for kind in ROOTS},
}
CORE_REQUIRED = {
    *RESOURCES, "recollindex.exe", "recollq.exe",
    "Share/filters/python/python311.dll", "Share/filters/python/python311.zip",
    "Share/filters/python/LICENSE.txt", "Share/capabilities/catalog.json",
    "Share/capabilities/capabilities.schema.json",
}
ALLOWED_LICENSES = frozenset("""
    0BSD Apache-2.0 Artistic-1.0 Artistic-2.0 BSD-2-Clause BSD-3-Clause BSL-1.0
    CC-BY-3.0 CC-BY-4.0 CC0-1.0 FTL GPL-2.0-only GPL-2.0-or-later GPL-3.0-only GPL-3.0-or-later
    ICU IJG ISC LGPL-2.0-or-later LGPL-2.1-only LGPL-2.1-or-later LGPL-3.0-only LGPL-3.0-or-later
    LicenseRef-7Zip-unRAR LicenseRef-Microsoft-VC-Redist LicenseRef-Public-Domain
    Libpng Libtiff MIT MIT-CMU MPL-1.1 MPL-2.0 OpenSSL PSF-2.0 Unicode-3.0
    Unicode-DFS-2016 Unlicense Zlib bzip2-1.0.6 curl libpng-2.0
""".split()) | {"Apache-2.0 WITH LLVM-exception"}
OFFLINE_ORIGIN = "offline:side-by-side"
PRIVATE_MATERIAL = re.compile(
    rb"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----[\r\n]+(?:[A-Za-z0-9+/=]{32,})|"
    rb"\b(?:ghp_|github_pat_)[a-zA-Z0-9_]{30,}\b|\b(?:AKIA|ASIA)[A-Z0-9]{16}\b|"
    rb"https?://[^/\s\"@]+:[^/\s\"@]+@"
)
CREDENTIAL_FILE = re.compile(
    r"(?i)(?:\.env(?:\..*)?|\.netrc|\.pypirc|credentials(?:\.json)?|"
    r"id_(?:rsa|dsa|ecdsa|ed25519)|.+\.(?:p12|pfx|key))"
)
HASH = re.compile(r"[0-9a-f]{64}")
SECRET_METADATA = re.compile(r"(?i)\b(?:password|passwd|secret|access[_-]?token|api[_-]?key)\s*[:=]\s*\S+")
# Public test keys from the two pinned PyCryptodome wheels. Check both the
# installation path and full file hash before treating a match as a fixture.
PUBLIC_TEST_KEYS = {
    "Cipher/test_pkcs1_15.py": "a33f4341d43d86ce8f8c87f2bccc5de1300ca223e2a53279b20348886c17f0c7",
    "PublicKey/test_import_DSA.py": "ae72ff476a6edf11f5c87833e61c3fa22b636ffd9a40bba216dbe4eaaf375734",
    "PublicKey/test_import_ECC.py": "203c62a46c1a2bbaf3f783ce92f489e147ac5086d4af6f499ea400ef7347f475",
    "PublicKey/test_import_RSA.py": "79d977968f538799f13983b1ef0f422c900645b1dd7922d9b12ecf48ffb3634e",
}
TEST_KEY_ROOT = "Share/filters/python/Lib/site-packages/Crypto/SelfTest/"


def json_bytes(data):
    return (json.dumps(data, ensure_ascii=False, indent=2, sort_keys=True) + "\n").encode("utf-8")


def require_files(expected, actual):
    missing = sorted(set(expected) - actual.keys())
    if missing:
        raise ValueError(f"missing package file: {missing[0]}")


def required_paths(kind):
    if kind == "core":
        return CORE_REQUIRED
    if kind == "ocr":
        return {
            (OCR_ROOT / "bin/tesseract.exe").as_posix(),
            *((OCR_ROOT / "tessdata" / f"{lang}.traineddata").as_posix() for lang in LANGUAGES),
        }
    root = ROOTS[kind]
    if kind == "chm":
        return {(root / CHM_MODULE).as_posix()}
    return {(root / ("bin" if kind == "djvu" else "") / name).as_posix() for name in COMMANDS[kind]}


def scan_content(stream, name, *, copy=None):
    digest = hashlib.sha256()
    if CREDENTIAL_FILE.fullmatch(PurePosixPath(name).name) or PRIVATE_MATERIAL.search(name.encode("utf-8")):
        raise ValueError("credential-like package or source filename")
    test_digest = PUBLIC_TEST_KEYS.get(name[len(TEST_KEY_ROOT):]) if name.startswith(TEST_KEY_ROOT) else None
    has_signature = False
    overlap = b""
    while block := stream.read(1024 * 1024):
        if PRIVATE_MATERIAL.search(overlap + block):
            has_signature = True
        digest.update(block)
        if copy is not None:
            copy.write(block)
        overlap = block[-256:]
    value = digest.hexdigest()
    if has_signature and value != test_digest:
        raise ValueError(f"credential signature: {name}")
    return value


def inspect_zip(path, kind, arch, pins, readobj, *, provenance=False):
    machine = MACHINES[arch]
    files = {}
    publisher = {}
    with ZipFile(path) as archive, tempfile.TemporaryDirectory(prefix="recoll-audit-") as directory:
        members = {member.filename: member for member in archive_members(archive) if not member.is_dir()}
        manifest_path = PACKS[kind].as_posix()
        require_files({manifest_path}, members)
        manifest = json.loads(archive.read(manifest_path))
        if (manifest["architecture"], manifest["machine"], manifest.get("source")) != (arch, f"0x{machine:04x}", pins):
            raise ValueError(f"{path.name}: package architecture or source pins differ")
        require_files(required_paths(kind), members)
        pe = manifest["pe"]
        if kind == "core":
            extensions = [name for name in pe if name.startswith("python/recoll/_recoll") and name.endswith(".pyd")]
            if len(extensions) != 1:
                raise ValueError("core must contain exactly one Recoll Python extension")
            catalog = json.loads(archive.read("Share/capabilities/catalog.json"))
            require_files(catalog["packs"]["core"]["requires"], members)
            resources = {}
            for section in ("poppler", "documents", "archives", "media", "capabilities"):
                resources.update(manifest[section]["resources"])
            resources["Share/magic.mgc"] = manifest["libmagic_database"]["sha256"]
            native = manifest["native"]
            notices = [row["notice"] for row in native["vcpkg"]["ports"].values()]
            notices.extend(native["msvc"][key] for key in ("terms", "redist_list"))
            resources.update({row["path"]: row["sha256"] for row in notices if row})
        else:
            resources = manifest["resources"]
            root = (OCR_ROOT if kind == "ocr" else ROOTS[kind]).as_posix() + "/"
            for name in members:
                if not name.startswith(root):
                    raise ValueError(f"{kind}: file outside overlay: {name}")
            if members.keys() != pe.keys() | resources.keys() | {manifest_path}:
                raise ValueError(f"{kind}: overlay file inventory differs from its manifest")
        require_files(pe.keys() | resources.keys(), members)
        if any(PurePosixPath(name).suffix.casefold() not in PE_SUFFIXES for name in pe):
            raise ValueError(f"{kind}: non-PE path in PE inventory")
        providers = {PurePosixPath(name).name.casefold() for name in pe}
        if kind == "chm":
            providers.add("python311.dll")
        for name, row in pe.items():
            for dependency in row["imports"]:
                if dependency not in providers and not is_windows_dll(dependency):
                    raise ValueError(f"{name}: unresolved package import {dependency}")

        for name, member in sorted(members.items()):
            basename = PurePosixPath(name).name
            with archive.open(member) as stream:
                if PurePosixPath(name).suffix.casefold() in PE_SUFFIXES:
                    if is_windows_dll(basename.casefold()):
                        raise ValueError(f"bundled Windows system DLL: {name}")
                    if name not in pe:
                        raise ValueError(f"PE file missing from package manifest: {name}")
                    probe = Path(directory) / basename
                    with probe.open("wb") as target:
                        digest = scan_content(stream, name, copy=target)
                    if read_imports(probe, machine, readobj) != pe[name]["imports"]:
                        raise ValueError(f"PE imports differ: {name}")
                    expected = pe[name]["sha256"]
                else:
                    digest = scan_content(stream, name)
                    expected = resources.get(name, digest)
                    if basename.casefold().endswith(".zip"):
                        with ZipFile(stream) as nested:
                            for item in archive_members(nested):
                                if not item.is_dir():
                                    with nested.open(item) as nested_stream:
                                        scan_content(nested_stream, f"{name}/{item.filename}")
                if digest != expected:
                    raise ValueError(f"package SHA-256 mismatch: {name}")
                files[name] = digest
                if provenance and basename == "PACKAGE.txt":
                    if member.file_size > 64 * 1024:
                        raise ValueError(f"oversized publisher metadata: {name}")
                    lines = archive.read(member).decode("utf-8").splitlines()
                    publisher[name] = {
                        "pkgbase": next((line[10:] for line in lines if line.startswith("pkgbase = ")), ""),
                        "version": next((line[9:] for line in lines if line.startswith("pkgver = ")), None),
                        "publisher_licenses": [line[10:] for line in lines if line.startswith("license = ")],
                    }
                    if any(SECRET_METADATA.search(line) for line in publisher[name]["publisher_licenses"]):
                        raise ValueError("credential-like publisher license metadata")
    if provenance:
        return files, prepare_review(kind, manifest, files, manifest_path, publisher)
    return files


def collect(directory, arch, pins, readobj):
    files = {}
    checksums = {}
    review_input = {}
    for kind in PACKS:
        suffix = "" if kind == "core" else "-ocr" if kind == "ocr" else f"-specialist-{kind}"
        path = directory / f"recoll-headless-windows{suffix}-{arch}.zip"
        checksums[path.name] = sha256(path)
        files[kind], review_input[kind] = inspect_zip(path, kind, arch, pins, readobj, provenance=True)
    if len({name.casefold() for members in files.values() for name in members}) != sum(map(len, files.values())):
        raise ValueError("core and overlays contain colliding paths")
    return files, checksums, review_input


def verify_fulfillment(component, record, directory):
    name, digest, origin = record["file"], record["sha256"], record["origin"]
    parts = PureWindowsPath(name)
    reserved = getattr(ntpath, "isreserved", lambda value: PureWindowsPath(value).is_reserved())
    if (len(parts.parts) != 1 or parts.name != name or reserved(name)
            or any(char in '/\\:*?"<>|' or ord(char) < 32 for char in name)
            or name.endswith((".", " ")) or CREDENTIAL_FILE.fullmatch(name)
            or not HASH.fullmatch(digest)):
        raise ValueError(f"{component}: invalid fulfillment filename or digest")
    if origin == OFFLINE_ORIGIN:
        if not name.endswith((".zip", ".tar", ".tar.gz", ".tar.xz")):
            raise ValueError(f"{component}: offline fulfillment requires a side-by-side source archive")
    else:
        parsed = urlsplit(origin)
        if (parsed.scheme != "https" or not parsed.hostname
                or not re.fullmatch(r"[a-z0-9][a-z0-9.-]*", parsed.hostname) or parsed.query or parsed.fragment
                or parsed.username is not None or parsed.password is not None
                or not parsed.path.startswith("/") or re.search(r"[\s\\]", unquote(origin))
                or PRIVATE_MATERIAL.search(unquote(origin).encode("utf-8"))):
            raise ValueError(f"{component}: fulfillment origin must be a credential-free HTTPS URL or {OFFLINE_ORIGIN}")
    path = directory / name
    info = path.lstat() if path.exists() or path.is_symlink() else None
    if (info is None or not stat.S_ISREG(info.st_mode)
            or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT):
        raise ValueError(f"{component}: fulfillment file is missing or is a link")
    with path.open("rb") as stream:
        if scan_content(stream, name) != digest:
            raise ValueError(f"{component}: fulfillment SHA-256 mismatch: {name}")
        if origin == OFFLINE_ORIGIN:
            stream.seek(0)
            inspect_offline_fulfillment(stream, name)


def inspect_offline_fulfillment(stream, name):
    if name.endswith(".zip"):
        with ZipFile(stream) as archive:
            for member in archive_members(archive):
                if not member.is_dir():
                    with archive.open(member) as content:
                        scan_content(content, member.filename)
        return
    try:
        with tarfile.open(fileobj=stream, mode="r|*") as archive:
            for member in archive:
                path = PurePosixPath(member.name)
                if (not path.parts or path.is_absolute() or ".." in path.parts
                        or any(char in member.name for char in "\\:")):
                    raise ValueError(f"unsafe offline source archive member: {member.name}")
                if member.isfile():
                    with archive.extractfile(member) as content:
                        scan_content(content, member.name)
                elif member.issym():
                    # Preserve source-tree links as metadata and never follow them.
                    if PRIVATE_MATERIAL.search(member.linkname.encode("utf-8")):
                        raise ValueError("credential signature in offline source archive link")
                elif not member.isdir():
                    raise ValueError(f"unsupported offline source archive member: {member.name}")
    except tarfile.TarError as error:
        raise ValueError(f"invalid offline source archive: {name}") from error


def verify_review(review, files, arch, pins, fulfillment, review_input=None):
    if review["schema"] != 1 or review["architecture"] != arch or review["source"] != pins:
        raise ValueError("review lock does not describe this architecture and source")
    expected = review["files"]
    if expected.keys() != files.keys():
        raise ValueError("review lock does not describe the required package set")
    used = set()
    required_notices = {}
    required_sources = {}
    for kind, members in files.items():
        suggested = review_input[kind] if review_input is not None else None
        if suggested and suggested["gaps"]:
            raise ValueError(f"{kind}: unavailable provenance: {suggested['gaps'][0]}")
        if suggested and suggested["unmapped"]:
            raise ValueError(f"{kind}: unmapped staged file: {suggested['unmapped'][0]}")
        if suggested:
            for key, row in suggested["components"].items():
                required_notices.setdefault(key, set()).update(
                    (notice["package"], notice["path"], notice["sha256"]) for notice in row["notices"])
                required_sources.setdefault(key, set()).update(
                    (source["file"], source["sha256"], source["origin"])
                    for source in row["pinned_artifacts"] if source["kind"] == "source")
        reviewed = expected[kind]
        if members.keys() != reviewed.keys():
            path = sorted(members.keys() ^ reviewed.keys())[0]
            raise ValueError(f"{kind}: file differs from reviewed package set: {path}")
        for name, digest in members.items():
            record = reviewed[name]
            if record["sha256"] != digest:
                raise ValueError(f"{kind}: reviewed SHA-256 mismatch: {name}")
            owners = record["components"]
            if not isinstance(owners, list) or not owners or len(owners) != len(set(owners)):
                raise ValueError(f"{kind}: missing or duplicate reviewed file provenance: {name}")
            if suggested and not set(suggested["files"][name]["components"]).issubset(owners):
                raise ValueError(f"{kind}: reviewed owners disagree with staged source: {name}")
            used.update(owners)

    components = review["components"]
    if used != components.keys():
        raise ValueError("files and reviewed source components differ")
    for key, component in components.items():
        licenses = component["licenses"]
        if not isinstance(licenses, list) or not licenses or set(licenses) - ALLOWED_LICENSES:
            raise ValueError(f"{key}: unknown license")
        if not component["version"].strip() or not component["review"].strip():
            raise ValueError(f"{key}: missing version or redistribution review")
        for value in (key, component["version"], component["review"]):
            if (PRIVATE_MATERIAL.search(value.encode("utf-8")) or SECRET_METADATA.search(value)
                    or any(ord(char) < 32 for char in value)):
                raise ValueError("credential or control character in review metadata")
        if not component["notices"] or not component["fulfillment"]:
            raise ValueError(f"{key}: missing notice or source fulfillment evidence")
        actual_notices = set()
        for ref in component["notices"]:
            kind, name = ref["package"], ref["path"]
            if (files[kind].get(name) != ref["sha256"] or name not in files[kind]
                    or key not in expected[kind][name]["components"]):
                raise ValueError(f"{key}: notice identity differs from the reviewed payload")
            actual_notices.add((kind, name, ref["sha256"]))
        if not required_notices.get(key, set()).issubset(actual_notices):
            raise ValueError(f"{key}: missing recorded staged notice")
        if not required_sources.get(key, set()).issubset(
            (row["file"], row["sha256"], row["origin"]) for row in component["fulfillment"]
        ):
            raise ValueError(f"{key}: missing pinned corresponding source")
        for record in component["fulfillment"]:
            verify_fulfillment(key, record, fulfillment)


def write_release(output, result):
    checksums = "".join(f"{digest}  {name}\n" for name, digest in sorted(result["archives"].items()))
    sbom = {
        "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
        "components": [
            {"type": "library", "bom-ref": key, "name": key, "version": row["version"],
             "licenses": [{"license": {"name": license_id}} for license_id in row["licenses"]]}
            for key, row in sorted(result["components"].items())
        ],
    }
    notices = []
    for key, row in sorted(result["components"].items()):
        notices.append(f"{key} {row['version']} ({', '.join(row['licenses'])})")
        notices.extend(f"  Notice in {ref['package']}: {ref['path']}" for ref in row["notices"])
        notices.extend(f"  Source or terms: {record['file']} ({record['sha256']})"
                       for record in row["fulfillment"])
        notices.append("")
    with tempfile.TemporaryDirectory(prefix=".recoll-release-", dir=output.parent) as scratch:
        pending = Path(scratch) / "evidence"
        pending.mkdir()
        (pending / "distribution-lock.json").write_bytes(json_bytes(result))
        (pending / "SHA256SUMS").write_bytes(checksums.encode("ascii"))
        (pending / "sbom.cdx.json").write_bytes(json_bytes(sbom))
        (pending / "NOTICES.txt").write_bytes("\n".join(notices).encode("utf-8"))
        pending.rename(output)


def verify_rebuild(expected, rebuilt):
    for kind, rows in expected.items():
        if rows != rebuilt[kind]:
            changed = sorted(name for name in rows.keys() | rebuilt[kind].keys()
                             if rows.get(name) != rebuilt[kind].get(name))
            raise ValueError(f"{kind}: clean rebuild differs: {changed[0]}")


def native_build_receipt(directory, arch, revision, tree, archive_hashes):
    path = directory / "native-build.json"
    payload = path.read_bytes()
    receipt = json.loads(payload)
    if (receipt["schema"] != 1 or receipt["architecture"] != arch or receipt["source_revision"] != revision
            or receipt["source_tree"] != tree or receipt["archives"] != archive_hashes
            or not re.fullmatch(r"[a-f0-9-]{36}", receipt["build_id"])
            or any(not HASH.fullmatch(receipt[key]) for key in
                   ("input_lock_sha256", "commands_sha256", "inventory_sha256"))):
        raise ValueError("native build receipt does not match the candidate ZIPs and source")
    for field, name in (("input_lock_sha256", "input-lock.json"), ("commands_sha256", "commands.jsonl"),
                        ("inventory_sha256", "distribution-inventory.json")):
        if sha256(directory.parent / name) != receipt[field]:
            raise ValueError(f"native build evidence SHA-256 differs: {name}")
    lock = json.loads((directory.parent / "input-lock.json").read_bytes())
    if (lock["architecture"], lock["source_revision"], lock["source_tree"]) != (arch, revision, tree):
        raise ValueError("native build lock differs from the release source identity")
    return receipt, hashlib.sha256(payload).hexdigest()


def audit(args):
    release_args = (args.review_lock, args.rebuild, args.fulfillment, args.upstream)
    if any(release_args) and not all(release_args):
        raise ValueError("release audit requires --review-lock, --rebuild, --fulfillment and --upstream")
    if args.output.exists() or args.output.is_symlink():
        raise ValueError(f"audit output already exists: {args.output}")
    pins = source_pins(args.source)
    files, archive_hashes, review_input = collect(args.packages, args.arch, pins, args.readobj)
    result = {"schema": 1, "architecture": args.arch, "source": pins, "files": files, "archives": archive_hashes}
    if args.review_lock is None:
        with args.output.open("xb") as destination:
            destination.write(json_bytes({**result, "status": "unreviewed", "review_inputs": review_input}))
        return
    if args.packages.resolve() == args.rebuild.resolve():
        raise ValueError("release audit requires a separate clean rebuild directory")
    git = ["git", "-C", args.source]
    revision = subprocess.check_output([*git, "rev-parse", "--verify", "HEAD"], text=True).strip()
    status = subprocess.check_output([*git, "status", "--porcelain", "--untracked-files=all", "--ignored"],
                                     text=True).strip()
    if any(line.startswith("!!") for line in status.splitlines()) or status and not args.candidate_worktree:
        raise ValueError("release audit requires clean source inputs without ignored files")
    original_lock = args.review_lock.read_bytes()
    review = json.loads(original_lock)
    if review["revision"] != revision:
        raise ValueError("review lock does not describe this source revision")
    verify_review(review, files, args.arch, pins, args.fulfillment, review_input)
    rebuilt, rebuilt_hashes, _ = collect(args.rebuild, args.arch, pins, args.readobj)
    verify_rebuild(files, rebuilt)
    candidate_tree = reconstruct_source(args.source, args.upstream, args.candidate_worktree)
    if review["tree"] != candidate_tree:
        raise ValueError("review lock does not describe the reconstructed source tree")
    first, first_digest = native_build_receipt(args.packages, args.arch, revision, candidate_tree, archive_hashes)
    second, second_digest = native_build_receipt(args.rebuild, args.arch, revision, candidate_tree, rebuilt_hashes)
    if first["build_id"] == second["build_id"] or first["input_lock_sha256"] != second["input_lock_sha256"]:
        raise ValueError("two independent native build receipts with the same input lock are required")
    write_release(args.output, {
        **result, "revision": revision, "tree": candidate_tree,
        "status": "reviewed-worktree" if args.candidate_worktree else "reviewed-commit",
        "review_sha256": hashlib.sha256(original_lock).hexdigest(),
        "native_builds": {"first_receipt_sha256": first_digest, "rebuilt_receipt_sha256": second_digest,
                          "input_lock_sha256": first["input_lock_sha256"]},
        "files": {
            kind: {name: {"sha256": row["sha256"], "components": row["components"]}
                   for name, row in members.items()}
            for kind, members in review["files"].items()
        },
        "components": {
            key: {
                **{field: row[field] for field in ("version", "licenses")},
                "notices": [
                    {field: notice[field] for field in ("package", "path", "sha256")} for notice in row["notices"]
                ],
                "fulfillment": [
                    {field: item[field] for field in ("file", "sha256", "origin")} for item in row["fulfillment"]
                ],
            }
            for key, row in review["components"].items()
        },
    })


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--arch", required=True, choices=MACHINES)
    parser.add_argument("--source", type=Path, default=SOURCE)
    parser.add_argument("--readobj", required=True, type=Path)
    for name in ("packages", "output"):
        parser.add_argument(f"--{name}", type=Path, required=True)
    for name in ("review-lock", "fulfillment", "rebuild", "upstream"):
        parser.add_argument(f"--{name}", type=Path)
    parser.add_argument("--candidate-worktree", action="store_true", help="audit a reconstructed uncommitted candidate")
    args = parser.parse_args()
    try:
        audit(args)
    except (OSError, ValueError, BadZipFile, KeyError, TypeError, subprocess.SubprocessError) as exc:
        print(f"distribution audit failed: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
