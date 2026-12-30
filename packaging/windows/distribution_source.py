"""Source pins shared by core and overlay Windows package manifests."""

import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys


SOURCE_LOCK = Path(__file__).with_name("distribution-sources.lock.json")


def reconstruct_source(source, upstream, worktree=False, git=None):
    command = [sys.executable, "-B", source / "maintenance/upstream/sync.py", "verify",
               "--fork", source, "--upstream", upstream]
    if worktree:
        command.append("--worktree")
    environment = None
    if git is not None:
        environment = os.environ | {"PATH": os.pathsep.join((str(git.parent), os.environ.get("PATH", "")))}
    result = subprocess.run(command, check=True, capture_output=True, text=True, timeout=180, env=environment)
    match = re.fullmatch(r"Verified tree ([0-9a-f]{40}) from Recoll [0-9a-f]{40} with \d+ patches\.",
                         result.stdout.strip())
    if not match:
        raise ValueError("could not identify the reconstructed Recoll tree")
    return match[1]


def copy_msys_source_notices(package_info, destination):
    fields = dict(line.split(" = ", 1) for line in package_info.read_text(encoding="utf-8").splitlines()
                  if line.startswith(("pkgbase = ", "pkgver = ")))
    if "pkgbase" not in fields or "pkgver" not in fields:
        return
    identity = f"{fields['pkgbase']}@{fields['pkgver']}"
    lock = json.loads(SOURCE_LOCK.read_bytes())
    notices = lock["msys2"].get(identity, {}).get("source_notices", ())
    for row in notices:
        path = SOURCE_LOCK.parent / "distribution-notices" / identity / row["file"]
        if hashlib.sha256(path.read_bytes()).hexdigest() != row["sha256"]:
            raise ValueError(f"{identity}: source notice hash mismatch for {row['file']}")
        directory = destination / "source"
        directory.mkdir(exist_ok=True)
        shutil.copyfile(path, directory / path.name)


def nested_notices(kind, lock):
    groups = lock["nested_notices"]
    if kind == "chm":
        root = "Share/filters/chm-tools/licenses"
        return {f"{root}/{row['file']}": (component, row)
                for component in ("recoll-chm", "llvm-mingw-runtime") for row in groups[component]}
    if kind == "core":
        return {f"Share/notices/{component}/{row['file']}": (component, row)
                for component, rows in groups.items() if component != "recoll-chm" for row in rows}
    return {}


def stage_nested_notices(package, kind, source):
    lock = json.loads(SOURCE_LOCK.read_bytes())
    for relative, (component, row) in nested_notices(kind, lock).items():
        original = SOURCE_LOCK.parent / "distribution-notices/nested" / row["file"]
        if hashlib.sha256(original.read_bytes()).hexdigest() != row["sha256"]:
            raise ValueError(f"{component}: nested notice hash mismatch for {row['file']}")
        if row.get("local_source") and (
            hashlib.sha256((source / row["source_member"]).read_bytes()).hexdigest() != row["local_source"]
        ):
            raise ValueError(f"{component}: source changed for {row['file']}")
        destination = package / relative
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(original, destination)


def source_pins(source):
    maintenance = source / "maintenance/upstream"
    lock_bytes = (maintenance / "upstream.lock.json").read_bytes()
    lock = json.loads(lock_bytes)
    series = [
        [patch["file"], hashlib.sha256((maintenance / "patches" / patch["file"]).read_bytes()).hexdigest()]
        for patch in lock["patches"]
    ]
    return {
        "upstream": lock["upstream"],
        "upstream_lock_sha256": hashlib.sha256(lock_bytes).hexdigest(),
        "patch_series_sha256": hashlib.sha256(json.dumps(series, separators=(",", ":")).encode("ascii")).hexdigest(),
        "dependency_locks": {
            path.name: hashlib.sha256(path.read_bytes()).hexdigest()
            for path in sorted((source / "packaging/windows").glob("*.lock.json"))
        },
        "vcpkg_manifest_sha256": hashlib.sha256((source / "vcpkg.json").read_bytes()).hexdigest(),
    }
