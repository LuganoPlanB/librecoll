#!/usr/bin/env python3
"""Prove standard and minimal x64 ZIP consumption against the pinned delivery."""

import argparse
import ctypes
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from zipfile import BadZipFile

if sys.flags.isolated and __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent))

from bounded_process import run_bounded
from capabilities_probe import CAPABILITY_DIR, run_capabilities
from ocr_probe import verify_overlay as verify_ocr
from pristine_probe import INDEX, MACHINES, PYTHON_MODULES, QUERY, isolated_profile, require_native_environment
from pristine_probe import validate_package, windows_write_access
from runtime_probe import BUNDLED_PYTHON_CHECK, CASE_IDS as BASE_CASES, run_cases, verify_archive, verify_relocation_paths
from runtime_support import query_hits
from specialist_probe import ROOTS, merge_inventories, verify_overlay as verify_specialist
from stage_runtime import INTERPRETER


PIN = Path(__file__).with_name("windows-x86_64.delivery.json")
FIRST = "saffronsparrow"
UPDATED = "cobaltturnstone"
CONTROL = "juniperwigeon"
REBORN = "hazelredshank"
LIFECYCLE_CASES = ("index-control", "index-file", "initial-cli", "initial-python", "update-file",
                   "updated-cli", "updated-python", "erase-file", "restart-cli", "restart-python")
MIGRATION_CASES = ("migrated-cli", "migrated-python", "migrated-erase", "migrated-erased-cli",
                   "rollback-cli", "rollback-python", "rollback-update", "rollback-updated-cli")
PYTHON_QUERIES = BUNDLED_PYTHON_CHECK + """
import json
profile, tokens = sys.argv[4:]
db = recoll.connect(confdir=profile)
observed = {}
for token in json.loads(tokens):
    query = db.query()
    count = query.execute(token, stemming=0)
    observed[token] = [query.fetchone().getbinurl().decode('utf-8') for _ in range(count)]
print(json.dumps(observed))
"""


def file_url_path(url):
    if not isinstance(url, str) or not url.startswith("file://"):
        raise ValueError("expected a file URL from the packaged Python query")
    return url[7:].replace("\\", "/").lstrip("/").casefold()


def query_path(path):
    return path.as_posix().lstrip("/").casefold()


def set_caches(profile):
    # The copied profile keeps its document roots and relative dbdir. Give
    # the relocated index a private cache, independent of the original path.
    (profile / "cache").mkdir(exist_ok=True)
    config = profile / "recoll.conf"
    lines = config.read_text(encoding="utf-8").splitlines()
    lines = [line for line in lines if not line.startswith("cachedir = ")]
    lines.append(f"cachedir = {(profile / 'cache').as_posix()}")
    config.write_text("\n".join(lines) + "\n", encoding="utf-8")


def restore_profile(snapshot, profile):
    shutil.copytree(snapshot, profile)
    set_caches(profile)


class Replay:
    def __init__(self, package, cwd, environment, version, checks, label, timeout):
        self.package = package
        self.cwd = cwd
        self.environment = environment
        self.version = version
        self.checks = checks
        self.label = label
        self.timeout = timeout

    def run(self, *args):
        result = run_bounded(list(map(str, args)), cwd=self.cwd, env=self.environment, timeout=self.timeout)
        if result.returncode:
            message = result.stderr.decode("utf-8", "replace")[-4000:]
            raise ValueError(f"{Path(args[0]).name} exited with {result.returncode}: {message}")
        return result.stdout

    def case(self, name, operation, *args):
        row = {"id": f"{self.label}.{name}", "status": "pass"}
        try:
            operation(*args)
        except (OSError, ValueError, TypeError, KeyError, subprocess.TimeoutExpired) as error:
            row.update(status="fail", error=str(error))
        self.checks.append(row)

    def index(self, profile, flag, path):
        self.run(self.package / INDEX, "-c", profile, flag, path)

    def cli(self, profile, expected):
        for token, path in expected.items():
            payload = self.run(self.package / QUERY, "-c", profile, "-E", "-n", "0", "-F", "url ipath", "-N", token)
            hits = [] if path is None else [(query_path(path), "")]
            if query_hits(payload) != (len(hits), hits):
                raise ValueError(f"CLI query did not match the expected index contents for {token}")

    def python(self, profile, expected):
        python = self.package / INTERPRETER / "python.exe"
        payload = self.run(python, "-IBS", "-c", PYTHON_QUERIES, self.version, python,
                           self.package / PYTHON_MODULES, profile, json.dumps(list(expected)))
        observed = json.loads(payload)
        wanted = {token: [] if path is None else [query_path(path)] for token, path in expected.items()}
        if not isinstance(observed, dict) or observed.keys() != wanted.keys() or {
                token: [file_url_path(url) for url in urls] for token, urls in observed.items()
        } != wanted:
            raise ValueError("Python query did not match the expected index contents")


def run_lifecycle(package, root, checks, label, timeout, version):
    root.mkdir()
    profile, documents, work, env = isolated_profile(root, package)
    replay = Replay(package, work, env, version, checks, label, timeout)
    target, control = documents / "évolving note.txt", documents / "untouched.txt"
    target.write_text(FIRST + "\n", encoding="ascii")
    os.utime(target, (1_600_000_000, 1_600_000_000))
    control.write_text(CONTROL + "\n", encoding="ascii")
    replay.case("index-control", replay.index, profile, "-i", control)
    replay.case("index-file", replay.index, profile, "-i", target)
    initial = {FIRST: target, UPDATED: None, CONTROL: control}
    replay.case("initial-cli", replay.cli, profile, initial)
    replay.case("initial-python", replay.python, profile, initial)
    changed = UPDATED + "\nupdated body with a different size\n"
    target.write_text(changed, encoding="ascii")
    replay.case("update-file", replay.index, profile, "-i", target)
    updated = {FIRST: None, UPDATED: target, CONTROL: control}
    replay.case("updated-cli", replay.cli, profile, updated)
    replay.case("updated-python", replay.python, profile, updated)
    snapshot = root / "checkpoint"
    shutil.copytree(profile, snapshot)
    target.unlink()
    replay.case("erase-file", replay.index, profile, "-e", target)
    # Each invocation launches a new process. Move the query's working
    # directory as well, so the existing profile is the only shared state.
    restart = root / "restart"
    restart.mkdir()
    replay.cwd = restart
    erased = {FIRST: None, UPDATED: None, CONTROL: control}
    replay.case("restart-cli", replay.cli, profile, erased)
    replay.case("restart-python", replay.python, profile, erased)
    return snapshot, target, control, changed


def run_migration(package, root, fixture, checks, timeout, version):
    snapshot, target, control, changed = fixture
    root.mkdir()
    _, _, work, env = isolated_profile(root, package)
    migrated, restored = root / "migrated profile", root / "rollback profile"
    target.write_text(changed, encoding="ascii")
    restore_profile(snapshot, migrated)
    replay = Replay(package, work, env, version, checks, "migration", timeout)
    updated = {FIRST: None, UPDATED: target, CONTROL: control}
    replay.case("migrated-cli", replay.cli, migrated, updated)
    replay.case("migrated-python", replay.python, migrated, updated)
    replay.case("migrated-erase", replay.index, migrated, "-e", target)
    erased = {FIRST: None, UPDATED: None, CONTROL: control}
    replay.case("migrated-erased-cli", replay.cli, migrated, erased)
    restore_profile(snapshot, restored)
    replay.case("rollback-cli", replay.cli, restored, updated)
    replay.case("rollback-python", replay.python, restored, updated)
    target.write_text(REBORN + "\nreplacement after recovery\n", encoding="ascii")
    os.utime(target, (1_650_000_000, 1_650_000_000))
    replay.case("rollback-update", replay.index, restored, "-i", target)
    resumed = {FIRST: None, UPDATED: None, REBORN: target, CONTROL: control}
    replay.case("rollback-updated-cli", replay.cli, restored, resumed)


def delivery_inventories(archives, pin):
    arch, packages = pin["architecture"], pin["packages"]
    if arch != "x86_64" or set(packages) != {"core", "ocr", *ROOTS}:
        raise ValueError("the pinned delivery must contain all five Windows x64 ZIPs")
    machine = MACHINES[arch]
    core = verify_archive(archives / packages["core"]["file"], packages["core"]["sha256"], machine)
    overlays = [verify_ocr(archives / packages["ocr"]["file"], packages["ocr"]["sha256"], machine)]
    for kind in ROOTS:
        row = packages[kind]
        overlays.append(verify_specialist(archives / row["file"], row["sha256"], kind, arch))
    return {"standard": merge_inventories(core, overlays), "minimal": core}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for option in ("archives", "standard", "minimal", "report"):
        parser.add_argument(f"--{option}", required=True, type=Path)
    parser.add_argument("--timeout", type=int, default=120)
    args = parser.parse_args()
    pin = json.loads(PIN.read_bytes())
    paths = {label: getattr(args, label).absolute() for label in ("standard", "minimal")}
    if args.timeout <= 0 or any(args.report.resolve().is_relative_to(path.resolve()) for path in paths.values()):
        parser.error("provide a positive timeout and a report outside the packages")
    report = {"schema": 1, "architecture": pin["architecture"], "artifact_source": pin["artifact_source"],
              "archives": pin["packages"], "observed_at": datetime.now(timezone.utc).isoformat(), "checks": []}
    checks = report["checks"]
    try:
        verify_relocation_paths(tuple(paths.values()))
        require_native_environment(MACHINES[pin["architecture"]])
        if ctypes.WinDLL("shell32").IsUserAnAdmin():
            raise ValueError("consumption replay requires an unelevated account")
        expected = delivery_inventories(args.archives.resolve(), pin)
        access = windows_write_access()
        with tempfile.TemporaryDirectory(prefix="recoll-consumption-") as temporary:
            scratch = Path(temporary).resolve()
            for label, path in paths.items():
                validate_package(path, expected[label], access)
                checks.append({"id": f"{label}.protected-zip", "status": "pass", "files": len(expected[label]["files"])})
                run_cases(path, scratch / f"{label}-startup", checks, label, args.timeout)
                catalog = json.loads((path / CAPABILITY_DIR / "catalog.json").read_bytes())
                row, _ = run_capabilities(path, scratch / f"{label}-formats", catalog,
                                          "normal" if label == "standard" else "core-only", args.timeout)
                checks.append({**row, "id": f"{label}.formats"})
            fixture = run_lifecycle(paths["standard"], scratch / "standard", checks, "standard", args.timeout,
                                    pin["python_version"])
            run_lifecycle(paths["minimal"], scratch / "minimal", checks, "minimal", args.timeout, pin["python_version"])
            run_migration(paths["minimal"], scratch / "migration", fixture, checks, args.timeout, pin["python_version"])
            for label, path in paths.items():
                validate_package(path, expected[label], access)
                checks.append({"id": f"{label}.unchanged-zip", "status": "pass"})
    except (OSError, ValueError, TypeError, KeyError, BadZipFile) as error:
        report["error"] = str(error)
    expected_cases = {f"{label}.{case}" for label in paths for case in
                      ("protected-zip", *BASE_CASES, "formats", *LIFECYCLE_CASES, "unchanged-zip")}
    expected_cases.update(f"migration.{name}" for name in MIGRATION_CASES)
    for case in sorted(expected_cases - {row["id"] for row in checks}):
        checks.append({"id": case, "status": "skip", "reason": "prerequisite failed"})
    report["counts"] = {status: sum(row["status"] == status for row in checks) for status in ("pass", "fail", "skip")}
    with args.report.open("x", encoding="utf-8") as destination:
        json.dump(report, destination, indent=2)
        destination.write("\n")
    print(f"Windows ZIP consumption {report['counts']} ({args.report})")
    return int("error" in report or report["counts"]["pass"] != len(expected_cases))


if __name__ == "__main__":
    sys.exit(main())
