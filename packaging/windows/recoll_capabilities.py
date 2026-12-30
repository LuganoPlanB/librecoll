#!/usr/bin/env python3
"""Report schema 1 capabilities of an installed Windows Recoll bundle."""

import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path, PurePosixPath, PureWindowsPath
import re
import shutil
import stat
import subprocess
import sys
import tempfile

if sys.flags.isolated and __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent))
if __name__ == "__main__":
    sys.dont_write_bytecode = True

from bounded_process import run_bounded
from runtime_support import INDEX, MACHINES, QUERY, isolated_profile, pe_machine, query_hits


SCHEMA = 1
CAPABILITY_DIR = Path("Share/capabilities")
LIMIT = 2 * 1024 * 1024
NATIVE = {".exe", ".dll", ".pyd"}
SHA256 = re.compile(r"[0-9a-f]{64}")
PE_MACHINE = re.compile(r"0x[0-9a-f]{4}")
MIME = re.compile(r"[a-zA-Z0-9_.+*-]+/[a-zA-Z0-9_.+*-]+")
LANGUAGES = {"eng", "ita", "fra", "deu"}


def diagnostic(code, **fields):
    return {"code": code, **fields}


def size_limited(path):
    with path.open("rb") as stream:
        value = stream.read(LIMIT + 1)
    if len(value) > LIMIT:
        raise ValueError("input exceeds diagnostic size limit")
    return value


def json_object(path):
    value = json.loads(size_limited(path))
    if not isinstance(value, dict):
        raise ValueError("expected a JSON object")
    return value


def safe_relative(value):
    if not isinstance(value, str):
        raise ValueError("invalid resource path")
    path = PurePosixPath(value)
    if (path.is_absolute() or path.as_posix() != value or not path.parts
            or any(part in (".", "..") or part.endswith((".", " ")) or PureWindowsPath(part).is_reserved()
                   for part in path.parts)
            or any(char in '\\:*?"<>|' or ord(char) < 32 for char in value)):
        raise ValueError("invalid resource path")
    return path


def entry_stat(path):
    info = path.lstat()
    if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
        raise ValueError("package entry is a link or reparse point")
    return info


def resource(package, relative, machine, digest=None):
    path = package / safe_relative(relative)
    try:
        # Reject a linked parent as well as a linked payload.
        for parent in path.parents:
            if parent == package:
                break
            if not stat.S_ISDIR(entry_stat(parent).st_mode):
                return diagnostic("invalid_resource", resource=relative)
        if not stat.S_ISREG(entry_stat(path).st_mode):
            return diagnostic("invalid_resource", resource=relative)
        with path.open("rb") as stream:
            if path.suffix.casefold() in NATIVE:
                try:
                    actual = pe_machine(stream)
                except ValueError:
                    return diagnostic("invalid_binary", resource=relative)
                if actual != machine:
                    return diagnostic("architecture_mismatch", resource=relative,
                                      expected=f"0x{machine:04x}", actual=f"0x{actual:04x}")
                stream.seek(0)
            if digest is not None and hashlib.file_digest(stream, "sha256").hexdigest() != digest:
                return diagnostic("hash_mismatch", resource=relative)
    except FileNotFoundError:
        return diagnostic("missing_resource", resource=relative)
    except (OSError, ValueError):
        return diagnostic("invalid_resource", resource=relative)
    return None


def pack_inventory(package, name, declared, arch, machine):
    manifest_path = declared["manifest"]
    root = safe_relative(declared["root"])
    folder = package / root
    result = {"id": name, "delivery": "overlay", "version": declared["version"],
              "runtime_version": None, "present": False, "integrity": "missing", "diagnostics": []}
    notes = result["diagnostics"]
    try:
        info = entry_stat(folder)
        result.update(present=True, integrity="invalid")
        if not stat.S_ISDIR(info.st_mode) or not folder.resolve().is_relative_to(package):
            raise ValueError("invalid overlay directory")
    except FileNotFoundError:
        notes.append(diagnostic("pack_missing", resource=root.as_posix()))
        return result
    except (OSError, ValueError):
        notes.append(diagnostic("invalid_resource", resource=root.as_posix()))
        result.update(present=True, integrity="invalid")
        return result

    manifest_error = resource(package, manifest_path, machine)
    if manifest_error:
        notes.append(manifest_error)
        return result
    try:
        manifest = json_object(package / manifest_path)
        version = manifest["engine_version"] if name == "ocr" else manifest["version"]
        if (type(manifest["schema"]) is not int or manifest["schema"] != 1 or not isinstance(version, str)
                or not 1 <= len(version) <= 256 or not PE_MACHINE.fullmatch(manifest["machine"])):
            raise ValueError("invalid overlay manifest schema")
        if name != "ocr" and manifest["pack"] != name:
            raise ValueError("incorrect pack ID")
        result["runtime_version"] = version
        if manifest["architecture"] != arch or manifest["machine"] != f"0x{machine:04x}":
            notes.append(diagnostic("architecture_mismatch", resource=manifest_path,
                                    expected=f"0x{machine:04x}", actual=manifest["machine"]))
            return result
        if version != declared["version"]:
            notes.append(diagnostic("version_mismatch", resource=manifest_path, expected=declared["version"], actual=version))
            return result
        natives = manifest["pe"]
        files = manifest["resources"] | {path: value["sha256"] for path, value in natives.items()}
        if len(files) != len(natives) + len(manifest["resources"]) or manifest_path in files:
            raise ValueError("conflicting manifest resources")
        names = {manifest_path.casefold()}
        for path, digest in sorted(files.items()):
            relative = safe_relative(path)
            if (not relative.is_relative_to(root) or path.casefold() in names or not isinstance(digest, str)
                    or not SHA256.fullmatch(digest) or (relative.suffix.casefold() in NATIVE) != (path in natives)):
                raise ValueError("invalid manifest resource")
            names.add(path.casefold())
        for path in sorted(set(declared["requires"]) - files.keys()):
            notes.append(diagnostic("undeclared_resource", resource=path))
        for path, digest in sorted(files.items()):
            problem = resource(package, path, machine, digest)
            if problem:
                notes.append(problem)
        for entry in sorted(folder.rglob("*")):
            path = entry.relative_to(package).as_posix()
            try:
                directory = stat.S_ISDIR(entry_stat(entry).st_mode)
            except (OSError, ValueError):
                notes.append(diagnostic("invalid_resource", resource=path))
                continue
            if not directory and path not in files and path != manifest_path:
                notes.append(diagnostic("unexpected_resource", resource=path))
    except (OSError, ValueError, TypeError, KeyError, AttributeError):
        notes.append(diagnostic("invalid_manifest", resource=manifest_path))
    if not notes:
        result["integrity"] = "verified"
    return result


def read_missing(path):
    """Consume Recoll's helper (mime-type ...) records, without reading logs."""
    try:
        lines = size_limited(path).decode("utf-8").splitlines()
    except FileNotFoundError:
        return {"status": "absent", "entries": []}
    except (OSError, ValueError):
        return {"status": "unreadable", "entries": []}
    found = {}
    for line in lines:
        helper, separator, types = line.rpartition(" (")
        mimes = types[:-1].split() if types.endswith(")") else []
        if not separator or not helper or not mimes or any(not MIME.fullmatch(mime) for mime in mimes):
            continue
        found.setdefault(helper, set()).update(mimes)
    return {"status": "read", "entries": [
        {"helper": helper, "mime_types": sorted(mimes)} for helper, mimes in sorted(found.items())
    ]}


def conf_reader(package):
    path = package / "Share/filters/conftree.py"
    spec = importlib.util.spec_from_file_location("recoll_capability_conftree", path)
    module = importlib.util.module_from_spec(spec)
    # Read the bundled parser without writing an import cache beside it.
    exec(compile(size_limited(path), str(path), "exec"), module.__dict__)
    return module.ConfSimple


def profile_settings(package, profile):
    if profile is not None and not profile.is_dir():
        raise ValueError("profile does not exist")
    reader = conf_reader(package)
    defaults = [package / "Share/examples/windows", package / "Share/examples"]
    local = [profile] if profile is not None else []
    conf = [reader(path / "recoll.conf") for path in (*local, *defaults)]
    base_mime = [reader(path / "mimeconf") for path in defaults]
    local_mime = reader(profile / "mimeconf") if profile is not None else None

    def first(readers, key, section="", default=None):
        for current in readers:
            value = current.get(key, section)
            if value is not None:
                return value
        return default

    def truth(name):
        value = first(conf, name, default="0")
        try:
            return bool(int(value))
        except ValueError:
            return value[:1].casefold() == "t"

    def dispatch(mime, section):
        if local_mime is None:
            return "bundle"
        value = local_mime.get(mime, section)
        if value == "":
            return "disabled"
        if value is not None and value != first(base_mime, mime, section):
            return "custom"
        return "bundle"

    history = {"status": "not_requested", "entries": []}
    if profile is not None:
        cachedir = first(conf, "cachedir")
        cache = profile if not cachedir else profile / Path(cachedir).expanduser()
        history = read_missing(cache / "missing")
        if history["status"] == "absent" and cache != profile:
            history = read_missing(profile / "missing")
    return dispatch, {"imgocr": truth("imgocr"), "pdfocr": truth("pdfocr")}, first(conf, "tesseractlang") or "eng", history


def relevant_missing(report, mimes):
    return [entry for entry in report["entries"] if any(mime in entry["mime_types"] for mime in mimes)]


def probe_rows(package, root, rows, configurations, language, config_modes, timeout):
    root.mkdir()
    profile, documents, work, env = isolated_profile(root, package)
    with (profile / "recoll.conf").open("a", encoding="utf-8") as config:
        for switch in ("imgocr", "pdfocr"):
            config.write(f"{switch} = {int(switch in config_modes)}\n")
        if config_modes:
            config.write(f"tesseractlang = {language}\n")
    files = set()
    for _, spec in rows:
        filename = spec["file"]
        if filename not in files:
            files.add(filename)
            shutil.copyfile(package / CAPABILITY_DIR / "fixtures" / filename, documents / filename)

    def invoke(arguments):
        return run_bounded(list(map(str, arguments)), cwd=work, env=env, timeout=timeout)

    index_error = None
    try:
        result = invoke([package / INDEX, "-c", profile])
        if result.returncode not in (0, 1):
            index_error = diagnostic("index_failed", exit=result.returncode)
    except subprocess.TimeoutExpired:
        index_error = diagnostic("probe_timeout", step="index")
    except (OSError, ValueError):
        index_error = diagnostic("probe_launch_failed", step="index")
    missing = read_missing(profile / "cache/missing")
    expected_by_term = {}
    for _, spec in rows:
        url = (documents / spec["file"]).as_posix().lstrip("/").casefold()
        for case in spec["queries"]:
            expected_by_term.setdefault(case["term"], set()).add((url, case["ipath"]))
    query_cache = {}

    def search(term):
        if term not in query_cache:
            try:
                result = invoke([package / QUERY, "-c", profile, "-E", "-n", "0", "-F", "url ipath", "-N", term])
                if result.returncode:
                    query_cache[term] = ([], diagnostic("query_failed", exit=result.returncode))
                else:
                    _, hits = query_hits(result.stdout)
                    query_cache[term] = (hits, None)
            except subprocess.TimeoutExpired:
                query_cache[term] = ([], diagnostic("probe_timeout", step="query"))
            except (OSError, ValueError):
                query_cache[term] = ([], diagnostic("invalid_probe_result", step="query"))
        return query_cache[term]

    for name, spec in rows:
        row = configurations[name]
        row["probe"]["missing"] = relevant_missing(missing, row["mime_types"])
        if index_error:
            row["diagnostics"].append(index_error)
        else:
            url = (documents / spec["file"]).as_posix().lstrip("/").casefold()
            for case in spec["queries"]:
                term = case["term"]
                hits, problem = search(term)
                if problem:
                    row["diagnostics"].append(problem)
                elif hits.count((url, case["ipath"])) != 1 or set(hits) - expected_by_term[term]:
                    row["diagnostics"].append(diagnostic("unexpected_probe_result", hits=len(hits)))
                else:
                    row["probe"]["passed"] += 1
        if row["probe"]["missing"]:
            row["diagnostics"].append(diagnostic("probe_reported_missing"))
        ok = not row["diagnostics"] and row["probe"]["passed"] == row["probe"]["expected"]
        row["probe"]["status"] = "passed" if ok else "failed"
        row["state"] = "working" if ok else "failed"


def scratch_parent(package):
    for name in ("TEMP", "TMP", "TMPDIR"):
        if not os.environ.get(name):
            continue
        directory = Path(os.environ[name]).resolve()
        if not directory.is_relative_to(package) and directory.is_dir():
            return directory
    if sys.platform == "win32":
        directory = Path(os.environ["SystemRoot"]).resolve() / "Temp"
        if directory.is_dir() and not directory.resolve().is_relative_to(package):
            return directory
    raise ValueError("no temporary directory outside the package")


def collect(package, profile=None, timeout=30):
    package = package.resolve()
    provenance = json_object(package / "runtime-inputs.json")
    arch = provenance["architecture"]
    machine = MACHINES[arch]
    catalog_path = (CAPABILITY_DIR / "catalog.json").as_posix()
    expected = provenance["capabilities"]["resources"][catalog_path]
    if not SHA256.fullmatch(expected) or resource(package, catalog_path, machine, expected):
        raise ValueError("capability catalog does not match the core manifest")
    definitions = json_object(package / catalog_path)
    if definitions["schema"] != SCHEMA or definitions["machine"] != f"0x{machine:04x}":
        raise ValueError("incompatible capability catalog")
    if (definitions["architecture"], provenance["machine"]) != (arch, definitions["machine"]):
        raise ValueError("capability catalog disagrees with core architecture")
    core_digests = {name: row["sha256"] for name, row in provenance["pe"].items()}
    for key in ("documents", "media", "archives", "poppler", "capabilities"):
        core_digests.update(provenance[key]["resources"])
    dispatch, switches, language, history = profile_settings(package, profile)
    language_valid = all(code in LANGUAGES for code in language.split("+"))
    packs = {}
    for name, spec in sorted(definitions["packs"].items()):
        if spec["delivery"] == "overlay":
            packs[name] = pack_inventory(package, name, spec, arch, machine)
            continue
        external = spec["delivery"] == "external"
        errors = [problem for path in spec["requires"] if (problem := resource(package, path, machine, core_digests.get(path)))]
        packs[name] = {"id": name, "delivery": spec["delivery"], "version": spec["version"],
                       "runtime_version": spec["version"] if not external and not errors else None,
                       "present": not external and not any(note["code"] == "missing_resource" for note in errors),
                       "integrity": "external" if external else ("invalid" if errors else "verified"),
                       "diagnostics": errors}

    configurations = {}
    groups = {False: [], True: []}
    for name, spec in sorted(definitions["formats"].items()):
        pack_name, mimes = spec["pack"], spec["mime_types"]
        pack = packs[pack_name]
        configured = dispatch(**spec["dispatch"]) if "dispatch" in spec else "bundle"
        config_key = spec.get("config")
        enabled = configured != "disabled" and (config_key is None or switches[config_key])
        row = {"id": name, "mime_types": mimes, "pack": pack_name, "version": pack["version"],
               "runtime_present": pack["present"], "enabled": enabled if pack_name != "external" else None,
               "state": "unavailable", "diagnostics": [], "reported_missing": relevant_missing(history, mimes),
               "probe": {"status": "not_run", "expected": len(spec.get("queries", ())), "passed": 0, "missing": []}}
        configurations[name] = row
        notes = row["diagnostics"]
        if pack_name == "external":
            notes.append(diagnostic("external_only", detail=spec["limitation"]))
        elif pack["integrity"] != "verified" and pack["delivery"] == "overlay":
            notes.extend(pack["diagnostics"])
            row["state"] = "unavailable" if pack["integrity"] == "missing" else "failed"
        elif packs["core"]["integrity"] != "verified":
            notes.append(diagnostic("core_unavailable"))
            row["state"] = "failed"
        elif not enabled:
            notes.append(diagnostic("disabled_by_profile", resource=config_key or "mimeconf"))
            row["state"] = "disabled"
        elif configured == "custom":
            notes.append(diagnostic("custom_profile_dispatch", resource="mimeconf"))
        elif config_key and not language_valid:
            notes.append(diagnostic("unsupported_ocr_language"))
            row["state"] = "failed"
        else:
            fixture = (CAPABILITY_DIR / "fixtures" / spec["file"]).as_posix()
            if fixture not in core_digests:
                notes.append(diagnostic("undeclared_resource", resource=fixture))
            paths = [*spec["requires"], fixture]
            notes.extend(problem for path in paths if (problem := resource(package, path, machine, core_digests.get(path))))
            if notes:
                row["state"] = "failed"
                if any(note["code"] == "missing_resource" for note in notes):
                    row["runtime_present"] = False
            else:
                row["runtime_present"] = True
                groups[config_key is not None].append((name, spec))

    if any(groups.values()):
        with tempfile.TemporaryDirectory(prefix="recoll-capabilities-", dir=scratch_parent(package)) as temporary:
            for scanned, rows in groups.items():
                if rows:
                    probe_rows(package, Path(temporary) / ("ocr" if scanned else "standard"), rows, configurations,
                               language, {spec["config"] for _, spec in rows if spec["config"]}, timeout)
    for name, pack in packs.items():
        states = {row["state"] for row in configurations.values() if row["pack"] == name}
        pack["state"] = next((state for state in ("failed", "working", "disabled") if state in states), "unavailable")
    return {"schema": SCHEMA, "architecture": arch, "machine": definitions["machine"],
            "packs": list(packs.values()), "formats": list(configurations.values()), "reported_missing": history,
            "diagnostics": []}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", type=Path, help="read configuration and the Recoll missing report from this profile")
    parser.add_argument("--timeout", type=int, default=30, help="seconds per index or query command")
    args = parser.parse_args()
    if args.timeout <= 0:
        parser.error("--timeout must be positive")
    try:
        report = collect(Path(__file__).resolve().parents[2], args.profile, args.timeout)
    except (OSError, ValueError, TypeError, KeyError, ImportError) as error:
        report = {"schema": SCHEMA, "architecture": None, "machine": None, "packs": [], "formats": [],
                  "reported_missing": {"status": "not_requested", "entries": []},
                  "diagnostics": [diagnostic("capabilities_unavailable", detail=type(error).__name__)]}
    print(json.dumps(report, ensure_ascii=True, sort_keys=True, separators=(",", ":")))
    return 2 if report["diagnostics"] else 0


if __name__ == "__main__":
    sys.exit(main())
