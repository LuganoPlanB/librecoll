"""Collect provenance from the vcpkg and Microsoft inputs used for staging."""

import hashlib
from pathlib import Path
import re
import shutil


PORT_NAME = re.compile(r"[a-z0-9][a-z0-9-]*")
NOTICE_ROOT = Path("Share/notices")
# The Windows libmagic port compiles dirent's header implementation into
# apprentice.c. Its directory operations do not appear in the DLL import table.
EMBEDDED_VCPKG_PORTS = {"libmagic": ("dirent",)}


def file_hash(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def vcpkg_metadata(installed):
    metadata = installed.parent / "vcpkg"
    status = metadata / "status"
    if not status.is_file():
        return {"triplet": installed.name, "status_sha256": None, "ports": {}, "owners": {}}
    triplet = installed.name
    ports = {}
    for paragraph in status.read_text(encoding="utf-8").split("\n\n"):
        row = dict(line.split(": ", 1) for line in paragraph.splitlines() if ": " in line and not line.startswith(" "))
        if (row.get("Architecture") != triplet or row.get("Status") != "install ok installed"
                or "Feature" in row):
            continue
        name, version = row["Package"], row["Version"]
        revision = row.get("Port-Version", "0")
        if not PORT_NAME.fullmatch(name) or name in ports:
            raise ValueError(f"invalid or duplicate vcpkg port: {name}")
        if not re.fullmatch(r"[a-zA-Z0-9.+_#~-]+", version) or not revision.isdecimal():
            raise ValueError(f"invalid vcpkg version for {name}")
        ports[name] = {"version": version, "port_version": revision, "list_sha256": None,
                       "abi": row.get("Abi"), "depends": row.get("Depends", "")}

    owners = {}
    for name, row in ports.items():
        # vcpkg list names use the package version and target triplet. Match
        # an exact status-version spelling, including an explicit port revision.
        version = row["version"]
        versions = {version, version.split("#", 1)[0]}
        if row["port_version"] != "0":
            versions.add(f"{version}#{row['port_version']}")
        present = [metadata / "info" / f"{name}_{label}_{triplet}.list" for label in sorted(versions)]
        present = [entry for entry in present if entry.is_file()]
        if len(present) > 1:
            raise ValueError(f"ambiguous vcpkg file list for {name}")
        if not present:
            continue
        listing = present[0]
        row["list_sha256"] = file_hash(listing)
        prefix = triplet + "/"
        for line in listing.read_text(encoding="utf-8").splitlines():
            if not line.startswith(prefix) or line.endswith("/"):
                continue
            relative = line[len(prefix):].casefold()
            prior = owners.setdefault(relative, name)
            if prior != name:
                raise ValueError(f"competing vcpkg file owners: {relative}")
    return {"triplet": triplet, "status_sha256": file_hash(status), "ports": ports, "owners": owners}


def stage_notice(package, filename, source):
    target = package / NOTICE_ROOT / filename
    target.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(source, target)
    return {"path": target.relative_to(package).as_posix(), "sha256": file_hash(target)}


def stage_native_provenance(package, installed, crt, crt_version, crt_terms, crt_redist_list, pe, magic):
    vcpkg = vcpkg_metadata(installed)
    owners = vcpkg.pop("owners")
    for name, row in pe.items():
        provider = row.get("provider")
        if provider == "vcpkg":
            row["installed_path"] = f"bin/{Path(name).name}"
            row["port"] = owners.get(row["installed_path"].casefold())
            if row["port"] in EMBEDDED_VCPKG_PORTS:
                row["embedded_ports"] = list(EMBEDDED_VCPKG_PORTS[row["port"]])
        elif provider == "msvc-redist":
            row["compiler_input"] = Path(name).name
    magic["port"] = owners.get(magic["vcpkg_path"].casefold())
    deployed_ports = {row["port"] for row in pe.values() if row.get("provider") == "vcpkg"} | {magic["port"]}
    deployed_ports.update(port for row in pe.values() for port in row.get("embedded_ports", ()))
    for name, row in vcpkg["ports"].items():
        notice_path = installed / "share" / name / "copyright"
        row["notice"] = (
            stage_notice(package, f"vcpkg/{name}/copyright", notice_path)
            if name in deployed_ports and notice_path.is_file() else None
        )
    vcpkg["owners"] = {
        row["installed_path"]: row["port"] for row in pe.values() if row.get("provider") == "vcpkg"
    }
    vcpkg["owners"][magic["vcpkg_path"]] = magic["port"]
    return {
        "vcpkg": vcpkg,
        "msvc": {
            "version": crt_version.strip().rstrip("/\\") if crt_version else None,
            "directory": crt.name,
            "files": {name: row["sha256"] for name, row in pe.items() if row.get("provider") == "msvc-redist"},
            "terms": stage_notice(package, "msvc/terms.txt", crt_terms) if crt_terms else None,
            "redist_list": stage_notice(package, "msvc/redist-list.txt", crt_redist_list) if crt_redist_list else None,
        },
    }
