"""Turn staging receipts into review inputs without making license decisions."""

import json
from pathlib import PurePosixPath
import re

from distribution_source import SOURCE_LOCK, nested_notices
from native_provenance import EMBEDDED_VCPKG_PORTS
from native_link import SAFE_PART, STATIC_MSVC_CRT
from ocr_pack import PACK as OCR_ROOT
from pdf_inputs import POPPLER
from specialist_pack import DJVU_MESSAGES, ROOTS


def pin_candidates(value, path=()):
    if isinstance(value, dict):
        if {"url", "sha256"} <= value.keys():
            name = value["url"].rsplit("/", 1)[-1]
            kind = ("source" if "source" in path or ".src.tar." in name else
                    "binary" if name.endswith((".whl", ".zip")) or ".pkg.tar." in name else "input")
            yield {"origin": value["url"], "sha256": value["sha256"], "file": name, "kind": kind}
        else:
            for key, entry in value.items():
                yield from pin_candidates(entry, (*path, key))
    elif isinstance(value, list):
        for entry in value:
            yield from pin_candidates(entry, path)


def native_review(manifest, components, owners):
    native = manifest["native"]
    vcpkg, crt = native["vcpkg"], native["msvc"]
    gaps = []
    if not vcpkg["status_sha256"]:
        gaps.append("vcpkg installed status is missing")
    for name, row in vcpkg["ports"].items():
        component = f"vcpkg:{name}"
        components[component] = {**row, "triplet": vcpkg["triplet"], "baseline": manifest["vcpkg_baseline"]}
        if row["notice"]:
            owners[row["notice"]["path"]] = [component]
    components["msvc-crt"] = crt
    expected_crt = {name: row["sha256"] for name, row in manifest["pe"].items()
                    if row.get("provider") == "msvc-redist"}
    if expected_crt != crt["files"]:
        gaps.append("Microsoft CRT file identities differ from the staged PE inventory")
    for role in ("terms", "redist_list"):
        if crt[role]:
            owners[crt[role]["path"]] = ["msvc-crt"]
    if crt["files"] and not all(crt.get(key) for key in ("version", "terms", "redist_list")):
        gaps.append("Microsoft CRT version, matching terms or redist list is missing")
    wanted = {
        name: (row["port"], *EMBEDDED_VCPKG_PORTS.get(row["port"], ()))
        for name, row in manifest["pe"].items() if row.get("provider") == "vcpkg"
    }
    wanted["Share/magic.mgc"] = (manifest["libmagic_database"]["port"],)
    for name, (port, *embedded) in wanted.items():
        if not port:
            gaps.append(f"{name}: no owning port in the installed vcpkg file lists")
            continue
        known = []
        for component in (port, *embedded):
            row = vcpkg["ports"].get(component)
            if row:
                known.append(f"vcpkg:{component}")
            if not row or not row["list_sha256"] or not row["notice"]:
                gaps.append(f"vcpkg:{component}: missing installed file list or copyright")
        owners[name] = known
    return gaps


def check_link_inputs(label, inputs, extra_origin):
    expected = {"llvm-mingw", extra_origin}
    observed = set()
    names = set()
    runtime_members = False
    for row in inputs:
        path = PurePosixPath(row["path"])
        origin = row["origin"]
        members = row["members"]
        identity = (origin, path.as_posix().casefold())
        if (origin not in expected or not path.parts or path.as_posix() != row["path"]
                or not all(SAFE_PART.fullmatch(part) and part not in (".", "..") for part in path.parts)
                or path.suffix.casefold() not in (".a", ".lib", ".o", ".obj")
                or not re.fullmatch(r"[a-f0-9]{64}", row["sha256"])
                or members != sorted(set(members)) or not all(SAFE_PART.fullmatch(name) for name in members)
                or identity in names):
            raise ValueError(f"{label}: malformed native link evidence")
        names.add(identity)
        observed.add(origin)
        runtime_members |= origin == "llvm-mingw" and bool(members)
    return [] if observed == expected and runtime_members else [f"{label}: native link evidence is incomplete"]


def core_review(manifest):
    components = {
        "recoll": manifest["source"]["upstream"],
        "cpython": manifest["cpython"],
        "lxml": {k: v for k, v in manifest["lxml"].items() if k != "members"},
        **{key: manifest["documents"][key] for key in ("antiword", "unrtf", "pyyaml")},
        "7zip": manifest["archives"]["7zip"],
        **manifest["archives"]["python"],
        **manifest["media"]["python"],
        **{f"poppler:{key}": pin for key, pin in manifest["poppler"]["archives"].items()},
        "llvm-mingw-runtime": {
            "compiler": manifest["poppler"]["streaming_pdfdetach"]["compiler"],
            "link_inputs": {"pdfdetach": manifest["poppler"]["streaming_pdfdetach"].get("link_inputs", []),
                            "unrtf": manifest["documents"]["unrtf"].get("link_inputs", [])},
        },
    }
    components["poppler:poppler"] = {
        **components["poppler:poppler"], "source": manifest["poppler"]["source"],
        "version": manifest["poppler"]["version"],
    }
    owners = dict.fromkeys(manifest["recoll_members"], ["recoll"])
    owners.update(dict.fromkeys(manifest["cpython_members"], ["cpython"]))
    owners.update(dict.fromkeys(manifest["lxml"]["members"], ["lxml"]))
    for key in ("documents", "archives", "media"):
        owners.update({name: [component] for name, component in manifest[key]["owners"].items()})
    for name in manifest["poppler"]["resources"]:
        path = PurePosixPath(name).relative_to(POPPLER.as_posix())
        if path.parts[:2] == ("share", "licenses"):
            component = "llvm-mingw-runtime" if path.name == "LLVM-runtime.txt" else f"poppler:{path.parts[2]}"
        elif path.parts[:2] == ("share", "poppler"):
            component = "poppler:poppler-data"
        else:
            component = "recoll"
        owners[name] = [component]
    owners["Share/filters/document-tools/bin/unrtf.exe"] = ["unrtf", "poppler:libiconv", "llvm-mingw-runtime"]
    for name, row in manifest["pe"].items():
        if row.get("archive"):
            owners[name] = [f"poppler:{row['archive']}"]
            if name.endswith("/pdfdetach.exe"):
                owners[name].append("llvm-mingw-runtime")
        elif row.get("provider") in ("recoll-build", "msvc-redist"):
            owners[name] = ["recoll" if row["provider"] == "recoll-build" else "msvc-crt"]
    gaps = native_review(manifest, components, owners)
    seven_zip_build = manifest["archives"]["7zip"].get("build", {})
    if seven_zip_build.get("vc_tools_version"):
        static_crt = [row for row in seven_zip_build.get("link_inputs", [])
                      if PurePosixPath(row["path"]).stem.casefold() in STATIC_MSVC_CRT
                      and row["members"]]
        if static_crt:
            path = "Share/filters/archive-tools/7za.exe"
            owners[path] = ["7zip", "msvc-crt"]
            components["msvc-crt"] = {**components["msvc-crt"], "7zip_static_inputs": static_crt}
        else:
            gaps.append("7-Zip: static Microsoft runtime link evidence is incomplete")
    links = components["llvm-mingw-runtime"]["link_inputs"]
    gaps.extend(check_link_inputs("pdfdetach", links["pdfdetach"], "poppler-sdk"))
    gaps.extend(check_link_inputs("UnRTF", links["unrtf"], "libiconv"))
    return components, owners, gaps


def overlay_review(kind, manifest, members, manifest_path):
    if kind == "chm":
        base = "recoll-chm"
        root = ROOTS[kind]
        components = {base: manifest["inputs"], "llvm-mingw-runtime": {
            "compiler": manifest["inputs"].get("compiler"), "link_inputs": manifest["inputs"].get("link_inputs", []),
        }}
    elif kind == "ocr":
        base = "ocr:tesseract-ocr"
        root = OCR_ROOT
        components = {f"ocr:{key}": pin for key, pin in
                      (manifest["targets"]["archives"] | manifest["languages"]).items()}
    else:
        base = "djvu:djvulibre" if kind == "djvu" else "wordperfect:libwpd"
        root = ROOTS[kind]
        sources = manifest["inputs"]["sources"]
        components = {f"{kind}:{name}": {"binary": pin, "source": sources.get(name)}
                      for name, pin in manifest["inputs"]["binaries"].items()}
    components["recoll"] = manifest["source"]["upstream"]
    owners = {manifest_path: ["recoll"]}
    for name in members.keys() - {manifest_path}:
        path = PurePosixPath(name).relative_to(root.as_posix())
        archive = manifest["pe"].get(name, {}).get("archive")
        if archive:
            component = f"{kind}:{archive}"
        elif kind != "chm" and path.parts[0] == "licenses":
            component = f"{kind}:{path.parts[1]}"
        elif kind == "ocr" and path.parts[0] == "tessdata":
            component = f"{kind}:{path.stem}"
        elif kind == "djvu" and path.is_relative_to(DJVU_MESSAGES.as_posix()):
            component = base
        elif kind == "chm":
            component = base
        elif path.suffix.casefold() == ".manifest":
            component = "recoll"
        else:
            continue
        owners[name] = [component]
        if kind == "chm":
            if name in manifest["pe"]:
                owners[name].append("llvm-mingw-runtime")
            elif path.as_posix() == "licenses/LLVM-runtime.txt":
                owners[name] = ["llvm-mingw-runtime"]
    gaps = check_link_inputs("CHM", manifest["inputs"].get("link_inputs", []), "cpython-development") if kind == "chm" else []
    return components, owners, gaps


def prepare_review(kind, manifest, members, manifest_path, publisher):
    source_lock = json.loads(SOURCE_LOCK.read_bytes())
    if kind == "core":
        components, owners, gaps = core_review(manifest)
    else:
        components, owners, gaps = overlay_review(kind, manifest, members, manifest_path)
    pinned_notices = nested_notices(kind, source_lock)
    for path, (component, row) in pinned_notices.items():
        if members.get(path) != row["sha256"]:
            raise ValueError(f"{component}: missing or mismatched nested notice: {path}")
        owners[path] = [component]
    records = {}
    unknown = []
    for name, sha256 in members.items():
        matches = owners.get(name, [])
        if any(component not in components for component in matches):
            raise ValueError(f"{kind}: unknown staged source for {name}")
        if not matches:
            unknown.append(name)
        records[name] = {"sha256": sha256, "components": matches}
    reviewed = {}
    for key in sorted({key for row in records.values() for key in row["components"]}):
        component = components[key]
        notices = []
        metadata = []
        for name, row in records.items():
            if key not in row["components"]:
                continue
            basename = PurePosixPath(name).name.casefold()
            if basename == "package.txt":
                metadata.append({"path": name, **publisher.get(name, {})})
            elif (basename.startswith(("copying", "copyright", "license", "notice", "terms", "redist-list"))
                  or "licenses" in PurePosixPath(name).parts):
                notices.append({"package": kind, "path": name, "sha256": row["sha256"]})
        artifacts = list(pin_candidates(component))
        python_source = source_lock["python"].get(key)
        if python_source and component.get("version"):
            if component["version"] != python_source["version"]:
                gaps.append(f"{key}: no corresponding source lock for version {component['version']}")
            else:
                artifacts.extend(pin_candidates(python_source, ("source",)))
        for row in metadata:
            if not row.get("pkgbase", "").startswith("mingw-w64-"):
                continue
            identity = f"{row['pkgbase']}@{row['version']}"
            pin = source_lock["msys2"].get(identity)
            if pin is None:
                gaps.append(f"{key}: no signed source archive lock for {identity}")
            else:
                artifacts.extend(pin_candidates(pin, ("source",)))
                for notice in pin.get("source_notices", ()):
                    path = (PurePosixPath(row["path"]).parent / "source" / notice["file"]).as_posix()
                    if members.get(path) != notice["sha256"]:
                        raise ValueError(f"{key}: missing or mismatched source notice: {path}")
        artifacts = sorted({row["sha256"]: row for row in artifacts}.values(), key=lambda row: row["file"])
        version = component.get("version") or next((row["version"] for row in metadata if row.get("version")), None)
        review_gaps = ["redistribution decision and verified fulfillment are pending"]
        if not version:
            review_gaps.append("publisher version has not been resolved")
        if not notices:
            review_gaps.append("no staged notice text was found")
        if artifacts and all(record["kind"] != "source" for record in artifacts):
            review_gaps.append("staging receipt does not identify a corresponding source archive")
        reviewed[key] = {
            "version": version,
            "notices": notices, "publisher_metadata": metadata,
            "pinned_artifacts": artifacts, "staged_input": component, "review_gaps": review_gaps,
        }
        notice_inputs = [{"path": path, **row} for path, (owner, row) in pinned_notices.items() if owner == key]
        if notice_inputs:
            reviewed[key]["notice_inputs"] = notice_inputs
    return {"files": records, "components": reviewed, "unmapped": unknown, "gaps": sorted(set(gaps))}
