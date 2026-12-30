"""Exercise the audit from ZIPs through emission with wholly synthetic inputs."""

import hashlib
from io import BytesIO
import json
from pathlib import Path, PureWindowsPath
import shutil
import subprocess
import sys
import tempfile
import unittest
import uuid
from unittest.mock import patch
from zipfile import ZipFile

import distribution_audit as audit
import distribution_provenance as provenance
from test_runtime import write_pe


class ReleaseDistributionTests(unittest.TestCase):
    def test_isolated_cli_imports(self):
        for script in ("distribution_audit.py", "specialist_pack.py"):
            result = subprocess.run([sys.executable, "-IB", Path(audit.__file__).with_name(script), "--help"],
                                    check=True, capture_output=True, text=True)
            self.assertIn("usage:", result.stdout)

    def test_release_emission_and_required_provenance(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            packages, rebuild = root / "packages", root / "rebuild"
            packages.mkdir()
            rebuild.mkdir()
            arch = "arm64"
            pins = audit.source_pins(audit.SOURCE)
            components = {}
            pe = root / "fixture.exe"
            write_pe(pe, audit.MACHINES[arch])
            pe_payload = pe.read_bytes()
            empty_zip = BytesIO()
            with ZipFile(empty_zip, "w"):
                pass
            test_license = b"MIT fixture license evidence for synthetic test files.\n"
            source = root / "synthetic-source.zip"
            with ZipFile(source, "w") as archive:
                archive.writestr("source/recipe.txt", b"Synthetic corresponding source fixture.\n")
            source_hash = hashlib.sha256(source.read_bytes()).hexdigest()

            for kind, manifest_path in audit.PACKS.items():
                required = audit.required_paths(kind)
                root_name = manifest_path.parent.as_posix()
                if kind == "core":
                    extra = {"python/recoll/_recoll_fixture.pyd"}
                else:
                    extra = set()
                payload = {}
                for name in sorted(required | extra):
                    suffix = Path(name).suffix.casefold()
                    payload[name] = (
                        pe_payload if suffix in audit.PE_SUFFIXES else empty_zip.getvalue() if suffix == ".zip" else
                        b'{"packs":{"core":{"requires":[]}}}' if name.endswith("/catalog.json") else b"fixture data"
                    )
                pe_rows = {name: {"imports": [], "sha256": hashlib.sha256(content).hexdigest()}
                           for name, content in payload.items() if Path(name).suffix.casefold() in audit.PE_SUFFIXES}
                manifest = {"architecture": arch, "machine": "0xaa64", "source": pins, "pe": pe_rows}
                notice_lock = json.loads(provenance.SOURCE_LOCK.read_bytes())
                for path, (_, row) in provenance.nested_notices(kind, notice_lock).items():
                    payload[path] = (provenance.SOURCE_LOCK.parent / "distribution-notices/nested" /
                                     row["file"]).read_bytes()

                def link_inputs(extra):
                    return [{"origin": "llvm-mingw", "path": "lib/runtime.a", "sha256": "1" * 64,
                             "members": ["runtime.o"]},
                            {"origin": extra, "path": "lib/dependency.a", "sha256": "2" * 64, "members": []}]

                if kind == "core":
                    copyright_path = "Share/notices/vcpkg/fixture/copyright"
                    poppler_notice = "Share/filters/poppler/Library/share/licenses/poppler/COPYING"
                    payload[copyright_path] = test_license
                    payload[poppler_notice] = test_license
                    manifest.update({
                        "cpython": {}, "cpython_members": [], "lxml": {"members": []},
                        "documents": {"antiword": {}, "unrtf": {"link_inputs": link_inputs("libiconv")},
                                      "pyyaml": {}, "owners": {}, "resources": {}},
                        "archives": {"7zip": {}, "python": {}, "owners": {}, "resources": {}},
                        "media": {"python": {"pillow": {}}, "owners": {}, "resources": {}},
                        "poppler": {"source": {}, "version": "0", "archives": {"poppler": {}},
                                    "streaming_pdfdetach": {"compiler": {}, "link_inputs": link_inputs("poppler-sdk")},
                                    "resources": {
                                        poppler_notice: hashlib.sha256(test_license).hexdigest(),
                                    }},
                        "capabilities": {"resources": {}}, "vcpkg_baseline": "synthetic",
                        "libmagic_database": {"port": "fixture",
                                              "sha256": hashlib.sha256(payload["Share/magic.mgc"]).hexdigest()},
                        "native": {"vcpkg": {"triplet": "fixture", "status_sha256": "1" * 64, "ports": {
                            "fixture": {"version": "0", "list_sha256": "2" * 64, "notice": {
                                "path": copyright_path, "sha256": hashlib.sha256(test_license).hexdigest()}}}},
                                   "msvc": {"files": {}, "terms": None, "redist_list": None}},
                        "recoll_members": sorted(set(payload) - {copyright_path, "Share/magic.mgc"} |
                                                 {manifest_path.as_posix()}),
                    })
                    notice = "COPYING.txt"
                elif kind == "ocr":
                    pins_by_language = {code: {} for code in audit.LANGUAGES}
                    manifest.update({"targets": {"archives": {"tesseract-ocr": {}}}, "languages": pins_by_language})
                    for row in pe_rows.values():
                        row["archive"] = "tesseract-ocr"
                    notice = f"{root_name}/licenses/tesseract-ocr/LICENSE"
                    for code in audit.LANGUAGES:
                        payload[f"{root_name}/licenses/{code}/LICENSE"] = test_license
                elif kind == "chm":
                    manifest["inputs"] = {"link_inputs": link_inputs("cpython-development")}
                    notice = f"{root_name}/LICENSE"
                else:
                    provider = "djvulibre" if kind == "djvu" else "libwpd"
                    manifest["inputs"] = {"binaries": {provider: {}}, "sources": {provider: {}}}
                    for row in pe_rows.values():
                        row["archive"] = provider
                    notice = f"{root_name}/licenses/{provider}/LICENSE"
                payload[notice] = test_license
                if kind != "core":
                    manifest["resources"] = {name: hashlib.sha256(data).hexdigest()
                                             for name, data in payload.items() if name not in pe_rows}
                suffix = "" if kind == "core" else "-ocr" if kind == "ocr" else f"-specialist-{kind}"
                filename = f"recoll-headless-windows{suffix}-{arch}.zip"
                with ZipFile(packages / filename, "w") as archive:
                    for name, data in payload.items():
                        archive.writestr(name, data)
                    archive.writestr(manifest_path.as_posix(), json.dumps(manifest))
                shutil.copyfile(packages / filename, rebuild / filename)

            revision, tree = "a" * 40, "b" * 40
            args = ["--arch", arch, "--packages", str(packages), "--readobj", "controlled"]
            inventory_path = root / "inventory.json"
            with (patch.object(audit, "read_imports", return_value=[]),
                  patch.object(provenance, "POPPLER", PureWindowsPath(provenance.POPPLER.as_posix()))):
                with patch.object(sys, "argv", ["distribution_audit.py", *args, "--output", str(inventory_path)]):
                    self.assertEqual(audit.main(), 0)
                inventory = json.loads(inventory_path.read_text(encoding="utf-8"))
                review_inputs = inventory["review_inputs"]
                self.assertEqual(review_inputs["core"]["files"]["Share/magic.mgc"]["components"], ["vcpkg:fixture"])
                self.assertTrue(all(not row["gaps"] for row in review_inputs.values()))
                notice = "Share/notices/lxml/COPYING-LGPL-2.1.txt"
                self.assertEqual(review_inputs["core"]["files"][notice]["components"], ["lxml"])
                chm = review_inputs["chm"]["files"][next(iter(audit.required_paths("chm")))]
                self.assertEqual(chm["components"], ["recoll-chm", "llvm-mingw-runtime"])
                files = {kind: row["files"] for kind, row in review_inputs.items()}
                for row in review_inputs.values():
                    for key, candidate in row["components"].items():
                        component = components.setdefault(key, {
                            "version": "0", "licenses": ["MIT"],
                            "review": "wholly synthetic fixture approval, limited to this unit test",
                            "notices": [], "fulfillment": [
                                {"file": source.name, "sha256": source_hash,
                                 "origin": audit.OFFLINE_ORIGIN}],
                        })
                        component["notices"].extend(candidate["notices"])
                lock = root / "review.json"
                review = {"schema": 1, "architecture": arch, "source": pins,
                          "revision": revision, "tree": tree, "components": components, "files": files}
                lock.write_bytes(audit.json_bytes(review))
                (root / "input-lock.json").write_bytes(audit.json_bytes({
                    "architecture": arch, "source_revision": revision, "source_tree": tree,
                }))
                (root / "commands.jsonl").write_text("controlled build commands\n", encoding="utf-8")
                (root / "distribution-inventory.json").write_bytes(inventory_path.read_bytes())
                for directory in (packages, rebuild):
                    receipt = {
                        "schema": 1, "architecture": arch, "source_revision": revision, "source_tree": tree,
                        "archives": inventory["archives"], "build_id": str(uuid.uuid4()),
                        "input_lock_sha256": audit.sha256(root / "input-lock.json"),
                        "commands_sha256": audit.sha256(root / "commands.jsonl"),
                        "inventory_sha256": audit.sha256(root / "distribution-inventory.json"),
                    }
                    (directory / "native-build.json").write_bytes(audit.json_bytes(receipt))
                release = root / "release"
                argv = ["distribution_audit.py", *args, "--output", str(release), "--review-lock", str(lock),
                        "--fulfillment", str(root), "--upstream", str(root), "--rebuild", str(rebuild)]
                with (patch.object(sys, "argv", argv),
                      patch.object(audit.subprocess, "check_output", side_effect=[revision, ""]),
                      patch.object(audit, "reconstruct_source", return_value=tree) as verify):
                    self.assertEqual(audit.main(), 0)
                    verify.assert_called_once_with(audit.SOURCE, root, False)
                self.assertEqual({path.name for path in release.iterdir()},
                                 {"distribution-lock.json", "SHA256SUMS", "sbom.cdx.json", "NOTICES.txt"})
                self.assertEqual(len((release / "SHA256SUMS").read_text().splitlines()), 5)
                shutil.copyfile(packages / "native-build.json", rebuild / "native-build.json")
                duplicate = root / "duplicate"
                with (patch.object(sys, "argv", [str(duplicate) if arg == str(release) else arg for arg in argv]),
                      patch.object(audit.subprocess, "check_output", side_effect=[revision, ""]),
                      patch.object(audit, "reconstruct_source", return_value=tree),
                      patch("sys.stderr") as diagnostic):
                    self.assertEqual(audit.main(), 1)
                    self.assertIn("two independent native build receipts",
                                  "".join(item.args[0] for item in diagnostic.write.call_args_list))
                self.assertFalse(duplicate.exists())
                review_inputs["core"]["gaps"] = ["fixture status is missing"]
                with self.assertRaisesRegex(ValueError, "unavailable provenance"):
                    audit.verify_review(review, inventory["files"], arch, pins, root, review_inputs)
