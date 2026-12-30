"""Stage the offline SDK capability catalog and redistributable smoke documents."""

import base64
import json
from pathlib import Path
import shutil
from zipfile import ZipFile, ZipInfo

from document_fixtures import DOCUMENTS, generate_documents
from pdf_fixtures import ATTACHMENT, CONTENT, MEMBER, text_pdf
from runtime_support import INDEX, MACHINES, QUERY


CAPABILITIES = Path("Share/capabilities")
ASSETS = Path(__file__).resolve().parent
RUNTIME_FILES = ("recoll_capabilities.py", "bounded_process.py", "runtime_support.py", "capabilities.schema.json")

# Original one-file 7z archive generated with the pinned standalone target
# and all three file timestamp options off. The payload is capabilitysevenzhawk.
SEVENZIP = base64.b64decode(
    "N3q8ryccAARS8kNNGQAAAAAAAABSAAAAAAAAAM1wTEUBABRjYXBhYmlsaXR5c2V2ZW56aGF3awoA"
    "AQQGAAEJGQAHCwEAASEhAQAMFQAICgEAMTzhAAAFARkMAAAAAAAAAAAAAAAAERcAbQBlAG0AYgBl"
    "AHIALgB0AHgAdAAAABkAFQYBACCAtIEAAA=="
)
DOCUMENT_MIMES = {
    "text": "text/plain", "html": "text/html", "eml.body": "message/rfc822",
    "docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    "xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    "pptx": "application/vnd.openxmlformats-officedocument.presentationml.presentation",
    "odt": "application/vnd.sun.xml.writer", "epub.first": "application/epub+zip",
    "xls": "application/vnd.ms-excel", "ppt": "application/vnd.ms-powerpoint",
    "doc": "application/msword", "rtf": "text/rtf", "ics.event": "text/calendar",
    "markdown": "text/markdown",
}
ARCHIVE_MIMES = {
    "zip.first": "application/zip", "tar.first": "application/x-tar",
    "tar.gzip": "application/x-tar", "tar.bzip2": "application/x-tar", "tar.xz": "application/x-tar",
    "gzip": "application/x-gzip", "xz": "application/x-xz", "bzip2": "application/x-bzip2",
    "lzma": "application/x-lzma",
}
UNCOMPRESS = {"gzip", "xz", "bzip2", "lzma"}
REPORT_ALIASES = {"gzip": ("application/gzip",), "rtf": ("application/rtf",),
                  "odt": ("application/vnd.oasis.opendocument.text",)}
EXTERNAL = {
    "pst": (("application/vnd.ms-outlook",), "Requires Recoll's streaming libpff pffexport."),
    "ost": (("application/vnd.ms-outlook",), "Requires Recoll's streaming libpff pffexport."),
    "hwp": (("application/x-hwp",), "Requires a qualified pyhwp environment and hwp5html launcher."),
    "rar": (("application/x-rar",), "Requires rarfile and a separately provisioned RAR backend."),
    "libreoffice": ((), "Requires an external soffice installation."),
    "apple-office": (("application/vnd.apple.pages", "application/vnd.apple.numbers",
                       "application/vnd.apple.keynote"), "Requires LibreOffice or export to a core format."),
    "language-splitters": ((), "Requires the selected MeCab, Jieba or fugashi runtime and dictionaries."),
    "spelling": ((), "Requires an Aspell-enabled build and a matching dictionary."),
    "pdf-annotations": (("application/pdf",), "Requires PyGObject and the Poppler GLib typelib."),
    "zstandard-stream": (("application/x-zstd",), "Standalone Zstandard streams and TAR.ZST are unqualified."),
    "speech-transcription": ((), "Speech transcription is outside the bundled media metadata contract."),
}


def stage_capabilities(package, scratch, source, arch, evidence):
    from archive_probe import FIXTURES as ARCHIVES, generate_fixtures as generate_archives
    from media_probe import TAG_QUERIES, fixture_name, generate_fixtures as generate_media
    from ocr_pack import LANGUAGES, MANIFEST as OCR_MANIFEST, PACK as OCR_ROOT, PROGRAM
    from ocr_probe import CASES as OCR_CASES, generate_fixtures as generate_ocr, fixture_images
    from specialist_fixtures import DJVU, DJVU_TITLE, TYPES, generate_specialist_documents
    from specialist_pack import COMMANDS, CHM_MODULE, ROOTS, LOCK as SPECIALIST_LOCK, manifest_path

    root = package / CAPABILITIES
    root.mkdir()
    fixtures = scratch / "capability-fixtures"
    fixtures.mkdir()
    work = scratch / "capability-fixture-work"
    work.mkdir()
    output = root / "fixtures"
    output.mkdir()
    for name in RUNTIME_FILES:
        shutil.copyfile(ASSETS / name, root / name)

    catalog = {"schema": 1, "architecture": arch, "machine": f"0x{MACHINES[arch]:04x}",
               "packs": {}, "formats": {}}
    packs, formats = catalog["packs"], catalog["formats"]
    upstream = json.loads((source / "maintenance/upstream/upstream.lock.json").read_bytes())["upstream"]
    packs["core"] = {"version": upstream["version"], "delivery": "core", "requires": [
        INDEX, QUERY, "Share/filters/python/python.exe", "Share/filters/python/python311.dll",
        "Share/filters/python/python311.zip", "Share/magic.mgc", "Share/examples/recoll.conf",
        "Share/examples/windows/mimeconf", "Share/filters/conftree.py",
    ]}
    media, archives, documents = evidence["media"]["python"], evidence["archives"], evidence["documents"]
    versions = {
        "media": f"Pillow {media['pillow']['version']}, Mutagen {media['mutagen']['version']}",
        "archives": f"7-Zip {archives['7zip']['version']}, py7zr {archives['python']['py7zr']['version']}",
        "documents": (f"Antiword {documents['antiword']['version']}, UnRTF {documents['unrtf']['version']}, "
                      f"PyYAML {documents['pyyaml']['version']}"),
        "poppler": evidence["poppler"]["version"],
    }
    for pack, version in versions.items():
        packs[pack] = {"version": version, "delivery": "core", "requires": []}
    packs["external"] = {"version": None, "delivery": "external", "requires": []}
    known_specialist = json.loads(SPECIALIST_LOCK.read_bytes())["packs"]
    for pack, directory in ROOTS.items():
        programs = [directory / CHM_MODULE] if pack == "chm" else [
            directory / ("bin" if pack == "djvu" else "") / name for name in COMMANDS[pack]
        ]
        packs[pack] = {"version": known_specialist[pack]["version"], "delivery": "overlay",
                       "root": directory.as_posix(), "manifest": manifest_path(pack).as_posix(),
                       "requires": [path.as_posix() for path in programs]}
    ocr = json.loads((ASSETS / "ocr-inputs.lock.json").read_bytes())
    packs["ocr"] = {"version": ocr["engine_version"], "delivery": "overlay", "root": OCR_ROOT.as_posix(),
                    "manifest": OCR_MANIFEST.as_posix(), "requires": [
                        (OCR_ROOT / "bin" / PROGRAM).as_posix(),
                        *((OCR_ROOT / "tessdata" / f"{lang}.traineddata").as_posix() for lang in LANGUAGES),
                    ]}

    def install(row_id, pack, mime, filename, assertions, *, config=None, resource_paths=()):
        # A distinct probe profile is selected only when OCR is enabled.
        if not (output / filename).exists():
            shutil.copyfile(fixtures / filename, output / filename)
        # Report related MIME names, but check profile dispatch only for the
        # type this fixture uses. Standalone streams use the top-level section.
        section = "" if row_id in UNCOMPRESS else "index"
        formats[row_id] = {"pack": pack, "mime_types": [mime, *REPORT_ALIASES.get(row_id, ())],
                           "dispatch": {"mime": mime, "section": section}, "file": filename,
                           "queries": [{"term": term, "ipath": ipath} for term, ipath in assertions],
                           "config": config, "requires": list(resource_paths)}

    generate_documents(fixtures)
    documents = {row.id: row for row in DOCUMENTS}
    docs_tools = "Share/filters/document-tools"
    site = "Share/filters/python/Lib/site-packages"
    requires = {
        "doc": (f"{docs_tools}/bin/antiword.exe", f"{docs_tools}/share/antiword/UTF-8.txt"),
        "rtf": (f"{docs_tools}/bin/unrtf.exe", f"{docs_tools}/share/unrtf/html.conf",
                f"{docs_tools}/share/unrtf/SYMBOL.charmap"),
        "markdown": (f"{site}/yaml/__init__.py",),
    }
    for name, mime in DOCUMENT_MIMES.items():
        row = documents[name]
        extra = (documents["eml.attachment"],) if name == "eml.body" else ()
        if name == "epub.first":
            extra = (documents["epub.second"],)
        install(name.split(".", 1)[0], "documents" if name in requires else "core", mime, row.filename,
                ((item.token, item.member) for item in (row, *extra)), resource_paths=requires.get(name, ()))

    (fixtures / "text.pdf").write_bytes(text_pdf())
    poppler = "Share/filters/poppler/Library/bin"
    install("pdf", "poppler", "application/pdf", "text.pdf", ((CONTENT, ""), (ATTACHMENT, MEMBER)),
            resource_paths=tuple(f"{poppler}/{program}.exe" for program in ("pdftotext", "pdfdetach")))
    generate_archives(fixtures, work)
    for row in ARCHIVES:
        if row.id in ARCHIVE_MIMES:
            feature_id = {"zip.first": "zip", "tar.first": "tar"}.get(row.id, row.id)
            if row.id == "zip.first":
                # The cumulative ZIP also contains the standalone PDF token.
                # Keep only the member this catalog queries to avoid a second hit.
                with ZipFile(fixtures / row.filename, "w") as archive:
                    archive.writestr(ZipInfo(row.member), row.token + "\n")
            install(feature_id, "archives", ARCHIVE_MIMES[row.id], row.filename, ((row.token, row.member),),
                    resource_paths=("Share/filters/archive-tools/7za.exe",) if row.id in UNCOMPRESS else ())
    (fixtures / "packed.7z").write_bytes(SEVENZIP)
    install("7z", "archives", "application/x-7z-compressed", "packed.7z", (("capabilitysevenzhawk", "member.txt"),),
            resource_paths=(f"{site}/py7zr/__init__.py",))

    generate_media(fixtures)
    for extension, mime in (("jpg", "image/jpeg"), ("png", "image/png"), ("mp3", "audio/mpeg"), ("mp4", "video/mp4")):
        module = "PIL" if extension in ("jpg", "png") else "mutagen"
        install(f"{extension}.metadata", "media", mime, fixture_name("tagged", extension),
                ((token, "") for token in TAG_QUERIES[extension].values()),
                resource_paths=(f"{site}/{module}/__init__.py",))

    generate_specialist_documents(fixtures)
    for row, mime in TYPES:
        assertions = ((row.token, row.member), (DJVU_TITLE.token, "")) if row == DJVU else ((row.token, row.member),)
        install(row.id, row.id, mime, row.filename, assertions)
    generate_ocr(fixtures, fixture_images())
    for test, mime, config, feature in (("image", "image/png", "imgocr", "png.ocr"),
                                        ("scanned", "application/pdf", "pdfocr", "pdf.ocr")):
        name, phrase = OCR_CASES[test]
        needs = (f"{poppler}/pdftoppm.exe",) if test == "scanned" else (f"{site}/PIL/__init__.py",)
        install(feature, "ocr", mime, name, ((phrase, ""),), config=config, resource_paths=needs)
    # Original OCR art from the PNG scan, re-encoded as grayscale JPEG to
    # exercise the second supported image decoder against the same phrase.
    jpeg = "ocr-image.jpg"
    shutil.copyfile(ASSETS / jpeg, fixtures / jpeg)
    install("jpeg.ocr", "ocr", "image/jpeg", jpeg, ((OCR_CASES["image"][1], ""),),
            config="imgocr", resource_paths=(f"{site}/PIL/__init__.py",))

    for name, (mimes, note) in EXTERNAL.items():
        formats[name] = {"pack": "external", "mime_types": list(mimes), "limitation": note}

    for name in versions:
        packs[name]["requires"] = sorted({path for item in formats.values() if item["pack"] == name
                                          for path in item["requires"]})

    from stage_runtime import sha256
    path = root / "catalog.json"
    path.write_text(json.dumps(catalog, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return {"schema": 1, "entrypoint": (CAPABILITIES / "recoll_capabilities.py").as_posix(),
            "resources": {file.relative_to(package).as_posix(): sha256(file)
                          for file in sorted(root.rglob("*")) if file.is_file()}}
