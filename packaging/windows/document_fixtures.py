"""Generate deterministic, content-only fixtures for the core document handlers."""

import base64
from email.message import EmailMessage
from email.policy import SMTP
from io import BytesIO
from pathlib import Path
import struct
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo
import zlib

from offline_fixtures import Fixture


TEXT = Fixture("text", "plain.txt", "tundracassia")
HTML = Fixture("html", "page.html", "luminouszed")
MAIL = Fixture("eml.body", "dispatch.eml", "mailpersimmon")
ATTACHMENT = Fixture("eml.attachment", MAIL.filename, "attachedteasel", "0")
NESTED_ATTACHMENT = Fixture("eml.nested", MAIL.filename, "nestedallium", "1:inner/entry.html")
DOCX = Fixture("docx", "letter.docx", "wordtamarind")
XLSX = Fixture("xlsx", "sheet.xlsx", "sheetheuchera")
XLSX_TITLE = Fixture("xlsx.title", XLSX.filename, "title:sheetmetaplover")
PPTX = Fixture("pptx", "slides.pptx", "slideasterism")
ODT = Fixture("odt", "notes.odt", "odtmoonwort")
EPUB = (
    Fixture("epub.first", "chapters.epub", "firststarling", "first-chapter"),
    Fixture("epub.second", "chapters.epub", "secondjackdaw", "second-chapter"),
)
XLS = Fixture("xls", "legacy.xls", "biffnightjar")
PPT = Fixture("ppt", "legacy.ppt", "pptlichen")
DOC = Fixture("doc", "legacy café.doc", "docbodytern")
DOC_ACCENT = Fixture("doc.accent", DOC.filename, "caféplume")
RTF = Fixture("rtf", "rich café.rtf", "rtfbodyquince")
RTF_ACCENT = Fixture("rtf.accent", RTF.filename, "cafépervenche")
RTF_TITLE = Fixture("rtf.title", RTF.filename, "title:rtfmetafinch")
ICS_EVENT = Fixture("ics.event", "calendar.ics", "calendartanager", "0")
ICS_TODO = Fixture("ics.todo", ICS_EVENT.filename, "calendarsedge", "1")
MARKDOWN = Fixture("markdown", "2024-01-01 notebook.md", "markdownbodykelp")
MARKDOWN_TAG = Fixture("markdown.tag", MARKDOWN.filename, "keywords:markdownmetacoral")
DOCUMENTS = (
    TEXT, HTML, MAIL, ATTACHMENT, NESTED_ATTACHMENT, DOCX, XLSX, XLSX_TITLE, PPTX, ODT, *EPUB, XLS, PPT,
    DOC, DOC_ACCENT, RTF, RTF_ACCENT, RTF_TITLE, ICS_EVENT, ICS_TODO, MARKDOWN, MARKDOWN_TAG,
)

CONTENT_TYPES = "http://schemas.openxmlformats.org/package/2006/content-types"
RELATIONSHIPS = "http://schemas.openxmlformats.org/package/2006/relationships"
OFFICE_REL = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
CORE_PROPERTIES = "http://schemas.openxmlformats.org/package/2006/metadata/core-properties"
WORD = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"
SHEET = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
PRESENTATION = "http://schemas.openxmlformats.org/presentationml/2006/main"
DRAWING = "http://schemas.openxmlformats.org/drawingml/2006/main"
ODF_OFFICE = "urn:oasis:names:tc:opendocument:xmlns:office:1.0"
ODF_TEXT = "urn:oasis:names:tc:opendocument:xmlns:text:1.0"
ODF_MANIFEST = "urn:oasis:names:tc:opendocument:xmlns:manifest:1.0"


def write_archive(output, entries):
    with ZipFile(output, "w") as archive:
        for name, body in entries.items():
            entry = ZipInfo(name, (2024, 1, 1, 0, 0, 0))
            archive.writestr(entry, body, compress_type=0 if name in {"mimetype", "docProps/core.xml"} else ZIP_DEFLATED)


def office_archive(output, document, kind, entries, types, *, core_padding=0, core_title=""):
    # A stored core property keeps the XLSX above the Unix size threshold,
    # where only the Windows defaults continue using the internal stylesheet.
    prefix = "application/vnd.openxmlformats-officedocument."
    declarations = {
        f"/{document}": f"{prefix}{kind}.main+xml",
        "/docProps/core.xml": "application/vnd.openxmlformats-package.core-properties+xml",
        **types,
    }
    overrides = "".join(
        f'<Override PartName="{path}" ContentType="{value}"/>' for path, value in declarations.items()
    )
    write_archive(output, {
        "[Content_Types].xml": f'<Types xmlns="{CONTENT_TYPES}">'
        '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
        f'<Default Extension="xml" ContentType="application/xml"/>{overrides}</Types>',
        "_rels/.rels": f'<Relationships xmlns="{RELATIONSHIPS}">'
        f'<Relationship Id="main" Type="{OFFICE_REL}/officeDocument" Target="{document}"/>'
        f'<Relationship Id="props" Type="{RELATIONSHIPS}/metadata/core-properties" Target="docProps/core.xml"/>'
        '</Relationships>',
        "docProps/core.xml": f'<cp:coreProperties xmlns:cp="{CORE_PROPERTIES}" '
        f'xmlns:dc="http://purl.org/dc/elements/1.1/"><dc:title>{core_title}</dc:title>'
        f'<!-- {"p" * core_padding} --></cp:coreProperties>',
        **entries,
    })


def epub_archive(output):
    xhtml = "http://www.w3.org/1999/xhtml"
    manifest = "".join(
        f'<item id="{entry.member}" href="{entry.member}.xhtml" media-type="application/xhtml+xml"/>'
        for entry in EPUB
    )
    spine = "".join(f'<itemref idref="{entry.member}"/>' for entry in EPUB)
    write_archive(output, {
        "mimetype": "application/epub+zip",
        "META-INF/container.xml": '<container version="1.0" '
        'xmlns="urn:oasis:names:tc:opendocument:xmlns:container"><rootfiles>'
        '<rootfile full-path="OPS/book.opf" media-type="application/oebps-package+xml"/>'
        '</rootfiles></container>',
        "OPS/book.opf": '<package xmlns="http://www.idpf.org/2007/opf" version="2.0" unique-identifier="book-id">'
        '<metadata xmlns:dc="http://purl.org/dc/elements/1.1/">'
        '<dc:identifier id="book-id">urn:recoll:fixture:book</dc:identifier>'
        '<dc:title>Fixture Chapters</dc:title><dc:language>en</dc:language></metadata>'
        f'<manifest>{manifest}</manifest><spine>{spine}</spine></package>',
        **{f"OPS/{entry.member}.xhtml": f'<html xmlns="{xhtml}"><head><title>Fixture</title></head>'
           f'<body><p>{entry.token}</p></body></html>' for entry in EPUB},
    })


def compound_file(name, stream):
    """Wrap one 4096-byte stream in a minimal CFB v3 document."""
    sector_size = 512
    stream_size = 4096
    if len(stream) > stream_size:
        raise ValueError(f"{name} fixture stream exceeds {stream_size} bytes")
    # Sector 0 is the directory, 1 through 8 are the stream, and 9 is the FAT.
    free, end, fat = 0xFFFFFFFF, 0xFFFFFFFE, 0xFFFFFFFD
    header = bytes.fromhex("d0cf11e0a1b11ae1") + bytes(16)
    header += struct.pack("<HHHHH6x9I", 0x003E, 3, 0xFFFE, 9, 6, 0, 1, 0, 0, stream_size, end, 0, end, 0)
    header += struct.pack("<109I", 9, *([free] * 108))

    def entry(label, kind, child, start, size):
        label = (label + "\0").encode("utf-16le")
        return label.ljust(64, b"\0") + struct.pack(
            "<HBB3I36xIQ", len(label), kind, 1, free, free, child, start, size,
        )

    directory = (
        entry("Root Entry", 5, 1, end, 0) + entry(name, 2, free, 1, stream_size)
    ).ljust(sector_size, b"\0")
    allocations = (end, *range(2, 9), end, fat, *([free] * 118))
    return header + directory + stream.ljust(stream_size, b"\0") + struct.pack("<128I", *allocations)


def xls_fixture():
    def record(kind, data=b""):
        return struct.pack("<HH", kind, len(data)) + data

    def begin(kind):
        return record(0x0809, struct.pack("<HHHHII", 0x0600, kind, 0x0DBB, 0x07CC, 0x41, 6))

    token = XLS.token.encode("ascii")
    strings = record(0x00FC, struct.pack("<IIHB", 1, 1, len(token), 0) + token)
    eof = record(0x000A)

    def boundsheet(offset):
        return record(0x0085, struct.pack("<IBBBB", offset, 0, 0, 6, 0) + b"Sheet1")

    header = begin(5)
    offset = len(header + boundsheet(0) + strings + eof)
    dimensions = record(0x0200, struct.pack("<IIHHH", 0, 1, 0, 1, 0))
    cell = record(0x00FD, struct.pack("<HHHI", 0, 0, 0, 0))
    workbook = header + boundsheet(offset) + strings + eof + begin(0x10) + dimensions + cell + eof
    return compound_file("Workbook", workbook)


def ppt_fixture():
    def record(kind, data, version=0):
        return struct.pack("<HHI", version, kind, len(data)) + data

    # TextCharsAtom in a slide container, followed by padding in a separate record.
    text = record(4000, PPT.token.encode("utf-16le"))
    slide = record(1006, text, version=15)
    payload = slide + record(0x7FFE, bytes(4096 - len(slide) - 8))
    return compound_file("PowerPoint Document", payload)


def generate_documents(documents):
    (documents / TEXT.filename).write_text(TEXT.token + "\n", encoding="ascii")
    (documents / HTML.filename).write_text(
        f"<!doctype html><html><title>Fixture page</title><p>{HTML.token}</p></html>", encoding="ascii",
    )

    nested = BytesIO()
    write_archive(nested, {"inner/entry.html": f"<html><body>{NESTED_ATTACHMENT.token}</body></html>"})
    message = EmailMessage(policy=SMTP)
    message["From"] = "sender@example.invalid"
    message["To"] = "recipient@example.invalid"
    message["Subject"] = "Fixture dispatch"
    message["Date"] = "Mon, 1 Jan 2024 12:00:00 +0000"
    message.set_content(MAIL.token)
    message.add_attachment(ATTACHMENT.token + "\n", subtype="plain", filename="attachment.txt")
    message.add_attachment(nested.getvalue(), maintype="application", subtype="zip", filename="attached.zip")
    message.set_boundary("recoll-fixture-dispatch")
    (documents / MAIL.filename).write_bytes(message.as_bytes())

    office_archive(documents / DOCX.filename, "word/document.xml", "wordprocessingml.document", {
        "word/document.xml": f'<w:document xmlns:w="{WORD}"><w:body>'
        f'<w:p><w:r><w:t>{DOCX.token}</w:t></w:r></w:p></w:body></w:document>',
    }, {})

    office_archive(documents / XLSX.filename, "xl/workbook.xml", "spreadsheetml.sheet", {
        "xl/workbook.xml": f'<workbook xmlns="{SHEET}" xmlns:r="{OFFICE_REL}"><sheets>'
        '<sheet name="Data" sheetId="1" r:id="sheet1"/></sheets></workbook>',
        "xl/_rels/workbook.xml.rels": f'<Relationships xmlns="{RELATIONSHIPS}">'
        f'<Relationship Id="sheet1" Type="{OFFICE_REL}/worksheet" Target="worksheets/sheet1.xml"/>'
        f'<Relationship Id="strings" Type="{OFFICE_REL}/sharedStrings" Target="sharedStrings.xml"/>'
        '</Relationships>',
        "xl/sharedStrings.xml": f'<sst xmlns="{SHEET}" count="1" uniqueCount="1">'
        f'<si><t>{XLSX.token}</t></si></sst>',
        "xl/worksheets/sheet1.xml": f'<worksheet xmlns="{SHEET}"><sheetData>'
        '<row r="1"><c r="A1" t="s"><v>0</v></c></row></sheetData></worksheet>',
    }, {
        "/xl/sharedStrings.xml": "application/vnd.openxmlformats-officedocument.spreadsheetml.sharedStrings+xml",
        "/xl/worksheets/sheet1.xml": "application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml",
    }, core_padding=3_100_000, core_title="sheetmetaplover")

    office_archive(documents / PPTX.filename, "ppt/presentation.xml", "presentationml.presentation", {
        "ppt/presentation.xml": f'<p:presentation xmlns:p="{PRESENTATION}" xmlns:r="{OFFICE_REL}">'
        '<p:sldIdLst><p:sldId id="256" r:id="slide1"/></p:sldIdLst></p:presentation>',
        "ppt/_rels/presentation.xml.rels": f'<Relationships xmlns="{RELATIONSHIPS}">'
        f'<Relationship Id="slide1" Type="{OFFICE_REL}/slide" Target="slides/slide1.xml"/></Relationships>',
        "ppt/slides/slide1.xml": f'<p:sld xmlns:p="{PRESENTATION}" xmlns:a="{DRAWING}">'
        f'<p:cSld><p:spTree><p:sp><p:txBody><a:p><a:r><a:t>{PPTX.token}</a:t></a:r>'
        '</a:p></p:txBody></p:sp></p:spTree></p:cSld></p:sld>',
    }, {"/ppt/slides/slide1.xml": "application/vnd.openxmlformats-officedocument.presentationml.slide+xml"})

    odt_type = "application/vnd.oasis.opendocument.text"
    write_archive(documents / ODT.filename, {
        "mimetype": odt_type,
        "META-INF/manifest.xml": f'<manifest:manifest xmlns:manifest="{ODF_MANIFEST}" manifest:version="1.2">'
        f'<manifest:file-entry manifest:full-path="/" manifest:media-type="{odt_type}"/>'
        '<manifest:file-entry manifest:full-path="content.xml" manifest:media-type="text/xml"/>'
        '<manifest:file-entry manifest:full-path="meta.xml" manifest:media-type="text/xml"/></manifest:manifest>',
        "content.xml": f'<office:document-content xmlns:office="{ODF_OFFICE}" xmlns:text="{ODF_TEXT}" office:version="1.2">'
        f'<office:body><office:text><text:p>{ODT.token}</text:p></office:text></office:body></office:document-content>',
        "meta.xml": f'<office:document-meta xmlns:office="{ODF_OFFICE}" office:version="1.2">'
        '<office:meta/></office:document-meta>',
    })
    epub_archive(documents / EPUB[0].filename)
    (documents / XLS.filename).write_bytes(xls_fixture())
    (documents / PPT.filename).write_bytes(ppt_fixture())

    doc = Path(__file__).with_name("word97.doc.zlib.b64").read_bytes()
    (documents / DOC.filename).write_bytes(zlib.decompress(base64.b64decode(doc)))
    (documents / RTF.filename).write_bytes(
        rb"{\rtf1\ansi\ansicpg1252{\fonttbl{\f0 Arial;}}{\info{\title rtfmetafinch}}"
        rb"\f0 rtfbodyquince caf\'e9pervenche\par}"
    )
    (documents / ICS_EVENT.filename).write_bytes((
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Recoll Fixtures//Calendar//EN\r\n"
        "BEGIN:VEVENT\r\nUID:fixture-event\r\nDTSTAMP:20240101T000000Z\r\n"
        f"DTSTART:20240102T000000Z\r\nSUMMARY:{ICS_EVENT.token}\r\nEND:VEVENT\r\n"
        "BEGIN:VTODO\r\nUID:fixture-todo\r\nDTSTAMP:20240101T000000Z\r\n"
        f"SUMMARY:{ICS_TODO.token}\r\nEND:VTODO\r\nEND:VCALENDAR\r\n"
    ).encode("ascii"))
    (documents / MARKDOWN.filename).write_text(
        f"---\ntags:\n  - markdownmetacoral\n---\n\n# Notes\n\n{MARKDOWN.token}\n",
        encoding="utf-8",
    )
