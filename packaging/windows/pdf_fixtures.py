"""Generate original PDF fixtures for runtime replay without third-party modules."""

import base64
from pathlib import Path
import zlib


CONTENT = "pdfbodylantern"
TITLE = "pdfmetacobalt"
ACCENT = "cafélectrique"
XMP = "pdfxmpkingfisher"
OUTLINE = "pdfoutlineperidot"
ATTACHMENT = "pdfattachocelot"
MEMBER = "pdf-member.txt"
PROTECTED = "pdfsecretpetrel"


def stream(data, attributes=b""):
    return b"<< /Length %d %s >>\nstream\n" % (len(data), attributes) + data + b"\nendstream"


def pdf(*objects, info=None):
    data = bytearray(b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n")
    offsets = []
    for i, contents in enumerate(objects, start=1):
        offsets.append(len(data))
        data.extend(b"%d 0 obj\n" % i + contents + b"\nendobj\n")
    crossref = len(data)
    data.extend(b"xref\n0 %d\n0000000000 65535 f \n" % (len(objects) + 1))
    for offset in offsets:
        data.extend(b"%010d 00000 n \n" % offset)
    data.extend(b"trailer\n<< /Size %d /Root 1 0 R" % (len(objects) + 1))
    if info is not None:
        data.extend(b" /Info %d 0 R" % info)
    data.extend(b" >>\nstartxref\n%d\n%%%%EOF\n" % crossref)
    return bytes(data)


PAGES = b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>"
PAGE = b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] /Contents 4 0 R "
FONT = b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>"


def text_pdf(attachment=None):
    xmp = f'''<?xpacket begin="﻿" id="W5M0MpCehiHzreSzNTczkc9d"?>
<x:xmpmeta xmlns:x="adobe:ns:meta/">
  <rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#">
    <rdf:Description rdf:about="" xmlns:dc="http://purl.org/dc/elements/1.1/">
      <dc:description>{XMP}</dc:description>
    </rdf:Description>
  </rdf:RDF>
</x:xmpmeta>
<?xpacket end="w"?>'''.encode()
    return pdf(
        b"<< /Type /Catalog /Pages 2 0 R /Metadata 7 0 R /Outlines 11 0 R "
        b"/Names << /EmbeddedFiles 10 0 R >> >>",
        PAGES, PAGE + b"/Resources << /Font << /F1 5 0 R >> >> >>",
        stream(f"BT /F1 12 Tf 12 100 Td ({CONTENT} {ACCENT}) Tj ET".encode("cp1252")),
        FONT,
        b"<< /Title (%s) /Author (pdfauthorfulmar) >>" % TITLE.encode(),
        stream(xmp, b"/Type /Metadata /Subtype /XML"),
        stream((ATTACHMENT + "\n").encode() if attachment is None else attachment,
               b"/Type /EmbeddedFile /Subtype /text#2Fplain"),
        b"<< /Type /Filespec /F (%s) /EF << /F 8 0 R >> >>" % MEMBER.encode(),
        b"<< /Names [(%s) 9 0 R] >>" % MEMBER.encode(),
        b"<< /Type /Outlines /First 12 0 R /Last 12 0 R /Count 1 >>",
        b"<< /Title (%s) /Parent 11 0 R /Dest [3 0 R /Fit] >>" % OUTLINE.encode(),
        info=6,
    )


def scanned_pdf():
    # A tiny raster image, with no text operators or hidden text layer.
    pixels = bytes((0, 255, 255, 0) * 4)
    return pdf(
        b"<< /Type /Catalog /Pages 2 0 R >>",
        PAGES, PAGE + b"/Resources << /XObject << /Scan 5 0 R >> >> >>",
        stream(b"q 125 0 0 125 25 25 cm /Scan Do Q"),
        stream(zlib.compress(pixels), b"/Type /XObject /Subtype /Image /ColorSpace /DeviceGray "
               b"/BitsPerComponent 8 /Width 4 /Height 4 /Filter /FlateDecode"),
    )


def generate_pdfs(directory):
    files = {
        "café document.pdf": text_pdf(),
        "scanned.pdf": scanned_pdf(),
        "damaged.pdf": b"%PDF-1.7\n1 0 obj\n<< /Type /Catalog\n",
        "protected.pdf": base64.b64decode(Path(__file__).with_name("protected.pdf.b64").read_bytes()),
    }
    for name, contents in files.items():
        (directory / name).write_bytes(contents)
    return files
