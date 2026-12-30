#!/usr/bin/env python3
"""Extract searchable JPEG and PNG tags for the Windows headless bundle."""

from html import escape
import os
import sys
import warnings

import rclexecm
from rclbasehandler import RclBaseHandler

try:
    from PIL import Image, IptcImagePlugin
except ImportError:
    print("RECFILTERROR HELPERNOTFOUND python3:pillow")
    sys.exit(1)

from lxml import etree


EXIF_FIELDS = {
    270: "description", 315: "author", 33432: "copyright",
    40091: "title", 40092: "description", 40093: "author", 40094: "keywords", 40095: "subject",
}
IPTC_FIELDS = {(2, 5): "title", (2, 25): "keywords", (2, 80): "author",
               (2, 105): "title", (2, 120): "description"}
PNG_FIELDS = {
    "title": "title", "author": "author", "description": "description",
    "comment": "description", "copyright": "copyright", "keywords": "keywords", "subject": "subject",
}
XMP_FIELDS = {
    "title": "title", "creator": "author", "description": "description",
    "rights": "copyright", "subject": "keywords",
}
DC = "{http://purl.org/dc/elements/1.1/}"
RDF = "{http://www.w3.org/1999/02/22-rdf-syntax-ns#}"


def image_tags(image):
    fields = {}

    def add(field, text):
        text = text.replace("\0", "").strip()
        if text:
            fields.setdefault(field, {})[text] = None

    for tag, value in image.getexif().items():
        if tag in EXIF_FIELDS:
            if isinstance(value, bytes) and 40091 <= tag <= 40095:
                # Windows XP tags store UTF-16LE in EXIF BYTE fields.
                value = value.decode("utf-16-le", errors="replace")
            if isinstance(value, str):
                add(EXIF_FIELDS[tag], value)

    if image.format == "JPEG":
        iptc = IptcImagePlugin.getiptcinfo(image) or {}
        encoding = "utf-8" if iptc.get((1, 90)) == b"\x1b%G" else "latin-1"
        for key, field in IPTC_FIELDS.items():
            values = iptc.get(key, [])
            for value in values if isinstance(values, list) else [values]:
                if isinstance(value, bytes):
                    add(field, value.decode(encoding, errors="replace"))
        xmp = image.info.get("xmp")
    else:
        for key, value in image.text.items():
            field = PNG_FIELDS.get(key.casefold())
            if field:
                add(field, value)
        xmp = image.text.get("XML:com.adobe.xmp")

    if xmp:
        if isinstance(xmp, str):
            xmp = xmp.encode("utf-8")
        # Safe XML parsing for untrusted metadata. Retain the other tags if
        # the optional XMP packet is unreadable.
        parser = etree.XMLParser(resolve_entities=False, no_network=True)
        try:
            root = etree.fromstring(xmp, parser)
        except etree.XMLSyntaxError:
            return fields
        for tag, field in XMP_FIELDS.items():
            for node in root.iter(DC + tag):
                if node.text:
                    add(field, node.text)
                for item in node.iter(RDF + "li"):
                    if item.text:
                        add(field, item.text)
            for node in root.iter(RDF + "Description"):
                if DC + tag in node.attrib:
                    add(field, node.attrib[DC + tag])
    return fields


class ImageTagExtractor(RclBaseHandler):
    def html_text(self, filename):
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("error", Image.DecompressionBombWarning)
                with Image.open(os.fsdecode(filename), formats=("JPEG", "PNG")) as image:
                    fields = image_tags(image)
        except (OSError, ValueError, SyntaxError, Image.DecompressionBombWarning, Image.DecompressionBombError) as exc:
            self.em.extraction_error(f"image metadata extraction failed: {exc}")
            raise

        self.em.setfield("charset", b"utf-8")
        for field, texts in fields.items():
            self.em.setfield(field, "; ".join(texts).encode("utf-8"))
        body = "\n".join(f"<p>{escape(text)}</p>" for texts in fields.values() for text in texts)
        document = f'<html><head><meta charset="utf-8"></head><body>{body}'.encode("utf-8")
        config = self.em.config()
        config.setKeyDir(os.path.dirname(filename))
        if rclexecm.configparamtrue(config.getConfParam("imgocr")):
            from rclbundleocr import image_text
            try:
                text = image_text(self.em, config, filename)
            except rclexecm.ExtractionLimit as exc:
                self.em.extraction_error(str(exc))
                raise
            if text:
                document += b"<pre>" + rclexecm.htmlescape(text) + b"</pre>"
        return document + b"</body></html>"


if __name__ == "__main__":
    protocol = rclexecm.RclExecM()
    rclexecm.main(protocol, ImageTagExtractor(protocol))
