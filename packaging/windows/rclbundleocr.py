#!/usr/bin/env python3
"""OCR image streams and textless PDF pages through the optional bundle pack."""

import hashlib
from contextlib import suppress
import os
from pathlib import Path
import subprocess
import tempfile

import rclexecm


PACK = Path(__file__).resolve().with_name("ocr-tools")
LANGUAGES = {"eng", "ita", "fra", "deu"}
RASTER_SIZE = 2600
CACHE_VERSION = b"bundle-ocr/1"


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").digest()


class OCR:
    def __init__(self, em, config, filename, rasterizer=None):
        language = config.getConfParam("tesseractlang") or "eng"
        self.em = em
        self.program = PACK / "bin/tesseract.exe"
        self.tessdata = PACK / "tessdata"
        self.filename = Path(os.fsdecode(filename))
        self.rasterizer = rasterizer
        self.remaining = em.budgetbytes
        self.members = em.budgetentries
        profile = Path(config.getConfDir()).resolve()
        self.cache = profile / "bundle-ocr-cache"
        self.can_cache = self.cache.resolve() == self.cache
        if not self.program.is_file():
            raise FileNotFoundError(f"OCR pack missing {self.program}")
        model_digests = []
        for code in language.split("+"):
            if code not in LANGUAGES:
                raise ValueError(f"OCR language {code!r} is unavailable; choose eng, ita, fra or deu")
            model = self.tessdata / f"{code}.traineddata"
            if not model.is_file():
                raise FileNotFoundError(f"OCR language {code} missing {model}")
            model_digests.append(digest(model))
        self.command = [str(self.program), "stdin", "stdout", "--tessdata-dir", str(self.tessdata), "-l", language]
        self.initial_stat = self.file_state()
        engine = PACK / "ocr-inputs.json"
        raster_digest = digest(Path(rasterizer)) if rasterizer else b""
        self.key = hashlib.sha256(b"\0".join((
            CACHE_VERSION, digest(self.filename), digest(self.program), digest(engine), raster_digest,
            str(RASTER_SIZE).encode("ascii"), language.encode("ascii"), *model_digests,
        )))

    def file_state(self):
        info = self.filename.stat()
        return info.st_size, info.st_mtime_ns, info.st_ctime_ns

    def read_cache(self, entry, limit):
        if self.can_cache and not entry.is_symlink():
            try:
                with entry.open("rb") as stream:
                    text = stream.read(limit + 1)
            except OSError:
                return None
            if self.file_state() != self.initial_stat:
                return None
            if len(text) > limit:
                raise rclexecm.ExtractionLimit("cached OCR output exceeds expanded-byte limit")
            self.em.rclog("OCR cache hit", level=2)
            return text
        return None

    def store_cache(self, entry, text):
        if not self.can_cache or self.file_state() != self.initial_stat:
            return
        pending = None
        try:
            self.cache.mkdir(mode=0o700, exist_ok=True)
            with tempfile.NamedTemporaryFile(dir=self.cache, prefix=".ocr-", delete=False) as stream:
                pending = Path(stream.name)
                stream.write(text)
            pending.replace(entry)
        except OSError as exc:
            self.em.rclog(f"OCR cache write failed: {exc}")
        finally:
            if pending is not None:
                with suppress(OSError):
                    pending.unlink(missing_ok=True)

    def recognize(self, page=None):
        if self.members <= 0:
            raise rclexecm.ExtractionLimit("OCR exceeds page-entry limit")
        self.members -= 1
        key = self.key.copy()
        key.update(str(page).encode("ascii"))
        entry = self.cache / key.hexdigest()
        limit = min(self.remaining, self.em.maxmembersize)
        text = self.read_cache(entry, limit)
        if text is None:
            if page is None:
                source = self.filename.open("rb")
            else:
                # Render one bounded grayscale page to stdout. Never let Poppler
                # construct page paths or write a complete PDF's raster output.
                data = rclexecm.bounded_output([
                    self.rasterizer, "-f", str(page), "-l", str(page), "-singlefile", "-gray",
                    "-scale-to", str(RASTER_SIZE), str(self.filename),
                ], self.remaining)
                self.remaining -= len(data)
                limit = min(self.remaining, self.em.maxmembersize)
                source = tempfile.TemporaryFile()
                try:
                    source.write(data)
                    source.seek(0)
                except BaseException:
                    source.close()
                    raise
            with source, subprocess.Popen(
                self.command, stdin=source, stdout=subprocess.PIPE,
                env={**os.environ, "OMP_THREAD_LIMIT": "1"},
            ) as process:
                text = rclexecm.read_converter_output(process, process.stdout, self.command, limit)
            text = text.replace(b"\f", b"").strip()
            self.store_cache(entry, text)
        self.remaining -= len(text)
        return text


def image_text(em, config, filename):
    try:
        return OCR(em, config, filename).recognize()
    except rclexecm.ExtractionLimit:
        raise
    except (OSError, ValueError, subprocess.CalledProcessError) as exc:
        em.rclog(f"Image OCR unavailable: {exc}")
        return b""


def augment_pdf(em, config, filename, html, rasterizer):
    head, start, tail = html.partition(b"<pre>")
    body, stop, foot = tail.partition(b"</pre>")
    if not start or not stop:
        return html
    pages = body.split(b"\f")
    # Poppler emits a form feed at the end of each page, plus whitespace before
    # </pre>. The final split element is not a page.
    page_count = len(pages) - 1
    if not any(not page.strip() for page in pages[:page_count]):
        return html
    try:
        if not rasterizer:
            raise FileNotFoundError("bundled Poppler pdftoppm is missing")
        worker = OCR(em, config, filename, rasterizer)
        worker.remaining -= len(html)
        if worker.remaining < 0:
            raise rclexecm.ExtractionLimit("PDF content exceeds expanded-byte limit")
        length = len(html)
        for index in range(page_count):
            page = pages[index]
            if not page.strip():
                text = worker.recognize(index + 1)
                if text:
                    text = rclexecm.htmlescape(text) + b"\n"
                    length += len(text)
                    if length > min(em.maxmembersize, em.budgetbytes):
                        raise rclexecm.ExtractionLimit("PDF OCR output exceeds expanded-byte limit")
                    pages[index] = page + text
        return head + start + b"\f".join(pages) + stop + foot
    except rclexecm.ExtractionLimit:
        raise
    except (OSError, ValueError, subprocess.CalledProcessError) as exc:
        em.rclog(f"PDF OCR unavailable: {exc}")
        return html
