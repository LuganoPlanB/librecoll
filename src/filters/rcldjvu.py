#!/usr/bin/env python3
# Copyright (C) 2016 J.F.Dockes
# This program is free software; you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation; either version 2 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program; if not, write to the
# Free Software Foundation, Inc.,
# 51 Franklin Street, Fifth Floor, Boston, MA 02110-1301 USA.

# Recoll DJVU extractor

import os
import sys
import rclexecm
import subprocess
import codecs
from pathlib import Path

from rclbasehandler import RclBaseHandler


_BOMLEN = len(codecs.BOM_UTF8)


class DJVUExtractor(RclBaseHandler):

    def __init__(self, em):
        super(DJVUExtractor, self).__init__(em)
        overlay = Path(__file__).resolve().with_name("djvu-tools") / "bin"
        self.bundled = sys.platform == "win32" and overlay.is_dir()

        def find_tool(name):
            if self.bundled:
                path = overlay / (name + ".exe")
                return str(path) if path.is_file() else None
            return rclexecm.which(name)

        self.djvutxt = find_tool("djvutxt")
        if not self.djvutxt:
            print("RECFILTERROR HELPERNOTFOUND djvutxt")
            sys.exit(1)
        self.djvused = find_tool("djvused")

    def html_text(self, fn):
        self.em.setmimetype("text/html")
        fn = rclexecm.subprocfile(fn)
        limit = min(self.em.budgetbytes, self.em.maxmembersize) if self.bundled else 0
        remaining = limit

        def converter_output(command):
            nonlocal remaining
            if not self.bundled:
                return subprocess.check_output(command)
            try:
                output = rclexecm.bounded_output(command, remaining)
            except subprocess.CalledProcessError as error:
                remaining -= len(error.output or b"")
                raise
            remaining -= len(output)
            return output

        # Extract metadata
        metadata = b""
        if self.djvused:
            try:
                metadata = converter_output(
                    [
                        self.djvused,
                        fn,
                        "-u",
                        "-e",
                        "select;print-meta;select 1;print-meta",
                    ]
                )
            except rclexecm.ExtractionLimit:
                raise
            except (OSError, subprocess.CalledProcessError) as e:
                self.em.rclog(f"djvused failed: {e}")
        fields = (
            b"author",
            b"title",
            b"booktitle",
            b"publisher",
            b"editor",
            b"year",
            b"creationdate",
        )
        metadic = {}
        for f in fields:
            metadic[f] = bytearray()
        if metadata.startswith(codecs.BOM_UTF8):
            metadata = metadata[_BOMLEN:]

        for line in metadata.splitlines():
            ll = line.split(b"\t")
            if len(ll) >= 2:
                nm = ll[0].strip().lower()
                if nm in fields:
                    value = (b" ".join(ll[1:])).strip(b' \t"')
                    metadic[nm].extend(value + b" ")
        # self.em.rclog(f"METADIC: {metadic}")

        # Main text
        txtdata = converter_output([self.djvutxt, fn])

        data = bytearray(b"<html><head>\n")

        def append(*parts):
            if self.bundled and len(data) + sum(map(len, parts)) > limit:
                raise rclexecm.ExtractionLimit("DjVu HTML exceeds expanded-byte limit")
            for part in parts:
                data.extend(part)

        def escaped(value):
            if self.bundled:
                # Count the expansion before allocating escaped text.
                size = len(value) + sum(value.count(char) * extra for char, extra in (
                    (b"&", 4), (b"<", 3), (b">", 3), (b'"', 5),
                ))
                if size > limit - len(data):
                    raise rclexecm.ExtractionLimit("DjVu HTML exceeds expanded-byte limit")
            return rclexecm.htmlescape(value)

        if metadic[b"title"]:
            append(b"<title>", escaped(metadic[b"title"].strip()), b"</title>\n")
        append(b'<meta http-equiv="Content-Type" content="text/html;charset=UTF-8">\n')
        for nm in [nm for nm in fields if nm != b"title"]:
            if metadic[nm]:
                append(b'<meta name="', nm, b'" content="', escaped(metadic[nm].strip()), b'">\n')
        append(b"</head><body><pre>")
        append(escaped(txtdata), b"</pre></body></html>")
        return bytes(data)


# Main program: create protocol handler and extractor and run them
proto = rclexecm.RclExecM()
extract = DJVUExtractor(proto)
rclexecm.main(proto, extract)
