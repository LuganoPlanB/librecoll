"""Read package identity and run isolated Recoll CLI queries."""

import base64
import binascii
import os
from pathlib import Path
import re
import struct


MACHINES = {"x86_64": 0x8664, "arm64": 0xAA64}
INDEX = "recollindex.exe"
QUERY = "recollq.exe"


def pe_machine(stream):
    header = stream.read(64)
    if len(header) != 64 or header[:2] != b"MZ":
        raise ValueError("missing DOS header")
    offset = struct.unpack_from("<I", header, 60)[0]
    stream.seek(offset)
    header = stream.read(24)
    if offset < 64 or len(header) != 24 or header[:4] != b"PE\0\0":
        raise ValueError("missing PE/COFF header")
    return struct.unpack_from("<H", header, 4)[0]

def isolated_profile(root, package):
    profile, documents, work = (root / name for name in ("profile", "documents", "work"))
    home, appdata, scratch = (root / name for name in ("home", "appdata", "temp"))
    for directory in (profile, documents, work, home, appdata, scratch):
        directory.mkdir()
    cache = profile / "cache"
    cache.mkdir()
    system_root = Path(os.environ["SystemRoot"])
    env = {
        "SystemRoot": str(system_root), "WINDIR": str(system_root),
        "PATH": os.pathsep.join(map(str, (package, system_root / "System32"))),
        "HOME": str(home), "USERPROFILE": str(home), "APPDATA": str(appdata),
        "LOCALAPPDATA": str(appdata), "TEMP": str(scratch), "TMP": str(scratch),
        "PYTHONDONTWRITEBYTECODE": "1", "PYTHONNOUSERSITE": "1",
    }
    (profile / "recoll.conf").write_text(
        f'topdirs = "{documents.as_posix()}"\n'
        f'cachedir = {cache.as_posix()}\ndbdir = xapiandb\n',
        encoding="utf-8",
    )
    return profile, documents, work, env

def query_hits(stdout):
    lines = stdout.splitlines()
    header = b"Recoll query: "
    if not lines or not lines[0].startswith(header) or not lines[0][len(header):].strip():
        raise ValueError("expected Recoll query header")
    count_text = re.fullmatch(rb"([0-9]+) results", lines[1]) if len(lines) > 1 else None
    if count_text is None:
        raise ValueError("expected exact Recoll result count")
    count = int(count_text[1])

    hits = []
    for line in lines[2:]:
        fields = line.split()
        if len(fields) not in (2, 4):
            raise ValueError("expected named Recoll result fields")
        values = {}
        for name, value in zip(fields[::2], fields[1::2]):
            if name in values or name not in (b"url", b"ipath"):
                raise ValueError("unexpected named Recoll result field")
            try:
                values[name] = base64.b64decode(value, validate=True).decode("utf-8")
            except (binascii.Error, UnicodeError) as exc:
                raise ValueError("invalid result field encoding") from exc
        url = values.get(b"url", "")
        if not url.startswith("file://"):
            raise ValueError("expected a file URL in result")
        hits.append((url[7:].replace("\\", "/").lstrip("/").casefold(), values.get(b"ipath", "")))
    if count != len(hits):
        raise ValueError(f"Recoll reported {count} results but emitted {len(hits)} result rows")
    return count, hits
