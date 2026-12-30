#!/usr/bin/env python3

# 7-Zip file filter for Recoll, originally contributed by Martin Ziegler.

from io import BytesIO
from inspect import signature
import posixpath
import sys

import rclexecm
from archivextract import ArchiveExtractor, ArchiveInventory, check_member_size

try:
    from py7zr import FileInfo, Py7zIO, SevenZipFile, WriterFactory
    if "is_file" not in FileInfo.__annotations__ or "max_extract_size" not in signature(SevenZipFile).parameters:
        raise ImportError("py7zr lacks bounded extraction or regular-file metadata")
except ImportError:
    print("RECFILTERROR HELPERNOTFOUND python3:py7zr>=1.1.5")
    sys.exit(1)


class MemberBuffer(BytesIO, Py7zIO):
    def __init__(self, limit):
        super().__init__()
        self.limit = limit

    def write(self, data):
        if self.tell() + len(data) > self.limit:
            raise ValueError(f"7z member exceeds {self.limit} bytes")
        return super().write(data)

    def size(self):
        return self.getbuffer().nbytes

    def close(self):
        # py7zr releases its writer after each member. The caller still needs
        # the data and closes the buffer explicitly after extraction.
        pass


class MemberFactory(WriterFactory):
    def __init__(self, limit):
        self.buffer = MemberBuffer(limit)
        self.created = False

    def create(self, filename):
        if self.created:
            raise ValueError("ambiguous 7z member path")
        self.created = True
        return self.buffer


class SevenZipExtractor(ArchiveExtractor):
    def __init__(self, em):
        super().__init__(em)
        self.archive = None
        self.stream = None

    def closefile(self):
        try:
            if self.archive is not None:
                self.archive.close()
        finally:
            self.archive = None
            if self.stream is not None:
                self.stream.close()
                self.stream = None

    def openfile(self, params):
        self.closefile()
        filename = params["filename"]
        self.currentindex = -1
        self.namefilter.setforlocation(filename)
        try:
            # Opening the stream here also supports byte paths on Unix.
            self.stream = open(filename, "rb")
            self.archive = SevenZipFile(self.stream, max_extract_size=self.em.maxmembersize)
            inventory = ArchiveInventory(self.em)
            files = []
            for entry in self.archive.list():
                inventory.add(entry.filename, entry.uncompressed if entry.is_file else 0)
                if entry.is_file:
                    files.append(entry)
            self.names = [entry.filename for entry in files]
            self.sizes = {entry.filename: entry.uncompressed for entry in files}
            if len(self.names) != len(self.sizes):
                raise ValueError("duplicate 7z member path")
            self.namelistlen = len(self.names)
            inventory.report()
            return True
        except Exception as err:
            self.closefile()
            self.em.extraction_error(f"7z open failed: {err}")
            return False

    def extractone(self, ipath):
        docdata = b""
        ok = False
        limit = min(self.em.maxmembersize, self.em.budgetbytes)
        factory = MemberFactory(limit)
        try:
            size = self.sizes[ipath]
            check_member_size(size, self.em)
            self.archive.max_extract_size = limit
            self.archive.reset()
            self.archive.extract(targets=[ipath], factory=factory)
            if not factory.created or factory.buffer.size() != size:
                raise ValueError("7z member output does not match the archive header")
            docdata = factory.buffer.getvalue()
            self.em.setfield("filename", posixpath.basename(ipath))
            ok = True
        except Exception as err:
            self.em.extraction_error(f"7z member extraction failed: {err}")
        finally:
            BytesIO.close(factory.buffer)

        eof = rclexecm.RclExecM.noteof
        if self.currentindex >= self.namelistlen - 1:
            eof = rclexecm.RclExecM.eofnext
        return (ok, docdata, ipath.encode("utf-8"), eof)

    def getipath(self, params):
        return self.extractone(params["ipath"].decode("utf-8"))

    def getname(self, index):
        return self.names[index]


if __name__ == "__main__":
    proto = rclexecm.RclExecM()
    rclexecm.main(proto, SevenZipExtractor(proto))
