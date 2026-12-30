#!/usr/bin/env python3

# Tar-file filter for Recoll
# Thanks to Recoll user Martin Ziegler
# This is a modified version of /usr/share/recoll/filters/rclzip.py
# It works not only for tar-files, but automatically for gzipped and
# bzipped tar-files at well.

import os
import posixpath
import tarfile

import rclexecm
from archivextract import ArchiveExtractor, ArchiveInventory, check_member_size

class TarExtractor(ArchiveExtractor):
    def __init__(self, em: rclexecm.RclExecM) -> None:
        super().__init__(em)
        self.tar = None

    def extractone(self, ipath: str) -> tuple[bool, bytes, bytes, int]:
        docdata = b""
        try:
            info = self.members[ipath]
            check_member_size(info.size, self.em)
            with self.tar.extractfile(info) as f:
                docdata = f.read(info.size)
            if len(docdata) != info.size:
                raise ValueError("truncated TAR member")
            self.em.setfield("filename", posixpath.basename(ipath))
            self.em.setfield("modificationdate", str(info.mtime))
            ok = True
        except Exception as err:
            self.em.extraction_error(f"TAR member extraction failed: {err}")
            ok = False
        iseof = rclexecm.RclExecM.noteof
        if self.currentindex >= self.namelistlen - 1:
            iseof = rclexecm.RclExecM.eofnext
        # We use fsencode, not makebytes, to convert to bytes. The latter would fail if the ipath
        # was actually binary, because it tries to encode to utf-8 but python3 had used fsdecode for
        # converting to str, and the result is not encodable to utf-8 (get: "surrogates
        # not allowed). We use fsdecode in getipath to revert the process.
        return (ok, docdata, os.fsencode(ipath), iseof)

    def closefile(self):
        if self.tar is not None:
            self.tar.close()
            self.tar = None

    def openfile(self, params):
        self.closefile()
        self.currentindex = -1
        filename = params["filename"]
        self.namefilter.setforlocation(filename)
        try:
            self.tar = tarfile.open(name=filename, mode="r:*")
            self.members = {}
            inventory = ArchiveInventory(self.em)
            for entry in self.tar:
                # Check before iterating to the next header, which may seek
                # through all the intervening bytes of a compressed stream.
                inventory.add(entry.name, entry.size)
                if entry.isfile():
                    if entry.name in self.members:
                        raise ValueError("duplicate TAR member path")
                    self.members[entry.name] = entry
            self.names = list(self.members)
            self.namelistlen = len(self.names)
            inventory.report()
            return True
        except (OSError, ValueError, tarfile.TarError) as err:
            self.closefile()
            self.em.extraction_error(f"TAR open failed: {err}")
            return False

    def getipath(self, params):
        return self.extractone(os.fsdecode(params["ipath"]))

    def getname(self, index):
        return self.names[index]
    # getnext from ArchiveExtractor


proto = rclexecm.RclExecM()
extract = TarExtractor(proto)
rclexecm.main(proto, extract)
