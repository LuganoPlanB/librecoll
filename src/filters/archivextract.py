#!/usr/bin/env python3
# Copyright (C) 2014-2024 J.F.Dockes
#   This program is free software; you can redistribute it and/or modify
#   it under the terms of the GNU General Public License as published by
#   the Free Software Foundation; either version 2 of the License, or
#   (at your option) any later version.
#
#   This program is distributed in the hope that it will be useful,
#   but WITHOUT ANY WARRANTY; without even the implied warranty of
#   MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
#   GNU General Public License for more details.
#
#   You should have received a copy of the GNU General Public License
#   along with this program; if not, write to the
#   Free Software Foundation, Inc.,
#   51 Franklin Street, Fifth Floor, Boston, MA 02110-1301 USA.
#

import rclexecm
import rclnamefilter
from pathlib import PureWindowsPath


def safe_member_name(name):
    normalized = name.replace("\\", "/")
    path = PureWindowsPath(normalized)
    if (not normalized or path.anchor or ".." in path.parts or
            any(":" in part or PureWindowsPath(part).is_reserved() for part in path.parts) or
            any(ord(char) < 32 for char in name)):
        raise ValueError(f"unsafe archive member path {name!r}")


def check_member_size(size, limits):
    if size < 0 or size > min(limits.maxmembersize, limits.budgetbytes):
        raise ValueError("archive member exceeds expanded-byte limit")


class ArchiveInventory:
    def __init__(self, em):
        self.em = em
        self.count = 0
        self.bytes = 0

    def add(self, name, size=0):
        safe_member_name(name)
        self.count += 1
        if self.count > self.em.budgetentries:
            raise ValueError("archive entry limit exceeded")
        self.bytes += size
        if size < 0 or self.bytes > self.em.budgetbytes:
            raise ValueError("archive exceeds expanded-byte limit")

    def report(self):
        self.em.setfield("Archiveentries", str(self.count))


class ArchiveExtractor:
    """Common code for archive processors (zip,7z,rar,tar...)"""

    def __init__(self, em):
        self.em = em
        self.currentindex = 0
        self.namefilter = rclnamefilter.NameFilter(em)

    def getipath(self, params):
        # We first try extracting using the binary ipath, then the str obtained by decoding
        # from utf-8. This used to be necessary with python2 zip (see the comments in
        # rclzipfile.py old versions), but it's probably not needed any more and we could use
        # the str directly. Kept anyway because it may be needed for other (non-zip) formats.
        ipath = params["ipath"]
        ok, data, ipath, eof = self.extractone(ipath)
        if ok:
            return (ok, data, ipath, eof)
        try:
            ipath = ipath.decode("utf-8")
            return self.extractone(ipath)
        except Exception as err:
            self.em.rclog("extractone: failed: [%s]" % err)
            return (ok, data, ipath, eof)

    def getnext(self, params):
        # Note: currentindex is normally set to -1 by the implementation openfile() method.
        if self.currentindex == -1:
            # Return "self" doc
            self.currentindex = 0
            self.em.setmimetype("text/plain")
            if self.namelistlen == 0:
                self.closefile()
                eof = rclexecm.RclExecM.eofnext
            else:
                eof = rclexecm.RclExecM.noteof
            return (True, "", "", eof)

        entryname = None
        while self.currentindex < self.namelistlen:
            entryname = self.getname(self.currentindex)
            if self.namefilter.shouldprocess(entryname):
                break
            entryname = None
            self.currentindex += 1

        if entryname is None:
            self.closefile()
            return (False, "", "", rclexecm.RclExecM.eofnow)

        ret = self.extractone(entryname)
        self.currentindex += 1
        if ret[3] != rclexecm.RclExecM.noteof:
            self.closefile()
        return ret
