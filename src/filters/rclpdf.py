#!/usr/bin/env python3
# Copyright (C) 2014-2020 J.F.Dockes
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

# Recoll PDF extractor, with support for attachments
#
# pdftotext sometimes outputs unescaped text inside HTML text sections.
# We try to correct.
#
# If pdftotext produces no text and the configuration allows it, we may try to
# perform OCR.

import os
import sys
import re
import urllib.request
import subprocess
import glob
import traceback
from io import BytesIO

import rclexecm
import rclconfig
from archivextract import ArchiveInventory

_mswindows = sys.platform == "win32"


def poppler_tool(name):
    if _mswindows:
        # The bundled tools share a private DLL directory. Use an explicit
        # path and suffix so a clean profile needs neither PATH nor PATHEXT.
        name = os.path.join(
            os.path.dirname(os.path.abspath(__file__)), "poppler", "Library", "bin", name + ".exe"
        )
    return rclexecm.which(name)

# Test access to the poppler-glib python3 bindings ? This allows
# extracting text from annotations.
# - On Ubuntu, this comes with package gir1.2-poppler-0.18
# - On opensuse the package is named typelib-1_0-Poppler-0_18
# (actual versions may differ of course).
#
# NOTE: we are using the glib introspection bindings for the Poppler C
# API, which is not the same as the Python bindings of the Poppler C++
# API (poppler-cpp). The interface is quite different
# (e.g. attachments are named "embeddedfiles" in the C++ interface.
havepopplerglib = False
try:
    import gi

    gi.require_version("Poppler", "0.18")
    from gi.repository import Poppler

    havepopplerglib = True
except:
    pass




## Special case utility: extract text between <pre> and </pre> from pdftohtml output. This is
## only used if pdfforceocr is set, which really of rare use, which is why we chose the
## suboptimal approach of extracting it from the initial output rather than doing it as part of
## the main processing. This is also not a general routine as it is highly dependant on the
## pdftohtml output format.
def _splithtml(input):
    beforepre = True
    inpre = afterpre = False
    beftxt = pretxt = aftxt = b""
    for line in input.split(b"\n"):
        if line.find(b"<pre>") != -1:
            beftxt += line + b"\n"
            beforepre = False
            inpre = True
            afterpre = False
            continue
        elif line.find(b"</pre>") != -1:
            beforepre = False
            inpre = False
            afterpre = True
        if beforepre:
            beftxt += line + b"\n"
        elif inpre:
            pretxt += line + b"\n"
        else:
            aftxt += line + b"\n"
    return beftxt, pretxt, aftxt
        

class PDFExtractor:
    def __init__(self, em):
        self.currentindex = 0
        self.pdftotext = None
        self.pdftotextversion = 0
        self.pdfinfo = None
        self.pdfinfoversion = 0
        self.pdfdetach = None
        self.em = em
        self.tesseract = None
        self.extrameta = None
        self.re_head = None
        # Base Metadata elements names replacements: Recoll treats "Subject" as a "title" element
        # (based on emails). The PDF "Subject" metadata field is more like an HTML "description".
        # "Producer" is the name of the software package used to convert to PDF (e.g. "Writer")
        # "Creator" is the name of the Software used to create the original format (e.g. "MSWord")
        # There is a lot of confusion in actual docs about these, and in general "creator" is more
        # likely to be understood as a synonym for author (explicitly the case for dc:creator
        # actually). So we replace Producer and Creator with PDF-specific names
        self.metareplace = {
            b"Creator": b"PDFCreator",
            b"Producer": b"PDFProducer",
            b"Subject": b"Description",
        }
        self.config = self.em.config()
        self.confdir = self.config.getConfDir()

        # Avoid picking up a default version on Windows, we want ours
        self.pdftotext = poppler_tool("pdftotext")
        if not self.pdftotext:
            # No need for anything else. openfile() will return an error at once
            return
        self.pdftotextversion = self._popplerutilversion(self.pdftotext)
        # Check if we need to escape portions of text: old versions of pdftotext output raw
        # HTML special characters. Don't know exactly when this changed but it's fixed in 0.26.5
        if self.pdftotextversion >= 2605:
            self.needescape = False
        else:
            self.needescape = True

        # pdfinfo may be used to extract XML metadata and custom PDF properties
        self.pdfinfo = poppler_tool("pdfinfo")
        if self.pdfinfo:
            self.pdfinfoversion = self._popplerutilversion(self.pdfinfo)
            # The user can set a list of meta tags to be extracted from the XMP metadata
            # packet. These are specified as (xmltag,rcltag) pairs
            self.extrameta = self.config.getConfParam("pdfextrameta")
            if self.extrameta:
                self.extrametafix = self.config.getConfParam("pdfextrametafix")
                self._initextrameta()
        # self.em.rclog(f"PDFINFOVERSION {self.pdfinfoversion}")

        # Extracting the outline / bookmarks needs still another poppler command...
        self.dooutline = self.config.getConfParam("pdfoutline")
        if self.dooutline:
            self.pdftohtml = poppler_tool("pdftohtml")
            if not self.pdftohtml:
                self.dooutline = False

        # Pdfdetach is optionally used to extract attachments. This takes a hit on performance
        # even in the absence of any attachments, so it can be disabled in the configuration.
        self.attextractdone = False
        self.attachlist = []
        cf_attach = self.config.getConfParam("pdfattach")
        if cf_attach is None or rclexecm.configparamtrue(cf_attach):
            self.pdfdetach = poppler_tool("pdfdetach")

    def _popplerutilversion(self, tool):
        try:
            output = subprocess.check_output([tool, "-v"], stderr=subprocess.STDOUT)
            l1 = output.split(b"\n")[0]
            v = l1.split()[2]
            M, m, r = v.split(b".")
            version = int(M) * 10000 + int(m) * 100 + int(r)
        except:
            version = 0
        return version

    def _initextrameta(self):
        if not self.pdfinfo:
            return

        # extrameta is like "metanm|rclnm ...", where |rclnm maybe absent (keep
        # original name). Parse into a list of pairs.
        l = self.extrameta.split()
        self.extrameta = []
        for e in l:
            l1 = e.split("|")
            if len(l1) == 1:
                l1.append(l1[0])
            self.extrameta.append(l1)

        # Using lxml because it is better with
        # namespaces. With xml, we'd have to walk the XML tree
        # first, extracting all xmlns attributes and
        # constructing a tree (I tried and did not succeed in
        # doing this actually). lxml does it partially for
        # us. See http://stackoverflow.com/questions/14853243/
        #    parsing-xml-with-namespace-in-python-via-elementtree
        global ET
        # import xml.etree.ElementTree as ET
        try:
            import lxml.etree as ET
        except Exception as err:
            self.em.rclog("Can't import lxml etree: %s" % err)
            self.extrameta = None
            self.pdfinfo = None
            return

        self.re_xmlpacket = re.compile(
            rb"<\?xpacket[ 	]+begin.*\?>" + rb"(.*)" + rb"<\?xpacket[ 	]+end",
            flags=re.DOTALL,
        )
        global EMF
        EMF = None
        if self.extrametafix:
            try:
                import importlib.util

                spec = importlib.util.spec_from_file_location(
                    "pdfextrametafix", self.extrametafix
                )
                EMF = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(EMF)
            except Exception as err:
                self.em.rclog(f"Import extrametafix failed: {err}")
                EMF = None
                pass

    @property
    def output_limit(self):
        return min(self.em.budgetbytes, self.em.maxmembersize)

    # Inventory attachments without letting PDF names control output paths.
    def extractAttach(self):
        if self.attextractdone:
            return True
        self.attextractdone = True

        if not self.pdfdetach:
            # no big deal
            return True
        try:
            listing = rclexecm.bounded_output(
                [self.pdfdetach, "-list", "-enc", "UTF-8", self.filename], self.output_limit,
            ).decode("utf-8").splitlines()
        except subprocess.CalledProcessError:
            # The main text extraction reports protected or unreadable PDFs.
            return True
        count = re.fullmatch(r"(\d+) embedded files?", listing[0]) if listing else None
        if not count or int(count[1]) != len(listing) - 1:
            raise ValueError("invalid PDF attachment listing")
        attachments = {}
        inventory = ArchiveInventory(self.em)
        for index, line in enumerate(listing[1:], 1):
            number, separator, name = line.partition(": ")
            if not separator or number != str(index) or name in attachments:
                raise ValueError("invalid or duplicate PDF attachment name")
            inventory.add(name)
            attachments[name] = index
        self.attachments = attachments
        self.attachlist = sorted(attachments)
        inventory.report()
        return True

    # Extract PDF custom properties into a dict. Only works with newer pdfinfo versions
    def _customfields(self):
        if not self.pdfinfo or self.pdfinfoversion < 211000:
            return {}
        try:
            fields = {}
            output = rclexecm.bounded_output(
                [self.pdfinfo, "-custom", self.filename], self.output_limit, stderr=subprocess.STDOUT,
            ).decode("utf-8")
            for line in output.split("\n"):
                colon = line.find(":")
                if colon > 0:
                    fld = line[:colon].strip()
                    value = line[colon + 1 :].strip()
                    if fld not in (
                        "Author",
                        "CreationDate",
                        "Creator",
                        "ModDate",
                        "Producer",
                        "Subject",
                        "Title",
                    ):
                        fields[fld] = value
            return fields
        except rclexecm.ExtractionLimit:
            raise
        except (OSError, ValueError, subprocess.CalledProcessError):
            return {}

    # pdftotext (used to?) badly escape text inside the header
    # fields. We do it here. This is not an html parser, and depends a
    # lot on the actual format output by pdftotext.
    # We also determine if the doc has actual content, for triggering OCR
    def _fixhtml(self, input):
        # print input
        inheader = False
        inbody = False
        prolog = True
        didcs = False
        output = bytearray()
        isempty = True
        fields = {}
        if self.pdfinfoversion > 211000:
            fields = self._customfields()
        for line in input:
            if inheader:
                if line.find(b"</head>") != -1:
                    inheader = False
                else:
                    if not didcs:
                        output += b'<meta http-equiv="Content-Type" content="text/html;charset=UTF-8">\n'
                        for fld, val in fields.items():
                            output += self._metatag(fld, val) + b"\n"
                        didcs = True
                    m = None
                    if self.needescape:
                        # Look for a title line and escape the data
                        m = re.search(rb"(.*<title>)(.*)(<\/title>.*)", line)
                        if m:
                            line = m.group(1) + rclexecm.htmlescape(m.group(2)) + m.group(3)
                    if not m:
                        # Not a title line. Look for a meta one, possibly replace the name and escape
                        # the data if needed
                        m = re.search(rb'(.*name=")([^"]*)(.*content=")(.*)(".*/>.*)', line)
                        if m:
                            nm = m.group(2)
                            data = m.group(4)
                            if self.needescape:
                                data = rclexecm.htmlescape(data)
                            if nm in self.metareplace:
                                nm = self.metareplace[nm]
                            line = b'<meta name="' + nm + b'" content="' + data + b'"/>'

            elif inbody:
                if line.find(b"</pre>") != -1:
                    inbody = False
                else:
                    s = line[0:1]
                    if s != b"\x0c" and s != b"<":
                        isempty = False
                    # We used to remove end-of-line hyphenation (and join lines), but but it's not
                    # clear that we should do this as pdftotext without the -layout option does it ?
                    # pdftotext -htmlmeta v 22.02.0 2024-02 *still* does not escape the body text !
                    line = rclexecm.htmlescape(line)

            if prolog and line.find(b"<head>") != -1:
                inheader = True
                prolog = False
            elif not inbody and line.find(b"<pre>") != -1:
                inbody = True

            output.extend(line)
            output.extend(b"\n")
        return output, isempty

    def _metatag(self, nm, val):
        return (
            b'<meta name="'
            + rclexecm.makebytes(nm)
            + b'" content="'
            + rclexecm.htmlescape(rclexecm.makebytes(val))
            + b'">'
        )

    # metaheaders is a list of (nm, value) pairs
    def _injectmeta(self, html, metaheaders):
        if self.re_head is None:
            self.re_head = re.compile(rb"<head>", re.IGNORECASE)
        metatxt = b""
        for nm, val in metaheaders:
            metatxt += self._metatag(nm, val) + b"\n"
        if not metatxt:
            return html
        res = self.re_head.sub(b"<head>\n" + metatxt, html)
        # self.em.rclog("Substituted html: [%s]"%res)
        if res:
            return res
        else:
            return html

    def _xmltreetext(self, elt):
        """Extract all text content from subtree"""
        text = ""
        for e in elt.iter():
            if e.text:
                text += e.text + " "
        return text.strip()
        # or: return reduce((lambda t,p : t+p+' '),
        #       [e.text for e in elt.iter() if e.text]).strip()

    def _setextrameta(self, html):
        if not self.pdfinfo:
            return html

        emf = EMF.MetaFixer() if EMF else None

        # Execute pdfinfo and extract the XML packet
        all = rclexecm.bounded_output([self.pdfinfo, "-meta", self.filename], self.output_limit)
        res = self.re_xmlpacket.search(all)
        xml = res.group(1) if res else ""
        # self.em.rclog(f"extrameta: XML: [{xml}]")
        if not xml:
            return html

        metaheaders = []
        # The namespace thing is a drag. Can't do it from the top. See
        # the stackoverflow ref above. Maybe we'd be better off just
        # walking the full tree and building the namespaces dict.
        root = ET.fromstring(xml)
        # self.em.rclog(f"root nsmap: {root.nsmap}")
        namespaces = {"rdf": "http://www.w3.org/1999/02/22-rdf-syntax-ns#"}
        RDFROOTTAG = "{" + namespaces["rdf"] + "}RDF"

        if root.tag == RDFROOTTAG:
            rdf = root
        else:
            rdf = root.find("rdf:RDF", namespaces)
        if rdf is None:
            # self.em.rclog(f"_setextrameta: rdf is none")
            return html
        # self.em.rclog("rdf nsmap: %s"% rdf.nsmap)
        rdfdesclist = rdf.findall("rdf:Description", rdf.nsmap)
        for metanm, rclnm in self.extrameta:
            # self.em.rclog(f"_setextrameta: metanm {metanm} rclnm {rclnm}")
            for rdfdesc in rdfdesclist:
                try:
                    elts = rdfdesc.findall(metanm, rdfdesc.nsmap)
                except:
                    # We get an exception when this rdf:Description does not
                    # define the required namespace.
                    continue

                if elts:
                    for elt in elts:
                        text = None
                        try:
                            # First try to get text from a custom element handler
                            text = emf.metafixelt(metanm, elt)
                        except:
                            pass

                        if text is None:
                            # still nothing here, read the element text
                            text = self._xmltreetext(elt)
                            try:
                                # try to run metafix
                                text = emf.metafix(metanm, text)
                            except:
                                pass

                        if text:
                            # Can't use setfield as it only works for
                            # text/plain output at the moment.
                            # self.em.rclog("Appending: (%s,%s)"%(rclnm,text))
                            metaheaders.append((rclnm, text))
                else:
                    # Some docs define the values as attributes. don't
                    # know if this is valid but anyway...
                    try:
                        prefix, nm = metanm.split(":")
                        fullnm = "{%s}%s" % (rdfdesc.nsmap[prefix], nm)
                    except:
                        fullnm = metanm
                    text = rdfdesc.get(fullnm)
                    if text:
                        try:
                            # try to run metafix
                            text = emf.metafix(metanm, text)
                        except:
                            pass
                        metaheaders.append((rclnm, text))
        if metaheaders:
            # self.em.rclog(f"extrameta: {metaheaders}")
            if emf:
                try:
                    emf.wrapup(metaheaders)
                except:
                    pass
            return self._injectmeta(html, metaheaders)
        else:
            return html

    def _process_annotations(self, html):
        try:
            # Note: can't directly use the path as it's binary and poppler's
            # new_from_file() wants an str. Going directly through pathname2url used to
            # work though, even with non-decodable binary paths, but was broken by Python
            # 3.13 (quote() complaining about a bad/missing encoding). Not sure if it's a
            # bug or a feature. Refer to https://peps.python.org/pep-0383/.
            # The new method does not work with older Python... Aaargh
            if sys.version_info >= (3, 13):
                apath = os.path.abspath(self.filename)
                apath = apath.decode(sys.getfilesystemencoding(), "surrogateescape")
                url = f"file://{urllib.request.pathname2url(apath)}"
                doc = Poppler.Document.new_from_file(url, None)
            else:
                doc = Poppler.Document.new_from_file(
                    "file://%s" % urllib.request.pathname2url(os.path.abspath(self.filename)), None)
                
        except Exception as ex:
            #self.em.rclog(f"Annotations: file open failed: {ex} {traceback.format_exc()}")
            self.em.rclog(f"Annotations: file open failed")
            return html

        n_pages = doc.get_n_pages()
        all_annots = 0

        # output format
        f = "P.: {0}, {1:10}, {2:10}: {3}"

        # Array of annotations indexed by page number. The page number
        # here is the physical one (evince -i), not a page label (evince
        # -p). This may be different for some documents.
        abypage = {}
        for i in range(n_pages):
            page = doc.get_page(i)
            pnum = i + 1
            annot_mappings = page.get_annot_mapping()
            num_annots = len(annot_mappings)
            for annot_mapping in annot_mappings:
                atype = annot_mapping.annot.get_annot_type().value_name
                if atype != "POPPLER_ANNOT_LINK":
                    # Catch because we sometimes get None values
                    try:
                        atext = (
                            f.format(
                                pnum,
                                annot_mapping.annot.get_modified(),
                                annot_mapping.annot.get_annot_type().value_nick,
                                annot_mapping.annot.get_contents(),
                            )
                            + "\n"
                        )
                        if pnum in abypage:
                            abypage[pnum] += atext
                        else:
                            abypage[pnum] = atext
                    except:
                        pass
        # self.em.rclog("Annotations: %s" % abypage)
        pagevec = html.split(b"\f")
        html = b""
        annotsfield = b""
        pagenum = 1
        for page in pagevec:
            html += page
            if pagenum in abypage:
                html += abypage[pagenum].encode("utf-8")
                annotsfield += abypage[pagenum].encode("utf-8") + b" - "
            html += b"\f"
            pagenum += 1
        if annotsfield:
            self.em.setfield("pdfannot", annotsfield)
        return html

    def _process_outline(self):
        import xml.sax

        data = rclexecm.bounded_output(
            [
                self.pdftohtml,
                "-i",
                "-s",
                "-enc",
                "UTF-8",
                "-xml",
                "-stdout",
                self.filename,
            ], self.output_limit
        )

        class OutlineHandler(xml.sax.ContentHandler):
            def __init__(self):
                self.outlinelevel = 0
                self.page = 0
                self.alltext = ""
                self.initem = False

            def startElement(self, name, attrs):
                if name == "outline":
                    self.outlinelevel += 1
                elif name == "item" and self.outlinelevel:
                    self.initem = True
                    if "page" in attrs:
                        self.alltext += f"[P. {attrs['page']}] "

            def endElement(self, name):
                if name == "item" and self.outlinelevel:
                    self.initem = False
                    self.alltext += "\n"
                elif name == "outline":
                    self.outlinelevel -= 1

            def characters(self, content):
                if self.initem:
                    self.alltext += content

        handler = OutlineHandler()
        xml.sax.parseString(data, handler)
        return handler.alltext

    def _selfdoc(self):
        """Extract the text from the pdf doc (as opposed to attachment)"""
        self.em.setmimetype("text/html")

        if self.attextractdone and len(self.attachlist) == 0:
            eof = rclexecm.RclExecM.eofnext
        else:
            eof = rclexecm.RclExecM.noteof

        try:
            data = rclexecm.bounded_output(
                [self.pdftotext, "-htmlmeta", "-enc", "UTF-8", "-eol", "unix", "-q", self.filename, "-"],
                self.output_limit,
            )
        except subprocess.CalledProcessError as error:
            self.em.extraction_error(f"pdftotext failed for {self.filename} status {error.returncode}")
            return (False, "", "", rclexecm.RclExecM.eofnow)
        html, isempty = self._fixhtml(BytesIO(data))

        self.config.setKeyDir(os.path.dirname(self.filename))
        if rclexecm.configparamtrue(self.config.getConfParam("pdfocr")):
            if os.path.isfile(os.path.join(_execdir, "rclbundleocr.py")):
                # The bundle OCRs only pages with no indexed PDF text, even
                # when the profile was migrated with pdfforceocr enabled.
                from rclbundleocr import augment_pdf
                html = augment_pdf(self.em, self.config, self.filename, html, poppler_tool("pdftoppm"))
            elif isempty or rclexecm.configparamtrue(self.config.getConfParam("pdfforceocr")):
                cmd = [sys.executable, os.path.join(_execdir, "rclocr.py"), self.filename, ]
                try:
                    data = rclexecm.bounded_output(cmd, self.output_limit)
                    bef,pre,aft = _splithtml(html)
                    html = bef + pre + rclexecm.htmlescape(data) + aft
                except rclexecm.ExtractionLimit:
                    raise
                except Exception as e:
                    self.em.rclog(f"{cmd} failed: {e}")
                    pass

        if self.extrameta:
            try:
                html = self._setextrameta(html)
            except rclexecm.ExtractionLimit:
                raise
            except Exception as err:
                self.em.rclog(f"Metadata extraction failed: {err} {traceback.format_exc()}")

        if self.dooutline:
            try:
                outlinetext = self._process_outline()
                html = self._injectmeta(html, [("description", outlinetext),])
            except rclexecm.ExtractionLimit:
                raise
            except Exception as err:
                self.em.rclog(f"Outline extraction failed: {err} {traceback.format_exc()}")

        if havepopplerglib:
            try:
                html = self._process_annotations(html)
            except Exception as err:
                self.em.rclog(f"Annotation extraction failed: {err} {traceback.format_exc()}")

        return (True, html, "", eof)

    def extractone(self, ipath):
        # self.em.rclog("extractone: [%s]" % ipath)
        if not self.attextractdone:
            if not self.extractAttach():
                return (False, "", "", rclexecm.RclExecM.eofnow)
        if type(ipath) != type(""):
            ipath = ipath.decode("utf-8")
        if ipath not in self.attachments:
            raise ValueError("unknown PDF attachment")
        docdata = self.attachment_data(self.attachments[ipath])
        if self.currentindex == len(self.attachlist) - 1:
            eof = rclexecm.RclExecM.eofnext
        else:
            eof = rclexecm.RclExecM.noteof
        return (True, docdata, ipath, eof)

    def attachment_data(self, index):
        prefix = [self.pdfdetach, "-save", str(index), "-o"]
        if _mswindows:
            # The pinned bundle's pdfdetach supports binary stdout for -o -.
            return rclexecm.bounded_output([*prefix, "-", self.filename], self.output_limit)
        # Upstream pdfdetach can open an inherited descriptor as its output
        # file. The descriptor refers to a pipe, with no regular-file spool.
        read_fd, write_fd = os.pipe()
        with os.fdopen(read_fd, "rb") as stream:
            command = [*prefix, f"/dev/fd/{write_fd}", self.filename]
            try:
                child = subprocess.Popen(
                    command, pass_fds=(write_fd,), stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                )
            finally:
                os.close(write_fd)
            with child:
                return rclexecm.read_converter_output(child, stream, command, self.output_limit)

    ###### File type handler api, used by rclexecm ---------->
    def openfile(self, params):
        if not self.pdftotext:
            print("RECFILTERROR HELPERNOTFOUND pdftotext")
            sys.exit(1)

        self.filename = rclexecm.subprocfile(params["filename"])

        # self.em.rclog("openfile: [%s]" % self.filename)
        self.currentindex = -1
        self.attextractdone = False
        self.attachments = {}
        self.attachlist = []

        if self.pdfdetach:
            preview = os.environ.get("RECOLL_FILTER_FORPREVIEW", "no")
            if preview != "yes":
                # When indexing, extract attachments at once. This
                # will be needed anyway and it allows generating an
                # eofnext error instead of waiting for actual eof,
                # which avoids a bug in recollindex up to 1.20
                self.extractAttach()
        else:
            self.attextractdone = True
        return True

    def getipath(self, params):
        ipath = params["ipath"]
        ok, data, ipath, eof = self.extractone(ipath)
        return (ok, data, ipath, eof)

    def getnext(self, params):
        # self.em.rclog("getnext: current %d" % self.currentindex)
        if self.currentindex == -1:
            self.currentindex = 0
            return self._selfdoc()
        else:
            self.em.setmimetype("")

            if not self.attextractdone:
                if not self.extractAttach():
                    return (False, "", "", rclexecm.RclExecM.eofnow)

            if self.currentindex >= len(self.attachlist):
                return (False, "", "", rclexecm.RclExecM.eofnow)
            try:
                ok, data, ipath, eof = self.extractone(
                    self.attachlist[self.currentindex]
                )
                self.currentindex += 1

                # self.em.rclog("getnext: returning ok for [%s]" % ipath)
                return (ok, data, ipath, eof)
            except Exception as ex:
                self.em.extraction_error(
                    "getnext: extractone failed for index %d: %s"
                    % (self.currentindex, ex)
                )
                return (False, "", "", rclexecm.RclExecM.eofnow)


# Main program: create protocol handler and extractor and run them
_execdir = os.path.dirname(sys.argv[0])
proto = rclexecm.RclExecM()
extract = PDFExtractor(proto)
rclexecm.main(proto, extract)
