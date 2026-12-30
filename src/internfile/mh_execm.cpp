/* Copyright (C) 2005 J.F.Dockes 
 *   This program is free software; you can redistribute it and/or modify
 *   it under the terms of the GNU General Public License as published by
 *   the Free Software Foundation; either version 2 of the License, or
 *   (at your option) any later version.
 *
 *   This program is distributed in the hope that it will be useful,
 *   but WITHOUT ANY WARRANTY; without even the implied warranty of
 *   MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 *   GNU General Public License for more details.
 *
 *   You should have received a copy of the GNU General Public License
 *   along with this program; if not, write to the
 *   Free Software Foundation, Inc.,
 * 51 Franklin Street, Fifth Floor, Boston, MA 02110-1301 USA.
 */
#include "autoconfig.h"

#include <stdio.h>
#include <sys/types.h>
#include <iostream>
#include <sstream>
#include <charconv>

#include "cstr.h"
#include "mh_execm.h"
#include "mh_html.h"
#include "log.h"
#include "cancelcheck.h"
#include "smallut.h"
#include "md5ut.h"
#include "rclconfig.h"
#include "mimetype.h"
#include "idfile.h"
#include "rclutil.h"
#include "idxdiags.h"
#include "filterbudget.h"

using namespace std;

bool MimeHandlerExecMultiple::startCmd()
{
    LOGDEB1("MimeHandlerExecMultiple::startCmd\n");
    if (params.empty()) {
        // Hu ho
        LOGERR("MHExecMultiple::startCmd: empty params\n");
        m_reason = "RECFILTERROR BADCONFIG";
        return false;
    }

    // Command name
    string cmd;
    if (!ExecCmd::which(params.front(), cmd)) {
        IdxDiags::theDiags().record(IdxDiags::MissingHelper, m_fn);
        m_reason = string("RECFILTERROR HELPERNOTFOUND ") + params.front();
        missingHelper = true;
        whatHelper = m_reason;
        return false;
    }
    m_work = std::make_unique<TempDir>();
    if (!m_work->ok()) {
        m_reason = "RECFILTERROR WORKER could not create a private directory";
        return false;
    }
    configureFilterDirectory(m_cmd, m_work->dirname());
    m_membermaxkbs = std::max(1, m_maxkbs);
    m_cmd.putenv("RECOLL_FILTER_MAXMEMBERKB", std::to_string(m_membermaxkbs));

    m_cmd.putenv("RECOLL_CONFDIR", m_config->getConfDir());
    m_cmd.putenv(m_forPreview ? "RECOLL_FILTER_FORPREVIEW=yes" : "RECOLL_FILTER_FORPREVIEW=no");

    m_cmd.setrlimit_as(m_filtermaxmbytes);
    if (m_filterBudget)
        m_cmd.setFileSizeLimit(m_filterBudget->bytes());
    m_cmd.setTimeout(100);
    m_adv.setmaxsecs(m_filtermaxseconds);
    m_adv.setBudget(m_filterBudget);
    // Account for document payloads in readDataElement, not protocol framing.
    m_adv.setmaxkbs(0);
    m_cmd.setAdvise(&m_adv);
    std::string errfile;
    if (!m_config->getConfParam("handlerlogfilename", errfile)) {
        // back compat
        m_config->getConfParam("helperlogfilename", errfile);
    }
    if (!errfile.empty()) {
        m_cmd.setStderr(errfile);
    }

    // Build parameter list: delete cmd name
    vector<string>myparams(params.begin() + 1, params.end());

    if (m_cmd.startExec(cmd, myparams, 1, 1) != 0) {
        m_reason = "RECFILTERROR WORKER could not start external filter";
        return false;
    }
    return true;
}

// Note: data is not used if this is the "document:" field: it goes
// directly to m_metaData[cstr_dj_keycontent] to avoid an extra copy
// 
// Messages are made of data elements. Each element is like:
// name: len\ndata
// An empty line signals the end of the message, so the whole thing
// would look like:
// Name1: Len1\nData1Name2: Len2\nData2\n
bool MimeHandlerExecMultiple::readDataElement(string& name, string &data)
{
    string ibuf;

    // Read name and length
    if (m_cmd.getline(ibuf) <= 0) {
        LOGERR("MHExecMultiple: getline error\n");
        return false;
    }
    
    LOGDEB1("MHEM:rde: line [" << ibuf << "]\n");

    // Empty line (end of message) ?
    if (!ibuf.compare("\n")) {
        LOGDEB1("MHExecMultiple: Got empty line\n");
        name.clear();
        return true;
    }

    // Filters will sometimes abort before entering the real protocol, ie if
    // a module can't be loaded. Check the special filter error first word:
    std::string::size_type pos;
    if ((pos = ibuf.find("RECFILTERROR ")) == 0) {
        m_reason = ibuf;
        if (ibuf.find("HELPERNOTFOUND") != string::npos) {
            IdxDiags::theDiags().record(IdxDiags::MissingHelper, m_fn);
            missingHelper = true;
            whatHelper = ibuf.substr(pos);
        }
        return false;
    }

    // We're expecting something like Name: len\n
    rtrimstring(ibuf, "\r\n");
    vector<string> tokens;
    stringToTokens(ibuf, tokens);
    if (tokens.size() != 2) {
        LOGERR("MHExecMultiple: bad line in filter output: [" << ibuf << "]\n");
        return false;
    }
    vector<string>::iterator it = tokens.begin();
    name = *it++;
    string& slen = *it;
    int len = 0;
    auto parsed = std::from_chars(slen.data(), slen.data() + slen.size(), len);
    if (parsed.ec != std::errc{} || parsed.ptr != slen.data() + slen.size() || len < 0) {
        LOGERR("MHExecMultiple: bad line in filter output: [" << ibuf << "]\n");
        return false;
    }

    // EOF and error framing must still work when the item has used its
    // allowance. Control values have their own small protocol bounds.
    auto tag = name;
    stringtolower(tag);
    if (tag == "eofnext:" || tag == "eofnow:" || tag == "fileerror:" || tag == "subdocerror:") {
        if (len != 0)
            return false;
    } else if (tag == "archiveentries:" || tag == "filtererror:") {
        if (len > (tag == "archiveentries:" ? 10 : 4096))
            return false;
    } else {
        if (len > std::int64_t(m_membermaxkbs) * 1024)
            throw FilterLimit("external filter output exceeds membermaxkbs");
        if (m_filterBudget)
            m_filterBudget->consumeBytes(len);
    }
    
    // Hack: check for 'Document:' and read directly the document data
    // to m_metaData[cstr_dj_keycontent] to avoid an extra copy of the bulky
    // piece
    string *datap = &data;
    if (!stringlowercmp("document:", name)) {
        datap = &m_metaData[cstr_dj_keycontent];
    } else {
        datap = &data;
    }

    // Read element data
    datap->erase();
    if (len > 0 && m_cmd.receive(*datap, len) != len) {
        LOGERR("MHExecMultiple: expected " << len << " data bytes, got " << datap->size()<<"\n");
        return false;
    }

    LOGDEB1("MHExecMe:rdDtElt got: name [" << name << "] len " << len <<
            "value [" << (datap->size() > 100 ? (datap->substr(0, 100) + " ...") : *datap) << "\n");
    return true;
}

bool MimeHandlerExecMultiple::next_document()
{
    try {
        return readDocument();
    } catch (HandlerTimeout) {
        m_cmd.zapChild();
        throw FilterLimit("external filter time limit exceeded");
    } catch (...) {
        m_cmd.zapChild();
        throw;
    }
}

void MimeHandlerExecMultiple::clear_impl()
{
    m_cmd.zapChild();
    m_cmd.setAdvise(nullptr);
    m_work.reset();
    MimeHandlerExec::clear_impl();
}

bool MimeHandlerExecMultiple::readDocument()
{
    LOGDEB("MimeHandlerExecMultiple::next_document(): [" << m_fn << "]\n");
    if (m_havedoc == false)
        return false;

    if (missingHelper) {
        LOGDEB("MHExecMultiple::next_document(): helper known missing\n");
        m_reason = whatHelper;
        return false;
    }

    if (m_cmd.getChildPid() <= 0 && !startCmd()) {
        return false;
    }

    m_metaData.clear();
    
    // Send request to child process. This maybe the first/only
    // request for a given file, or a continuation request. We send an
    // empty file name in the latter case.
    // We also compute the file md5 before starting the extraction:
    // under Windows, we may not be able to do it while the file
    // is opened by the filter.
    ostringstream obuf;
    string file_md5;
    if (m_filefirst) {
        if (!m_forPreview && !m_nomd5) {
            string md5, xmd5, reason;
            if (MD5File(m_fn, md5, &reason)) {
                file_md5 = MD5HexPrint(md5, xmd5);
            } else {
                LOGERR("MimeHandlerExecM: cant compute md5 for [" << m_fn <<"]: " << reason << "\n");
            }
        }
        obuf << "filename: " << m_fn.length() << "\n" << m_fn;
        // m_filefirst is set to true by set_document_file()
        m_filefirst = false;
    } else {
        obuf << "filename: " << 0 << "\n";
    }
    if (!m_ipath.empty()) {
        LOGDEB("next_doc: sending ipath " << m_ipath.length() << " val [" << m_ipath << "]\n");
        obuf << "ipath: " << m_ipath.length() << "\n" << m_ipath;
    }
    if (!m_dfltInputCharset.empty()) {
        obuf << "dflincs: " << m_dfltInputCharset.length() << "\n" << m_dfltInputCharset;
    }
    obuf << "mimetype: " << m_mimeType.length() << "\n" << m_mimeType;
    if (m_filterBudget) {
        auto bytes = std::to_string(m_filterBudget->bytes());
        auto entries = std::to_string(m_filterBudget->entries());
        obuf << "budgetbytes: " << bytes.size() << "\n" << bytes;
        obuf << "budgetentries: " << entries.size() << "\n" << entries;
    }
    obuf << "\n";
    m_adv.reset();
    auto request = obuf.str();
    if (m_cmd.send(request) != int(request.size())) {
        m_cmd.zapChild();
        m_reason = "RECFILTERROR WORKER could not send extraction request";
        return false;
    }

    // Read answer (multiple elements)
    LOGDEB1("MHExecMultiple: reading answer\n");
    bool eofnext_received = false;
    bool eofnow_received = false;
    bool fileerror_received = false;
    bool subdocerror_received = false;
    string ipath;
    string mtype;
    string charset;
    for (int loop=0;;loop++) {
        string name, data;
        if (!readDataElement(name, data)) {
            m_cmd.zapChild();
            if (m_reason.empty())
                m_reason = "RECFILTERROR WORKER invalid or incomplete filter response";
            return false;
        }
        if (name.empty())
            break;
        if (!stringlowercmp("eofnext:", name)) {
            LOGDEB0("MHExecMultiple: got EOFNEXT\n");
            eofnext_received = true;
        } else if (!stringlowercmp("eofnow:", name)) {
            LOGDEB0("MHExecMultiple: got EOFNOW\n");
            eofnow_received = true;
        } else if (!stringlowercmp("fileerror:", name)) {
            LOGDEB0("MHExecMultiple: got FILEERROR\n");
            fileerror_received = true;
        } else if (!stringlowercmp("subdocerror:", name)) {
            LOGDEB0("MHExecMultiple: got SUBDOCERROR\n");
            subdocerror_received = true;
        } else if (!stringlowercmp("ipath:", name)) {
            ipath = data;
            LOGDEB0("MHExecMultiple: got ipath [" << data << "]\n");
        } else if (!stringlowercmp("charset:", name)) {
            charset = data;
            LOGDEB0("MHExecMultiple: got charset [" << data << "]\n");
        } else if (!stringlowercmp("mimetype:", name)) {
            mtype = data;
            LOGDEB0("MHExecMultiple: got mimetype [" << data << "]\n");
        } else if (!stringlowercmp("archiveentries:", name)) {
            int count = 0;
            auto result = std::from_chars(data.data(), data.data() + data.size(), count);
            if (result.ec != std::errc{} || result.ptr != data.data() + data.size() || count < 0)
                throw FilterLimit("invalid archive entry count");
            if (m_filterBudget)
                m_filterBudget->consumeEntries(count);
            m_archiveCounted = true;
        } else if (!stringlowercmp("filtererror:", name)) {
            m_reason = "RECFILTERROR EXTRACT " + data;
        } else {
            string nm = stringtolower((const string&)name);
            trimstring(nm, ":");
            LOGDEB0("MHExecMultiple: got [" << nm << "] -> [" << data << "]\n");
            addmeta(m_metaData, nm, data);
        }
        if (loop == 200) {
            // ?? 
            LOGERR("MHExecMultiple: handler sent more than 200 attributes\n");
            throw FilterLimit("external filter response has too many attributes");
        }
    }
    
    if (eofnow_received || fileerror_received) {
        // No more docs
        m_havedoc = false;
        if (fileerror_received && m_reason.empty())
            m_reason = "RECFILTERROR EXTRACT external filter could not open the item";
        return false;
    }
    if (subdocerror_received) {
        if (m_reason.empty())
            m_reason = "RECFILTERROR EXTRACT external filter could not read the member";
        return false;
    }
    if (!m_archiveCounted && !ipath.empty() && m_filterBudget)
        m_filterBudget->consumeEntries(1);

    // It used to be that eof could be signalled just by an empty document, but
    // this was wrong. Empty documents can be found ie in zip files and should 
    // not be interpreted as eof.
    if (m_metaData[cstr_dj_keycontent].empty()) {
        LOGDEB0("MHExecMultiple: got empty document inside [" << m_fn << "]: [" << ipath << "]\n");
    }

    if (!ipath.empty()) {
        // If this has an ipath, it is an internal doc from a
        // multi-document file. In this case, either the filter
        // supplies the mimetype, or the ipath MUST be a filename-like
        // string which we can use to compute a mime type
        m_metaData[cstr_dj_keyipath] = ipath;
        if (mtype.empty()) {
            LOGDEB0("MHExecMultiple: no mime type from filter, using ipath for a guess\n");
            mtype = mimetype(m_config, ipath, nullptr, m_metaData[cstr_dj_keycontent]);
            if (mtype.empty()) {
                // Note this happens for example for directory zip members We could recognize them
                // by the end /, but wouldn't know what to do with them anyway.
                LOGINFO("MHExecMultiple: cant guess mime type\n");
                mtype = "application/octet-stream";
            }
            // If we identify text/plain from the suffix (as opposed to the handler setting the
            // type), we use text/plain1 instead. As directed in mimeconf, this will cause the text
            // handler to be applied (instead of internfile just ending things there), allowing
            // splitting and default charset conversions.
            if (mtype == "text/plain") {
                mtype = "text/plain1";
            }
        }
        m_metaData[cstr_dj_keymt] = mtype;
        if (!m_forPreview) {
            string md5, xmd5;
            MD5String(m_metaData[cstr_dj_keycontent], md5);
            m_metaData[cstr_dj_keymd5] = MD5HexPrint(md5, xmd5);
        }
    } else {
        // "Self" document.
        m_metaData[cstr_dj_keymt] = mtype.empty() ? cstr_texthtml : mtype;
        m_metaData.erase(cstr_dj_keyipath);
        if (!m_forPreview) {
            m_metaData[cstr_dj_keymd5] = file_md5;
        }
    }

    handle_cs(m_metaData[cstr_dj_keymt], charset);

    if (eofnext_received)
        m_havedoc = false;

    LOGDEB0("MHExecMultiple: returning " << m_metaData[cstr_dj_keycontent].size() <<
            " bytes of content, mtype [" << m_metaData[cstr_dj_keymt] <<
            "] charset [" << m_metaData[cstr_dj_keycharset] << "]\n");
    LOGDEB2("MHExecMultiple: metadata: \n" << metadataAsString());
    return true;
}
