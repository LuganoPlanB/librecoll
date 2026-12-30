/* Copyright (C) 2004-2026 J.F.Dockes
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

#include "appformime.h"

#include <iostream>

#include "rclconfig.h"
#include "conftree.h"
#include "fstreewalk.h"
#include "pathut.h"
#include "smallut.h"
#include "log.h"

#ifdef _WIN32
static const std::string topappsdir;
#else
static const std::string topappsdir("/usr/share/applications");
#endif
static const std::string desktopext("desktop");

static DesktopDb *theDb;

class FstCb : public FsTreeWalkerCB {
public:
    FstCb(DesktopDb::AppMap *appdefs)
        : m_appdefs(appdefs) {}
    virtual FsTreeWalker::Status 
    processone(const std::string &, FsTreeWalker::CbFlag, const struct PathStat&) override;
    DesktopDb::AppMap *m_appdefs;
};

FsTreeWalker::Status FstCb::processone(
    const std::string& fn, FsTreeWalker::CbFlag flg, const struct PathStat&)
{
    if (flg != FsTreeWalker::FtwRegular)
        return FsTreeWalker::FtwOk;

    if (path_suffix(fn) != desktopext) {
        //cerr << fn << " does not end with .desktop" << '\n';
        return FsTreeWalker::FtwOk;
    }

    ConfSimple dt(fn.c_str(), true);
    if (!dt.ok()) {
        //std::cerr << fn << " cant parse" << '\n';
        return FsTreeWalker::FtwOk;
    }
    std::string tp, nm, cmd, mt;
    if (!dt.get("Type", tp, "Desktop Entry")) {
        //std::cerr << fn << " no Type" << '\n';
        return FsTreeWalker::FtwOk;
    }
    if (tp != "Application") {
        //std::cerr << fn << " wrong Type " << tp << '\n';
        return FsTreeWalker::FtwOk;
    }
    if (!dt.get("Exec", cmd, "Desktop Entry")) {
        //std::cerr << fn << " no Exec" << '\n';
        return FsTreeWalker::FtwOk;
    }
    if (!dt.get("Name", nm, "Desktop Entry")) {
        //std::cerr << fn << " no Name" << '\n';
        nm = path_basename(fn, desktopext);
    }
    if (!dt.get("MimeType", mt, "Desktop Entry")) {
        //std::cerr << fn << " no MimeType" << '\n';
        return FsTreeWalker::FtwOk;
    }
    // Breakup mime type list, and push app to mime entries
    std::vector<std::string> mimes;
    stringToTokens(mt, mimes, ";");
    for (const auto& mime: mimes) {
        (*m_appdefs)[mime].emplace_back(nm, cmd);
    }
    return FsTreeWalker::FtwOk;
}

DesktopDb* DesktopDb::getDb(const RclConfig* config)
{
    if (nullptr == theDb) {
        theDb = new DesktopDb(config);
    }
    if (theDb && theDb->m_ok)
        return theDb;
    return nullptr;
}

void DesktopDb::build(const std::string& dir)
{
    // dir will be unset in the case of global apps for Windows.
    if (!dir.empty()) {
        FstCb procapp(&m_appMap);
        FsTreeWalker walker;
        if (walker.walk(dir, procapp) != FsTreeWalker::FtwOk) {
            m_reason = walker.getReason();
            return;
        }
    }
    m_ok = true;
}

DesktopDb::DesktopDb(const RclConfig *config)
    : DesktopDb(config, topappsdir)
{
}

DesktopDb::DesktopDb(const RclConfig *config, const std::string& dir)
{
    m_config = std::make_unique<RclConfig>(*config);
    build(dir);
}

#ifdef _WIN32
#include <windows.h>
#include <shobjidl_core.h>
#include <Objbase.h>

static bool winAppForExt(
    const std::string& ext, std::vector<DesktopDb::AppDef> *apps, std::string *reason)
{
    LOGERR("DesktopDb: winAppForExt: ext [" << ext << "]\n");
    IEnumAssocHandlers* pEnum = nullptr;
    auto wext = utf8towchar(ext);
    HRESULT hr = SHAssocEnumHandlers(wext.get(), ASSOC_FILTER_RECOMMENDED, &pEnum);
    if (FAILED(hr) || !pEnum) {
        LOGERR("winAppForExt: SHAssocEnumHandlers failed for ext [" << ext << "]\n");
        if (reason)
            *reason = std::string("SHAssocEnumHandlers failed for ext [") + ext +"]";
        return false;
    }

    IAssocHandler* pHandler = nullptr;
    ULONG fetched = 0;
    while (SUCCEEDED(pEnum->Next(1, &pHandler, &fetched)) && fetched == 1) {
        PWSTR name = nullptr;
        PWSTR uiName = nullptr;
        pHandler->GetName(&name);
        pHandler->GetUIName(&uiName);
        if (nullptr != name && nullptr != uiName) {
            std::string sname = name ? wchartoutf8(name) : "(none)";
            std::string suiname= uiName ? wchartoutf8(uiName) : "(unknown)";
            apps->emplace_back(suiname, sname);
            LOGDEB0("DesktopDb: winAppForExt: " << suiname << " | Target: " << sname << "\n");
        }
        CoTaskMemFree(name);
        CoTaskMemFree(uiName);
        pHandler->Release();
    }
    pEnum->Release();
    return true;
}
#endif

bool DesktopDb::appForMime(const std::string& mime, std::vector<AppDef> *apps, std::string *reason)
{
#ifdef _WIN32
    if (m_appMap.empty()) {
        // Windows: global apps requested. We did not walk a directory. Use the system API.
        std::string ext = m_config->getSuffixFromMimeType(mime);
        if (ext.empty()) {
            if (reason)
                *reason = std::string("Could not compute extension for ") + mime;
            return false;
        }
        return winAppForExt(ext, apps, reason);
    }
#endif
    auto it = m_appMap.find(mime);
    if (it == m_appMap.end()) {
        if (reason)
            *reason = std::string("No application found for ") + mime;
        return false;
    }
    *apps = it->second;
    return true;
}

// Only use for a local directory. Global apps result will be empty on Windows
bool DesktopDb::allApps(std::vector<AppDef> *apps)
{
    std::set<AppDef> allaps;
    for (const auto& mimeapps : m_appMap) {
        for (const auto& app : mimeapps.second) {
            allaps.insert(app);
        }
    }
    for (const auto& app : allaps) {
        apps->emplace_back(app.name, app.command);
    }
    return true;
}

bool DesktopDb::appByName(const std::string& nm, AppDef& appout)
{
    for (const auto& mimeapps : m_appMap) {
        for (const auto& app : mimeapps.second) {
            if (nm == app.name) {
                appout = app;
                return true;
            }
        }
    }
    return false;
}

const std::string& DesktopDb::getReason()
{
    return m_reason;
}

bool mimeIsImage(const std::string& tp)
{
    return !tp.compare(0, 6, "image/") &&
        tp.compare("image/vnd.djvu") && tp.compare("image/svg+xml");
}
