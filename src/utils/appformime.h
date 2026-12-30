/* Copyright (C) 2014-2026 J.F.Dockes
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
#ifndef _APPFORMIME_H_INCLUDED_
#define _APPFORMIME_H_INCLUDED_

#include <string>
#include <map>
#include <vector>
#include <memory>

class RclConfig;

/**
 * Linux: Rather strangely, I could not find a reasonably simple piece of
 * code which would parse /usr/share/applications to return a list of
 * apps for a given mime type. So here goes. Note that the implementation
 * is very primitive for now (no use of cache file, no updating once built).
 * Also, this is not thread-safe, but could be made so quite easily.
 *
 * Windows: on Windows, this uses SHAssocEnumHandlers() for the system-wide apps, and as on Linux
 * for local scripts.
 */
class DesktopDb {
public:

    // Storage for an application name and command.
    class AppDef {
    public:
        AppDef(const std::string& nm, const std::string& cmd)
            : name(nm), command(cmd) {}
        AppDef() {}
        bool operator<(const AppDef& other) const {
            return this->name < other.name;
        }
        std::string name;
        std::string command;
    };

    /** Build/Get the singleton db for the default app store. We make a copy of the config. */
    static DesktopDb* getDb(const RclConfig *config);

    /** Constructor for a db based on a non-standard location (the user-defined scripts). 
     * We make a copy of the config. */
    DesktopDb(const RclConfig *config, const std::string& dir);

    DesktopDb(const DesktopDb &) = delete;
    DesktopDb& operator=(const DesktopDb &) = delete;

    /** In case of build error: what happened ? */
    const std::string& getReason();
    
    /**
     * Get a list of applications able to process a given MIME type.
     * @param mime MIME type we want the apps for
     * @param[output] apps appropriate applications 
     * @param[output] reason if we fail, an explanation ?
     * @return true for no error (apps may still be empty). false for a real error.
     */
    bool appForMime(const std::string& mime, std::vector<AppDef> *apps, 
                    std::string *reason = nullptr);

    /**
     * Get all applications defs. Only used for a scripts directory. This is not enforced, but 
     * else the result will be empty on Windows and hold all the applications on Linux.
     * @param[output] apps applications 
     * @return true 
     */
    bool allApps(std::vector<AppDef> *apps);

    /** Get the application entry for the given name.
     * This is used when procesing a click on a "run script" link. For
     * a menu selection, we have the command in the action data.
     */
    bool appByName(const std::string& nm, AppDef& app);

    typedef std::map<std::string, std::vector<DesktopDb::AppDef> > AppMap;

private:
    /** This is used by getDb() and builds a db for the standard location */
    DesktopDb(const RclConfig *config);
    void build(const std::string& dir);

    AppMap m_appMap;
    std::unique_ptr<RclConfig> m_config;
    std::string m_reason;
    bool m_ok{false};
};


/** Helper function: is MIME type a simple image ? */
bool mimeIsImage(const std::string& tp);

#endif /* _APPFORMIME_H_INCLUDED_ */
