/* Resource limits shared by the external handlers of one Recoll item. */
#ifndef RECOLL_FILTERBUDGET_H
#define RECOLL_FILTERBUDGET_H

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <stdexcept>

#include "cancelcheck.h"
#include "execmd.h"
#include "pathut.h"
#include "rclconfig.h"

class FilterLimit : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

class FilterBudget {
public:
    void start(RclConfig *config)
    {
        int seconds = 1200, kbytes = 512 * 1024, entries = 10000, depth = 20;
        config->getConfParam("filtermaxseconds", &seconds);
        config->getConfParam("filtermaxexpandedkbs", &kbytes);
        config->getConfParam("filtermaxentries", &entries);
        config->getConfParam("filtermaxdepth", &depth);
        config->getConfParam("membermaxkbs", &m_memberkbs);
        m_deadline = seconds <= 0 ? Clock::time_point::max() :
            Clock::now() + std::chrono::seconds(seconds);
        m_bytes = std::int64_t(std::max(kbytes, 1)) * 1024;
        m_entries = std::max(entries, 1);
        m_depth = std::clamp(depth, 1, 20);
        m_memberkbs = std::max(m_memberkbs, 1);
    }

    void checkTime() const
    {
        CancelCheck::instance().checkCancel();
        if (Clock::now() >= m_deadline)
            throw FilterLimit("item time limit exceeded");
    }

    void consumeBytes(std::int64_t count)
    {
        if (count < 0 || count > m_bytes)
            throw FilterLimit("item expanded-byte limit exceeded");
        m_bytes -= count;
    }

    void consumeEntries(int count)
    {
        if (count < 0 || count > m_entries)
            throw FilterLimit("item entry limit exceeded");
        m_entries -= count;
    }

    void checkDepth(std::size_t depth) const
    {
        if (depth > m_depth)
            throw FilterLimit("item nesting depth limit exceeded");
    }

    std::int64_t bytes() const { return m_bytes; }
    int entries() const { return m_entries; }
    int memberKbytes() const { return m_memberkbs; }

private:
    using Clock = std::chrono::steady_clock;
    Clock::time_point m_deadline{Clock::time_point::max()};
    std::int64_t m_bytes{512 * 1024 * 1024};
    int m_entries{10000};
    std::size_t m_depth{20};
    int m_memberkbs{50000};
};

inline void configureFilterDirectory(ExecCmd& command, const std::string& directory)
{
    command.setWorkDir(directory);
    for (auto name : {"TMPDIR", "TMP", "TEMP"})
        command.putenv(name, directory);
}

// Filters may hand back a regular file created directly in their private
// directory. Do not follow a link, accept a device, or reopen a file elsewhere.
inline bool filterOutputFile(const std::string& directory, const std::string& filename)
{
    namespace fs = std::filesystem;
    if (directory.empty() || filename.find('\0') != std::string::npos)
        return false;
#if defined(__cpp_char8_t)
    auto file = fs::path(std::u8string(filename.begin(), filename.end()));
    auto root = fs::path(std::u8string(directory.begin(), directory.end()));
#else
    auto file = fs::u8path(filename);
    auto root = fs::u8path(directory);
#endif
    if (!file.is_absolute())
        return false;
    std::error_code ec;
    if (!fs::equivalent(root, file.parent_path(), ec) || ec)
        return false;
    if (!path_isfile(filename) || !fs::is_regular_file(fs::symlink_status(file, ec)) || ec)
        return false;
    return fs::hard_link_count(file, ec) == 1 && !ec;
}

#endif
