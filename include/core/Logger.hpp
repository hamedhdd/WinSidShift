#pragma once

#include "core/Interfaces.hpp"
#include "core/WinHandle.hpp"

#include <mutex>
#include <string>

namespace winsidshift {

// Validates paths written by privileged contexts to prevent CWE-59 symlink redirection
// and parent-directory rename attacks.
class LogPathSecurity {
public:
    // Checks that path is an absolute local drive path (X:\...) without '..' segments.
    static bool IsAbsoluteLocalPath(const std::wstring& path);

    // Checks that:
    //  1. filePath is an absolute local drive path without '..'
    //  2. Neither filePath nor any ancestor directory is a reparse point
    //  3. The direct parent and every non-root ancestor directory are owned by
    //     SYSTEM / Administrators / TrustedInstaller, and grant write/delete/ACL
    //     permissions ONLY to those three trusted principals (strict allowlist,
    //     ignoring INHERIT_ONLY_ACE entries)
    //  4. The volume root grants no delete/rename/ACL rights to untrusted principals.
    static bool IsAdminOnlyLogDestination(const std::wstring& filePath);

    // Returns true if path exists and has FILE_ATTRIBUTE_REPARSE_POINT.
    static bool IsReparsePoint(const std::wstring& path);
};

// Thread-safe console + file logger.
// Opens log files atomically with FILE_FLAG_OPEN_REPARSE_POINT and validates
// FILE_ATTRIBUTE_REPARSE_POINT on the open handle (zero TOCTOU symlink race).
class ConsoleFileLogger final : public ILogger {
public:
    explicit ConsoleFileLogger(const std::wstring& logFilePath = L"", bool echoToConsole = true);
    ~ConsoleFileLogger() override = default;

    bool IsFileOpen() const noexcept { return fileHandle_ != nullptr; }
    void Log(LogLevel level, const std::wstring& message) override;

private:
    static std::wstring FormatTimestampUtc();
    static const wchar_t* LevelTag(LogLevel level) noexcept;

    std::mutex mutex_;
    bool echoToConsole_ = true;
    UniqueHandle fileHandle_;
};

} // namespace winsidshift
