#pragma once

#include "core/Interfaces.hpp"

#include <fstream>
#include <mutex>
#include <string>

namespace winsidshift {

// Validates paths written by LocalSystem to prevent CWE-59 symlink redirection
// and arbitrary file overwrite via standard-user-writable directories.
class LogPathSecurity {
public:
    // Checks that path is an absolute local drive path (X:\...) without '..' segments.
    static bool IsAbsoluteLocalPath(const std::wstring& path);

    // Checks that path is absolute, neither the file nor its parent directory is a
    // reparse point, and the parent directory is owned by SYSTEM/Administrators with
    // no write ACEs granted to Everyone, Users, or Authenticated Users.
    static bool IsAdminOnlyLogDestination(const std::wstring& filePath);

    // Safely opens/appends a file refusing symlinks (FILE_FLAG_OPEN_REPARSE_POINT check).
    static bool IsReparsePoint(const std::wstring& path);
};

class ConsoleFileLogger final : public ILogger {
public:
    explicit ConsoleFileLogger(const std::wstring& logFilePath = L"", bool echoToConsole = true);
    ~ConsoleFileLogger() override;

    void Log(LogLevel level, const std::wstring& message) override;

private:
    static std::wstring FormatTimestampUtc();
    static const wchar_t* LevelTag(LogLevel level) noexcept;

    std::mutex mutex_;
    bool echoToConsole_ = true;
    std::wofstream file_;
};

} // namespace winsidshift
