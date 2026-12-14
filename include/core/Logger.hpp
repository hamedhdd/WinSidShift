#pragma once

#include "core/Interfaces.hpp"

#include <fstream>
#include <mutex>
#include <string>

namespace winsidshift {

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
