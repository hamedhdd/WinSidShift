#include "core/Logger.hpp"

#include <windows.h>
#include <cstdio>
#include <iostream>

namespace winsidshift {

ConsoleFileLogger::ConsoleFileLogger(const std::wstring& logFilePath, bool echoToConsole)
    : echoToConsole_(echoToConsole) {
    if (!logFilePath.empty()) {
        file_.open(logFilePath, std::ios::out | std::ios::app);
    }
}

ConsoleFileLogger::~ConsoleFileLogger() {
    if (file_.is_open()) {
        file_.flush();
        file_.close();
    }
}

std::wstring ConsoleFileLogger::FormatTimestampUtc() {
    SYSTEMTIME st{};
    ::GetSystemTime(&st);
    wchar_t buf[32]{};
    std::swprintf(buf, sizeof(buf) / sizeof(buf[0]),
                  L"%04u-%02u-%02uT%02u:%02u:%02uZ",
                  st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);
    return std::wstring(buf);
}

const wchar_t* ConsoleFileLogger::LevelTag(LogLevel level) noexcept {
    switch (level) {
        case LogLevel::Debug: return L"DEBUG";
        case LogLevel::Info:  return L"INFO ";
        case LogLevel::Warn:  return L"WARN ";
        case LogLevel::Error: return L"ERROR";
    }
    return L"INFO ";
}

void ConsoleFileLogger::Log(LogLevel level, const std::wstring& message) {
    std::lock_guard<std::mutex> lock(mutex_);
    const std::wstring line = L"[" + FormatTimestampUtc() + L"] [" + LevelTag(level) + L"] " + message;

    if (echoToConsole_) {
        if (level == LogLevel::Error) {
            std::wcerr << line << L"\n";
        } else {
            std::wcout << line << L"\n";
        }
    }
    if (file_.is_open()) {
        file_ << line << L"\n";
        file_.flush();
    }
}

} // namespace winsidshift
