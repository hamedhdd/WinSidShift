#include "core/Logger.hpp"
#include "core/WinHandle.hpp"

#include <windows.h>
#include <aclapi.h>
#include <sddl.h>
#include <cstdio>
#include <filesystem>
#include <iostream>
#include <vector>

namespace winsidshift {

namespace {

bool IsTrustedInstallerSid(PSID sid) {
    PSID tiSid = nullptr;
    if (!::ConvertStringSidToSidW(L"S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464", &tiSid) ||
        tiSid == nullptr) {
        return false;
    }
    UniqueLocalMem<void> guard(tiSid);
    return ::EqualSid(sid, tiSid) != FALSE;
}

bool IsAdminOrSystemSid(PSID sid) {
    if (sid == nullptr || !::IsValidSid(sid)) {
        return false;
    }
    return ::IsWellKnownSid(sid, WinLocalSystemSid) != FALSE ||
           ::IsWellKnownSid(sid, WinBuiltinAdministratorsSid) != FALSE ||
           IsTrustedInstallerSid(sid);
}

bool IsLowPrivGroupSid(PSID sid) {
    if (sid == nullptr || !::IsValidSid(sid)) {
        return false;
    }
    return ::IsWellKnownSid(sid, WinWorldSid) != FALSE ||
           ::IsWellKnownSid(sid, WinBuiltinUsersSid) != FALSE ||
           ::IsWellKnownSid(sid, WinAuthenticatedUserSid) != FALSE ||
           ::IsWellKnownSid(sid, WinInteractiveSid) != FALSE;
}

} // namespace

bool LogPathSecurity::IsAbsoluteLocalPath(const std::wstring& path) {
    if (path.size() < 4) {
        return false;
    }
    const wchar_t drive = path[0];
    const bool validDrive = (drive >= L'A' && drive <= L'Z') || (drive >= L'a' && drive <= L'z');
    if (!validDrive || path[1] != L':' || path[2] != L'\\') {
        return false;
    }
    // Reject UNC/device prefixes or parent-directory traversal segments
    if (path.find(L"..") != std::wstring::npos) {
        return false;
    }
    return true;
}

bool LogPathSecurity::IsReparsePoint(const std::wstring& path) {
    const DWORD attrs = ::GetFileAttributesW(path.c_str());
    if (attrs == INVALID_FILE_ATTRIBUTES) {
        return false; // Does not exist yet
    }
    return (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
}

bool LogPathSecurity::IsAdminOnlyLogDestination(const std::wstring& filePath) {
    if (!IsAbsoluteLocalPath(filePath)) {
        return false;
    }
    if (IsReparsePoint(filePath)) {
        return false;
    }

    namespace fs = std::filesystem;
    const fs::path target(filePath);
    const fs::path parent = target.parent_path();
    if (parent.empty()) {
        return false;
    }

    // Walk every ancestor component to ensure no directory symlink/junction in the chain
    fs::path walk = parent;
    while (!walk.empty() && walk != walk.root_path()) {
        if (IsReparsePoint(walk.wstring())) {
            return false;
        }
        walk = walk.parent_path();
    }

    const DWORD parentAttrs = ::GetFileAttributesW(parent.c_str());
    if (parentAttrs == INVALID_FILE_ATTRIBUTES || (parentAttrs & FILE_ATTRIBUTE_DIRECTORY) == 0) {
        return false;
    }

    PSID ownerSid = nullptr;
    PACL dacl = nullptr;
    PSECURITY_DESCRIPTOR rawSd = nullptr;
    if (::GetNamedSecurityInfoW(parent.c_str(), SE_FILE_OBJECT,
                                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                                &ownerSid, nullptr, &dacl, nullptr, &rawSd) != ERROR_SUCCESS ||
        rawSd == nullptr) {
        return false;
    }
    UniqueLocalMem<void> sdGuard(rawSd);

    if (!IsAdminOrSystemSid(ownerSid)) {
        return false;
    }
    if (dacl == nullptr || !::IsValidAcl(dacl)) {
        return false; // Null DACL grants Everyone full access
    }

    ACL_SIZE_INFORMATION aclInfo{};
    if (!::GetAclInformation(dacl, &aclInfo, sizeof(aclInfo), AclSizeInformation)) {
        return false;
    }

    constexpr ACCESS_MASK kDangerousWriteBits =
        FILE_WRITE_DATA | FILE_APPEND_DATA | FILE_ADD_FILE | FILE_ADD_SUBDIRECTORY |
        WRITE_DAC | WRITE_OWNER | GENERIC_WRITE | GENERIC_ALL;

    for (DWORD i = 0; i < aclInfo.AceCount; ++i) {
        LPVOID rawAce = nullptr;
        if (!::GetAce(dacl, i, &rawAce) || rawAce == nullptr) {
            return false;
        }
        const auto* header = static_cast<const ACE_HEADER*>(rawAce);
        if (header->AceType == ACCESS_ALLOWED_ACE_TYPE) {
            const auto* ace = static_cast<const ACCESS_ALLOWED_ACE*>(rawAce);
            PSID aceSid = reinterpret_cast<PSID>(const_cast<DWORD*>(&ace->SidStart));
            if (IsLowPrivGroupSid(aceSid) && (ace->Mask & kDangerousWriteBits) != 0) {
                return false;
            }
        }
    }

    return true;
}

ConsoleFileLogger::ConsoleFileLogger(const std::wstring& logFilePath, bool echoToConsole)
    : echoToConsole_(echoToConsole) {
    if (!logFilePath.empty() && !LogPathSecurity::IsReparsePoint(logFilePath)) {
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
