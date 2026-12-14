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

// Strict allowlist of principals allowed to own or modify privileged log directories.
bool IsTrustedPrincipalSid(PSID sid) {
    if (sid == nullptr || !::IsValidSid(sid)) {
        return false;
    }
    return ::IsWellKnownSid(sid, WinLocalSystemSid) != FALSE ||
           ::IsWellKnownSid(sid, WinBuiltinAdministratorsSid) != FALSE ||
           IsTrustedInstallerSid(sid);
}

// Verifies a directory's owner and DACL against the strict principal allowlist.
// When isVolumeRoot is true, only destructive/rename/ACL rights are disallowed (so default
// Windows C:\ with Authenticated Users:(AD) still passes while rename/delete is blocked).
bool IsDirectoryStrictlyTrusted(const std::wstring& dirPath, bool isVolumeRoot) {
    const DWORD attrs = ::GetFileAttributesW(dirPath.c_str());
    if (attrs == INVALID_FILE_ATTRIBUTES || (attrs & FILE_ATTRIBUTE_DIRECTORY) == 0) {
        return false;
    }
    if (!isVolumeRoot && (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
        return false;
    }

    PSID ownerSid = nullptr;
    PACL dacl = nullptr;
    PSECURITY_DESCRIPTOR rawSd = nullptr;
    if (::GetNamedSecurityInfoW(dirPath.c_str(), SE_FILE_OBJECT,
                                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                                &ownerSid, nullptr, &dacl, nullptr, &rawSd) != ERROR_SUCCESS ||
        rawSd == nullptr) {
        return false;
    }
    UniqueLocalMem<void> sdGuard(rawSd);

    if (!IsTrustedPrincipalSid(ownerSid)) {
        return false;
    }
    if (dacl == nullptr || !::IsValidAcl(dacl)) {
        return false; // Null DACL grants Everyone full access
    }

    ACL_SIZE_INFORMATION aclInfo{};
    if (!::GetAclInformation(dacl, &aclInfo, sizeof(aclInfo), AclSizeInformation)) {
        return false;
    }

    constexpr ACCESS_MASK kFullWriteBits =
        FILE_WRITE_DATA | FILE_APPEND_DATA | FILE_ADD_FILE | FILE_ADD_SUBDIRECTORY |
        DELETE | FILE_DELETE_CHILD | WRITE_DAC | WRITE_OWNER | GENERIC_WRITE | GENERIC_ALL;
    constexpr ACCESS_MASK kRootDestructiveBits =
        DELETE | FILE_DELETE_CHILD | WRITE_DAC | WRITE_OWNER | GENERIC_WRITE | GENERIC_ALL;

    const ACCESS_MASK forbiddenMask = isVolumeRoot ? kRootDestructiveBits : kFullWriteBits;

    for (DWORD i = 0; i < aclInfo.AceCount; ++i) {
        LPVOID rawAce = nullptr;
        if (!::GetAce(dacl, i, &rawAce) || rawAce == nullptr) {
            return false;
        }
        const auto* header = static_cast<const ACE_HEADER*>(rawAce);

        // Inherit-only ACEs (e.g., CREATOR OWNER:(OI)(CI)(IO)(F)) do not grant access
        // to the directory object itself.
        if ((header->AceFlags & INHERIT_ONLY_ACE) != 0) {
            continue;
        }

        if (header->AceType == ACCESS_ALLOWED_ACE_TYPE) {
            const auto* ace = static_cast<const ACCESS_ALLOWED_ACE*>(rawAce);
            PSID aceSid = reinterpret_cast<PSID>(const_cast<DWORD*>(&ace->SidStart));
            if ((ace->Mask & forbiddenMask) != 0 && !IsTrustedPrincipalSid(aceSid)) {
                return false;
            }
        }
    }

    return true;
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
    if (path.find(L"..") != std::wstring::npos) {
        return false;
    }
    return true;
}

bool LogPathSecurity::IsReparsePoint(const std::wstring& path) {
    const DWORD attrs = ::GetFileAttributesW(path.c_str());
    if (attrs == INVALID_FILE_ATTRIBUTES) {
        return false;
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

    // Verify the direct parent AND every ancestor directory all the way up to the volume root
    // so no untrusted principal can rename an ancestor and substitute a junction.
    fs::path walk = parent;
    for (;;) {
        const bool isRoot = (walk == walk.root_path());
        if (!IsDirectoryStrictlyTrusted(walk.wstring(), isRoot)) {
            return false;
        }
        if (isRoot) {
            break;
        }
        const fs::path next = walk.parent_path();
        if (next.empty() || next == walk) {
            break;
        }
        walk = next;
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
