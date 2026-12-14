#include "engine/RegistrySidMutator.hpp"
#include "engine/SecurityDescriptorRewriter.hpp"
#include "core/WinHandle.hpp"

#include <algorithm>
#include <cwctype>
#include <set>
#include <vector>

namespace winsidshift {

namespace {

bool EqualsIgnoreCase(const std::wstring& a, const std::wstring& b) {
    if (a.size() != b.size()) {
        return false;
    }
    for (std::size_t i = 0; i < a.size(); ++i) {
        if (std::towlower(a[i]) != std::towlower(b[i])) {
            return false;
        }
    }
    return true;
}

bool StartsWithIgnoreCase(const std::wstring& str, const std::wstring& prefix) {
    if (str.size() < prefix.size()) {
        return false;
    }
    for (std::size_t i = 0; i < prefix.size(); ++i) {
        if (std::towlower(str[i]) != std::towlower(prefix[i])) {
            return false;
        }
    }
    return true;
}

// RAII guard ensuring RegUnLoadKeyW is always called and its return code can be checked/logged.
class ScopedMountedHive {
public:
    ScopedMountedHive(HKEY root, std::wstring mountName)
        : root_(root), mountName_(std::move(mountName)) {}

    bool Mount(const std::wstring& hiveFilePath, LONG& errOut) {
        errOut = ::RegLoadKeyW(root_, mountName_.c_str(), hiveFilePath.c_str());
        mounted_ = (errOut == ERROR_SUCCESS);
        return mounted_;
    }

    LONG Unload() {
        if (!mounted_) {
            return ERROR_SUCCESS;
        }
        const LONG st = ::RegUnLoadKeyW(root_, mountName_.c_str());
        if (st == ERROR_SUCCESS) {
            mounted_ = false;
        }
        return st;
    }

    ~ScopedMountedHive() {
        if (mounted_) {
            ::RegUnLoadKeyW(root_, mountName_.c_str());
            mounted_ = false;
        }
    }

    ScopedMountedHive(const ScopedMountedHive&) = delete;
    ScopedMountedHive& operator=(const ScopedMountedHive&) = delete;

private:
    HKEY root_;
    std::wstring mountName_;
    bool mounted_ = false;
};

// Checks whether a child subkey is a registry symbolic link (REG_LINK / SymbolicLinkValue).
bool IsRegistrySymbolicLink(HKEY parent, const std::wstring& childName) {
    HKEY rawLink = nullptr;
    if (::RegOpenKeyExW(parent, childName.c_str(), REG_OPTION_OPEN_LINK,
                        KEY_QUERY_VALUE | KEY_WOW64_64KEY, &rawLink) != ERROR_SUCCESS) {
        return false;
    }
    UniqueRegKey guard(rawLink);
    DWORD type = 0;
    DWORD size = 0;
    const LONG st = ::RegQueryValueExW(guard.get(), L"SymbolicLinkValue", nullptr, &type, nullptr, &size);
    return (st == ERROR_SUCCESS || st == ERROR_MORE_DATA) && type == REG_LINK;
}

// Opens an existing subkey using RegOpenKeyExW ONLY (never RegCreateKeyExW, so dry-run is
// strictly read-only and missing keys are never created). Falls back to REG_OPTION_BACKUP_RESTORE
// for TrustedInstaller / SYSTEM-protected keys when SeBackupPrivilege/SeRestorePrivilege is held.
HKEY OpenSubKeyWithBackupFallback(HKEY parent, const std::wstring& childName, bool dryRun, bool& hasSaclAccessOut) {
    hasSaclAccessOut = false;
    HKEY raw = nullptr;

    if (dryRun) {
        if (::RegOpenKeyExW(parent, childName.c_str(), 0,
                            KEY_READ | READ_CONTROL | ACCESS_SYSTEM_SECURITY | KEY_WOW64_64KEY, &raw) == ERROR_SUCCESS) {
            hasSaclAccessOut = true;
            return raw;
        }
        if (::RegOpenKeyExW(parent, childName.c_str(), 0,
                            KEY_READ | READ_CONTROL | KEY_WOW64_64KEY, &raw) == ERROR_SUCCESS) {
            return raw;
        }
        // Strictly read-only backup-semantics open (RegOpenKeyExW never creates keys)
        if (::RegOpenKeyExW(parent, childName.c_str(), REG_OPTION_BACKUP_RESTORE,
                            KEY_READ | READ_CONTROL | ACCESS_SYSTEM_SECURITY | KEY_WOW64_64KEY, &raw) == ERROR_SUCCESS) {
            hasSaclAccessOut = true;
            return raw;
        }
        if (::RegOpenKeyExW(parent, childName.c_str(), REG_OPTION_BACKUP_RESTORE,
                            KEY_READ | READ_CONTROL | KEY_WOW64_64KEY, &raw) == ERROR_SUCCESS) {
            return raw;
        }
        return nullptr;
    }

    const REGSAM fullWithSacl =
        KEY_READ | KEY_WRITE | READ_CONTROL | WRITE_DAC | WRITE_OWNER | ACCESS_SYSTEM_SECURITY | KEY_WOW64_64KEY;
    const REGSAM fullNoSacl =
        KEY_READ | KEY_WRITE | READ_CONTROL | WRITE_DAC | WRITE_OWNER | KEY_WOW64_64KEY;

    if (::RegOpenKeyExW(parent, childName.c_str(), 0, fullWithSacl, &raw) == ERROR_SUCCESS) {
        hasSaclAccessOut = true;
        return raw;
    }
    if (::RegOpenKeyExW(parent, childName.c_str(), 0, fullNoSacl, &raw) == ERROR_SUCCESS) {
        return raw;
    }
    // TrustedInstaller / protected key fallback via RegOpenKeyExW + REG_OPTION_BACKUP_RESTORE
    if (::RegOpenKeyExW(parent, childName.c_str(), REG_OPTION_BACKUP_RESTORE, fullWithSacl, &raw) == ERROR_SUCCESS) {
        hasSaclAccessOut = true;
        return raw;
    }
    if (::RegOpenKeyExW(parent, childName.c_str(), REG_OPTION_BACKUP_RESTORE, fullNoSacl, &raw) == ERROR_SUCCESS) {
        return raw;
    }
    if (::RegOpenKeyExW(parent, childName.c_str(), 0,
                        KEY_READ | KEY_WRITE | READ_CONTROL | KEY_WOW64_64KEY, &raw) == ERROR_SUCCESS) {
        return raw;
    }
    if (::RegOpenKeyExW(parent, childName.c_str(), 0,
                        KEY_READ | READ_CONTROL | KEY_WOW64_64KEY, &raw) == ERROR_SUCCESS) {
        return raw;
    }
    return nullptr;
}

void RewriteKeySecurity(HKEY key, const std::wstring& displayPath, bool hasSaclAccess, MutationContext& ctx) {
    SECURITY_INFORMATION secInfo =
        OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;
    if (hasSaclAccess) {
        secInfo |= SACL_SECURITY_INFORMATION;
    }

    DWORD sdSize = 0;
    LONG st = ::RegGetKeySecurity(key, secInfo, nullptr, &sdSize);
    if (st != ERROR_INSUFFICIENT_BUFFER || sdSize == 0) {
        if (hasSaclAccess) {
            secInfo &= ~SACL_SECURITY_INFORMATION;
            sdSize = 0;
            st = ::RegGetKeySecurity(key, secInfo, nullptr, &sdSize);
        }
        if (st != ERROR_INSUFFICIENT_BUFFER || sdSize == 0) {
            return;
        }
    }

    std::vector<std::uint8_t> sdBuf(sdSize);
    st = ::RegGetKeySecurity(key, secInfo, sdBuf.data(), &sdSize);
    if (st != ERROR_SUCCESS) {
        return;
    }

    auto rewritten = SecurityDescriptorRewriter::Rewrite(
        sdBuf.data(), ctx.oldMachineSid, ctx.newMachineSid);
    if (!rewritten.ok || !rewritten.modified) {
        return;
    }

    if (!ctx.config.dryRun) {
        st = ::RegSetKeySecurity(key, rewritten.changedInfo, rewritten.selfRelativeSd.data());
        if (st != ERROR_SUCCESS) {
            ctx.logger.Error(L"RegSetKeySecurity failed (error " + std::to_wstring(st) + L"): " + displayPath);
            ++ctx.stats.errorsEncountered;
            return;
        }
    }
    ++ctx.stats.registryAclsUpdated;
}

struct RegValueSnapshot {
    std::wstring name;
    DWORD type = 0;
    std::vector<std::uint8_t> data;
};

void RewriteKeyValues(HKEY key, const std::wstring& displayPath, MutationContext& ctx) {
    DWORD valueCount = 0;
    DWORD maxValueNameLen = 0;
    DWORD maxValueDataLen = 0;
    if (::RegQueryInfoKeyW(key, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr,
                           &valueCount, &maxValueNameLen, &maxValueDataLen, nullptr, nullptr) != ERROR_SUCCESS) {
        return;
    }
    if (valueCount == 0) {
        return;
    }

    std::vector<RegValueSnapshot> values;
    values.reserve(valueCount);
    std::vector<wchar_t> nameBuf(static_cast<std::size_t>(maxValueNameLen) + 2, L'\0');
    std::vector<std::uint8_t> dataBuf(static_cast<std::size_t>(maxValueDataLen) + 4, 0);

    for (DWORD i = 0; i < valueCount; ++i) {
        DWORD nameLen = static_cast<DWORD>(nameBuf.size());
        DWORD dataLen = static_cast<DWORD>(dataBuf.size());
        DWORD type = 0;

        const LONG st = ::RegEnumValueW(key, i, nameBuf.data(), &nameLen, nullptr, &type, dataBuf.data(), &dataLen);
        if (st != ERROR_SUCCESS) {
            continue;
        }
        if (type != REG_BINARY && type != REG_NONE &&
            type != REG_SZ && type != REG_EXPAND_SZ && type != REG_MULTI_SZ) {
            continue;
        }

        RegValueSnapshot snap;
        snap.name.assign(nameBuf.data(), nameLen);
        snap.type = type;
        snap.data.assign(dataBuf.begin(), dataBuf.begin() + dataLen);
        values.push_back(std::move(snap));
    }

    for (auto& snap : values) {
        if (snap.type == REG_BINARY || snap.type == REG_NONE) {
            const std::size_t hits = Sid::ReplaceBinaryOccurrences(
                snap.data, ctx.oldMachineSid, ctx.newMachineSid, ctx.config.dryRun);
            if (hits > 0) {
                if (!ctx.config.dryRun) {
                    const LONG st = ::RegSetValueExW(key, snap.name.c_str(), 0, snap.type,
                                                     snap.data.data(), static_cast<DWORD>(snap.data.size()));
                    if (st != ERROR_SUCCESS) {
                        ctx.logger.Error(L"RegSetValueExW failed (error " + std::to_wstring(st) + L"): " +
                                         displayPath + L"\\" + snap.name);
                        ++ctx.stats.errorsEncountered;
                        continue;
                    }
                }
                ++ctx.stats.registryValuesUpdated;
            }
        } else if (snap.type == REG_SZ || snap.type == REG_EXPAND_SZ) {
            if (snap.data.size() < sizeof(wchar_t)) {
                continue;
            }
            const std::size_t wcharCount = snap.data.size() / sizeof(wchar_t);
            std::wstring text(reinterpret_cast<const wchar_t*>(snap.data.data()), wcharCount);
            while (!text.empty() && text.back() == L'\0') {
                text.pop_back();
            }
            const std::size_t hits = Sid::ReplaceStringOccurrences(
                text, ctx.oldMachineSid, ctx.newMachineSid, ctx.config.dryRun);
            if (hits > 0) {
                if (!ctx.config.dryRun) {
                    const DWORD newBytes = static_cast<DWORD>((text.size() + 1) * sizeof(wchar_t));
                    const LONG st = ::RegSetValueExW(key, snap.name.c_str(), 0, snap.type,
                                                     reinterpret_cast<const BYTE*>(text.c_str()), newBytes);
                    if (st != ERROR_SUCCESS) {
                        ctx.logger.Error(L"RegSetValueExW failed (error " + std::to_wstring(st) + L"): " +
                                         displayPath + L"\\" + snap.name);
                        ++ctx.stats.errorsEncountered;
                        continue;
                    }
                }
                ++ctx.stats.registryValuesUpdated;
            }
        } else if (snap.type == REG_MULTI_SZ) {
            if (snap.data.size() < sizeof(wchar_t)) {
                continue;
            }
            const std::size_t wcharCount = snap.data.size() / sizeof(wchar_t);
            const auto* rawW = reinterpret_cast<const wchar_t*>(snap.data.data());
            std::wstring rebuilt;
            rebuilt.reserve(wcharCount + 16);
            std::size_t totalHits = 0;

            std::size_t idx = 0;
            while (idx < wcharCount) {
                if (rawW[idx] == L'\0') {
                    break;
                }
                std::size_t end = idx;
                while (end < wcharCount && rawW[end] != L'\0') {
                    ++end;
                }
                std::wstring item(rawW + idx, end - idx);
                totalHits += Sid::ReplaceStringOccurrences(
                    item, ctx.oldMachineSid, ctx.newMachineSid, ctx.config.dryRun);
                rebuilt += item;
                rebuilt.push_back(L'\0');
                idx = end + 1;
            }
            rebuilt.push_back(L'\0');

            if (totalHits > 0) {
                if (!ctx.config.dryRun) {
                    const DWORD newBytes = static_cast<DWORD>(rebuilt.size() * sizeof(wchar_t));
                    const LONG st = ::RegSetValueExW(key, snap.name.c_str(), 0, snap.type,
                                                     reinterpret_cast<const BYTE*>(rebuilt.c_str()), newBytes);
                    if (st != ERROR_SUCCESS) {
                        ctx.logger.Error(L"RegSetValueExW(MULTI_SZ) failed (error " + std::to_wstring(st) + L"): " +
                                         displayPath + L"\\" + snap.name);
                        ++ctx.stats.errorsEncountered;
                        continue;
                    }
                }
                ++ctx.stats.registryValuesUpdated;
            }
        }
    }
}

struct UserProfileEntry {
    std::wstring sidString;
    std::wstring profileDir;
};

std::vector<UserProfileEntry> CollectMachineUserProfiles(const Sid& oldMachineSid) {
    std::vector<UserProfileEntry> profiles;
    HKEY rawList = nullptr;
    if (::RegOpenKeyExW(HKEY_LOCAL_MACHINE,
                        L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\ProfileList",
                        0, KEY_READ | KEY_WOW64_64KEY, &rawList) != ERROR_SUCCESS) {
        return profiles;
    }
    UniqueRegKey listGuard(rawList);

    DWORD subCount = 0;
    DWORD maxLen = 0;
    if (::RegQueryInfoKeyW(listGuard.get(), nullptr, nullptr, nullptr, &subCount, &maxLen,
                           nullptr, nullptr, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS ||
        subCount == 0) {
        return profiles;
    }

    const std::wstring oldPrefix = oldMachineSid.ToString() + L"-";
    std::vector<wchar_t> nameBuf(static_cast<std::size_t>(maxLen) + 2, L'\0');

    for (DWORD i = 0; i < subCount; ++i) {
        DWORD len = static_cast<DWORD>(nameBuf.size());
        if (::RegEnumKeyExW(listGuard.get(), i, nameBuf.data(), &len, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS) {
            continue;
        }
        const std::wstring sidStr(nameBuf.data(), len);
        if (!StartsWithIgnoreCase(sidStr, oldPrefix)) {
            continue;
        }

        HKEY rawProf = nullptr;
        if (::RegOpenKeyExW(listGuard.get(), sidStr.c_str(), 0, KEY_READ | KEY_WOW64_64KEY, &rawProf) != ERROR_SUCCESS) {
            continue;
        }
        UniqueRegKey profGuard(rawProf);

        DWORD type = 0;
        DWORD byteSize = 0;
        if (::RegQueryValueExW(profGuard.get(), L"ProfileImagePath", nullptr, &type, nullptr, &byteSize) != ERROR_SUCCESS ||
            (type != REG_SZ && type != REG_EXPAND_SZ) || byteSize < sizeof(wchar_t)) {
            continue;
        }
        std::vector<wchar_t> pathBuf((byteSize / sizeof(wchar_t)) + 1, L'\0');
        if (::RegQueryValueExW(profGuard.get(), L"ProfileImagePath", nullptr, &type,
                               reinterpret_cast<LPBYTE>(pathBuf.data()), &byteSize) != ERROR_SUCCESS) {
            continue;
        }

        wchar_t expanded[MAX_PATH * 2]{};
        const DWORD expLen = ::ExpandEnvironmentStringsW(pathBuf.data(), expanded, static_cast<DWORD>(std::size(expanded)));
        if (expLen > 0 && expLen < std::size(expanded)) {
            profiles.push_back({ sidStr, std::wstring(expanded) });
        }
    }
    return profiles;
}

bool FileExists(const std::wstring& path) {
    const DWORD attrs = ::GetFileAttributesW(path.c_str());
    return attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_DIRECTORY) == 0;
}

constexpr const wchar_t* kWinSidShiftStatePath = L"SOFTWARE\\WinSidShift";
constexpr const wchar_t* kSavedWSearchStartVal = L"SavedWSearchStartType";

std::optional<DWORD> ReadSavedWSearchStartType() {
    HKEY raw = nullptr;
    if (::RegOpenKeyExW(HKEY_LOCAL_MACHINE, kWinSidShiftStatePath, 0, KEY_READ | KEY_WOW64_64KEY, &raw) != ERROR_SUCCESS) {
        return std::nullopt;
    }
    UniqueRegKey guard(raw);
    DWORD val = 0;
    DWORD type = 0;
    DWORD size = sizeof(DWORD);
    if (::RegQueryValueExW(guard.get(), kSavedWSearchStartVal, nullptr, &type,
                           reinterpret_cast<LPBYTE>(&val), &size) == ERROR_SUCCESS &&
        type == REG_DWORD) {
        return val;
    }
    return std::nullopt;
}

bool SaveWSearchStartTypeIfNotSaved(DWORD startType) {
    // Never overwrite an existing saved start type from an earlier crashed run
    if (ReadSavedWSearchStartType().has_value()) {
        return true;
    }
    HKEY raw = nullptr;
    if (::RegCreateKeyExW(HKEY_LOCAL_MACHINE, kWinSidShiftStatePath, 0, nullptr, REG_OPTION_NON_VOLATILE,
                          KEY_WRITE | KEY_WOW64_64KEY, nullptr, &raw, nullptr) != ERROR_SUCCESS) {
        return false;
    }
    UniqueRegKey guard(raw);
    return ::RegSetValueExW(guard.get(), kSavedWSearchStartVal, 0, REG_DWORD,
                            reinterpret_cast<const BYTE*>(&startType), sizeof(DWORD)) == ERROR_SUCCESS;
}

void DeleteSavedWSearchStartType() {
    HKEY raw = nullptr;
    if (::RegOpenKeyExW(HKEY_LOCAL_MACHINE, kWinSidShiftStatePath, 0, KEY_WRITE | KEY_WOW64_64KEY, &raw) == ERROR_SUCCESS) {
        UniqueRegKey guard(raw);
        ::RegDeleteValueW(guard.get(), kSavedWSearchStartVal);
    }
}

// RAII guard that persists WSearch's original start type to HKLM\SOFTWARE\WinSidShift before
// temporarily disabling & stopping it, ensuring crash recovery via RestoreSearchServiceIfSaved().
class ScopedSearchServicePause {
public:
    explicit ScopedSearchServicePause(ILogger& logger) : logger_(logger) {
        UniqueScHandle scm(::OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT));
        if (!scm) {
            return;
        }
        UniqueScHandle svc(::OpenServiceW(
            scm.get(), L"WSearch",
            SERVICE_QUERY_STATUS | SERVICE_QUERY_CONFIG | SERVICE_CHANGE_CONFIG | SERVICE_STOP));
        if (!svc) {
            return;
        }

        // Persist original start type before setting SERVICE_DISABLED to block trigger-restart
        DWORD needed = 0;
        ::QueryServiceConfigW(svc.get(), nullptr, 0, &needed);
        if (needed > 0) {
            std::vector<std::uint8_t> buf(needed);
            auto* cfg = reinterpret_cast<LPQUERY_SERVICE_CONFIGW>(buf.data());
            if (::QueryServiceConfigW(svc.get(), cfg, needed, &needed) &&
                cfg->dwStartType != SERVICE_DISABLED) {
                if (SaveWSearchStartTypeIfNotSaved(cfg->dwStartType)) {
                    if (::ChangeServiceConfigW(svc.get(), SERVICE_NO_CHANGE, SERVICE_DISABLED,
                                               SERVICE_NO_CHANGE, nullptr, nullptr, nullptr,
                                               nullptr, nullptr, nullptr, nullptr)) {
                        disabledTemporarily_ = true;
                    }
                } else {
                    logger_.Warn(L"Could not persist WSearch start type; skipping temporary disable to avoid leaving Search disabled on crash.");
                }
            }
        }

        SERVICE_STATUS status{};
        if (!::QueryServiceStatus(svc.get(), &status) || status.dwCurrentState == SERVICE_STOPPED) {
            return;
        }

        logger_.Info(L"Stopping Windows Search (WSearch) service to unlock Search registry keys...");
        if (status.dwCurrentState != SERVICE_STOP_PENDING) {
            ::ControlService(svc.get(), SERVICE_CONTROL_STOP, &status);
        }

        for (int i = 0; i < 30; ++i) {
            ::Sleep(500);
            if (!::QueryServiceStatus(svc.get(), &status) || status.dwCurrentState == SERVICE_STOPPED) {
                logger_.Info(L"Windows Search (WSearch) service stopped.");
                return;
            }
        }
        logger_.Warn(L"Windows Search (WSearch) did not stop within 15s; continuing.");
    }

    ~ScopedSearchServicePause() {
        if (disabledTemporarily_ || ReadSavedWSearchStartType().has_value()) {
            RegistrySidMutator::RestoreSearchServiceIfSaved(logger_);
        }
    }

    ScopedSearchServicePause(const ScopedSearchServicePause&) = delete;
    ScopedSearchServicePause& operator=(const ScopedSearchServicePause&) = delete;

private:
    ILogger& logger_;
    bool disabledTemporarily_ = false;
};

bool SubKeyExists(HKEY parent, const std::wstring& childName) {
    HKEY raw = nullptr;
    if (::RegOpenKeyExW(parent, childName.c_str(), 0, KEY_READ | KEY_WOW64_64KEY, &raw) == ERROR_SUCCESS) {
        ::RegCloseKey(raw);
        return true;
    }
    return false;
}

// Renames oldName -> newName safely even when newName already exists (on Windows 11,
// RegRenameKey returns ERROR_ACCESS_DENIED (5) on target collision!).
// If a stale colliding target key exists, deletes it first; if RegRenameKey still fails,
// falls back to RegCopyTreeW + RegDeleteTreeW.
LONG RenameSubKeyWithFallback(
    HKEY parent,
    const std::wstring& oldName,
    const std::wstring& newName,
    const std::wstring& displayPath,
    ILogger& logger) {
    if (SubKeyExists(parent, newName)) {
        logger.Info(L"Removing colliding target key before rename: " + displayPath + L"\\" + newName);
        const LONG delSt = ::RegDeleteTreeW(parent, newName.c_str());
        if (delSt != ERROR_SUCCESS && delSt != ERROR_FILE_NOT_FOUND) {
            logger.Warn(L"RegDeleteTreeW on colliding target returned error " + std::to_wstring(delSt) +
                        L": " + displayPath + L"\\" + newName);
        }
    }

    const LONG renSt = ::RegRenameKey(parent, oldName.c_str(), newName.c_str());
    if (renSt == ERROR_SUCCESS) {
        return ERROR_SUCCESS;
    }

    // Fallback: create newName, copy entire subtree from oldName, then delete oldName
    HKEY rawDest = nullptr;
    const LONG createSt = ::RegCreateKeyExW(
        parent, newName.c_str(), 0, nullptr, REG_OPTION_NON_VOLATILE,
        KEY_ALL_ACCESS | KEY_WOW64_64KEY, nullptr, &rawDest, nullptr);
    if (createSt != ERROR_SUCCESS || rawDest == nullptr) {
        return renSt;
    }
    UniqueRegKey destGuard(rawDest);

    const LONG copySt = ::RegCopyTreeW(parent, oldName.c_str(), destGuard.get());
    if (copySt != ERROR_SUCCESS) {
        return renSt;
    }

    // Best-effort cleanup of oldName after successful copy
    const LONG rmOldSt = ::RegDeleteTreeW(parent, oldName.c_str());
    if (rmOldSt != ERROR_SUCCESS && rmOldSt != ERROR_FILE_NOT_FOUND) {
        logger.Warn(L"Copied key to " + newName + L" via fallback, but could not remove old key " +
                    oldName + L" (error " + std::to_wstring(rmOldSt) + L").");
    }
    return ERROR_SUCCESS;
}

} // namespace

bool RegistrySidMutator::ShouldRun(const MutationContext& ctx) const {
    return !ctx.config.noSidChange;
}

void RegistrySidMutator::RestoreSearchServiceIfSaved(ILogger& logger) {
    const auto savedType = ReadSavedWSearchStartType();
    if (!savedType.has_value()) {
        return;
    }

    UniqueScHandle scm(::OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT));
    if (!scm) {
        logger.Warn(L"Could not open SCM to restore WSearch start type.");
        return;
    }
    UniqueScHandle svc(::OpenServiceW(scm.get(), L"WSearch", SERVICE_CHANGE_CONFIG));
    if (!svc) {
        DeleteSavedWSearchStartType();
        return;
    }
    if (::ChangeServiceConfigW(svc.get(), SERVICE_NO_CHANGE, *savedType,
                               SERVICE_NO_CHANGE, nullptr, nullptr, nullptr,
                               nullptr, nullptr, nullptr, nullptr)) {
        logger.Info(L"Restored Windows Search (WSearch) start type to " + std::to_wstring(*savedType) + L".");
        DeleteSavedWSearchStartType();
    } else {
        logger.Warn(L"Failed to restore WSearch start type (error " + std::to_wstring(::GetLastError()) + L").");
    }
}

void RegistrySidMutator::ProcessKeyHandle(
    HKEY key,
    const std::wstring& displayPath,
    MutationContext& ctx) {
    if (StartsWithIgnoreCase(displayPath, L"HKLM\\SOFTWARE\\WinSidShift")) {
        return;
    }
    if (EqualsIgnoreCase(displayPath, L"HKLM\\SYSTEM\\CurrentControlSet") ||
        EqualsIgnoreCase(displayPath, L"HKLM\\SECURITY\\SAM")) {
        return;
    }

    ++ctx.stats.registryKeysScanned;

    RewriteKeyValues(key, displayPath, ctx);

    DWORD subKeyCount = 0;
    DWORD maxSubKeyLen = 0;
    if (::RegQueryInfoKeyW(key, nullptr, nullptr, nullptr, &subKeyCount, &maxSubKeyLen,
                           nullptr, nullptr, nullptr, nullptr, nullptr, nullptr) == ERROR_SUCCESS &&
        subKeyCount > 0) {
        std::vector<std::wstring> subKeys;
        subKeys.reserve(subKeyCount);
        std::vector<wchar_t> nameBuf(static_cast<std::size_t>(maxSubKeyLen) + 2, L'\0');

        for (DWORD i = 0; i < subKeyCount; ++i) {
            DWORD nameLen = static_cast<DWORD>(nameBuf.size());
            if (::RegEnumKeyExW(key, i, nameBuf.data(), &nameLen, nullptr, nullptr, nullptr, nullptr) == ERROR_SUCCESS) {
                subKeys.emplace_back(nameBuf.data(), nameLen);
            }
        }

        std::set<std::wstring> renamedTargetsLower;
        auto toLowerStr = [](std::wstring s) {
            std::transform(s.begin(), s.end(), s.begin(), [](wchar_t c) {
                return static_cast<wchar_t>(std::towlower(c));
            });
            return s;
        };

        for (const auto& childName : subKeys) {
            if (renamedTargetsLower.count(toLowerStr(childName)) > 0) {
                continue; // Already replaced by an earlier rename in this directory
            }
            if (IsRegistrySymbolicLink(key, childName)) {
                continue;
            }

            std::wstring effectiveName = childName;
            std::wstring renamed = childName;
            const std::size_t nameHits = Sid::ReplaceStringOccurrences(
                renamed, ctx.oldMachineSid, ctx.newMachineSid, ctx.config.dryRun);

            if (nameHits > 0) {
                if (!ctx.config.dryRun) {
                    const LONG renSt = RenameSubKeyWithFallback(key, childName, renamed, displayPath, ctx.logger);
                    if (renSt == ERROR_SUCCESS) {
                        effectiveName = renamed;
                        renamedTargetsLower.insert(toLowerStr(renamed));
                        ++ctx.stats.registryKeysRenamed;
                    } else {
                        ctx.logger.Error(L"RegRenameKey failed (error " + std::to_wstring(renSt) + L"): " +
                                         displayPath + L"\\" + childName);
                        ++ctx.stats.errorsEncountered;
                    }
                } else {
                    ++ctx.stats.registryKeysRenamed;
                }
            }

            bool hasSacl = false;
            const std::wstring childPath = displayPath + L"\\" + effectiveName;
            HKEY rawChild = OpenSubKeyWithBackupFallback(key, effectiveName, ctx.config.dryRun, hasSacl);
            if (rawChild != nullptr) {
                UniqueRegKey childGuard(rawChild);
                ProcessKeyHandle(childGuard.get(), childPath, ctx);
                RewriteKeySecurity(childGuard.get(), childPath, hasSacl, ctx);
            } else if (!ctx.config.dryRun) {
                ctx.logger.Error(L"Failed to open registry key: " + childPath);
                ++ctx.stats.errorsEncountered;
            }
        }
    }
}

void RegistrySidMutator::ProcessKeyTree(
    HKEY root,
    const std::wstring& subPath,
    MutationContext& ctx,
    bool /*isProtectedStateSubtreeCheck*/) {
    bool hasSacl = false;
    HKEY rawKey = OpenSubKeyWithBackupFallback(root, subPath, ctx.config.dryRun, hasSacl);
    if (rawKey == nullptr) {
        ctx.logger.Warn(L"Could not open registry subtree: " + subPath);
        if (!ctx.config.dryRun) {
            ++ctx.stats.errorsEncountered;
        }
        return;
    }

    UniqueRegKey guard(rawKey);
    const std::wstring rootName = (root == HKEY_LOCAL_MACHINE) ? L"HKLM"
                                : (root == HKEY_USERS)         ? L"HKU"
                                : (root == HKEY_CURRENT_USER)  ? L"HKCU"
                                                               : L"HKEY";
    const std::wstring fullPath = rootName + L"\\" + subPath;
    ProcessKeyHandle(guard.get(), fullPath, ctx);
    RewriteKeySecurity(guard.get(), fullPath, hasSacl, ctx);
}

ExitCode RegistrySidMutator::Execute(MutationContext& ctx) {
    ctx.logger.Info(L"Starting Registry & SAM/SECURITY SID phase" +
                    std::wstring(ctx.config.dryRun ? L" [DRY-RUN]" : L"") + L"...");

    std::optional<ScopedSearchServicePause> searchPause;
    if (!ctx.config.dryRun) {
        searchPause.emplace(ctx.logger);
    }

    // Collect local user profile paths BEFORE HKLM\SOFTWARE renames ProfileList\<oldSid> subkeys
    const auto userProfiles = CollectMachineUserProfiles(ctx.oldMachineSid);

    struct HiveTarget {
        HKEY root;
        const wchar_t* subPath;
    };

    const HiveTarget kTargets[] = {
        { HKEY_LOCAL_MACHINE, L"SAM" },
        { HKEY_LOCAL_MACHINE, L"SECURITY" },
        { HKEY_LOCAL_MACHINE, L"SYSTEM" },
        { HKEY_LOCAL_MACHINE, L"SOFTWARE" },
        { HKEY_USERS,         L".DEFAULT" }
    };

    for (const auto& t : kTargets) {
        ctx.logger.Info(L"Processing hive: " + std::wstring(t.subPath));
        ProcessKeyTree(t.root, t.subPath, ctx);
    }

    // Enumerate currently loaded user hives under HKEY_USERS
    std::set<std::wstring> loadedHkuUpper;
    DWORD subCount = 0;
    DWORD maxLen = 0;
    if (::RegQueryInfoKeyW(HKEY_USERS, nullptr, nullptr, nullptr, &subCount, &maxLen,
                           nullptr, nullptr, nullptr, nullptr, nullptr, nullptr) == ERROR_SUCCESS &&
        subCount > 0) {
        std::vector<wchar_t> buf(static_cast<std::size_t>(maxLen) + 2, L'\0');
        for (DWORD i = 0; i < subCount; ++i) {
            DWORD len = static_cast<DWORD>(buf.size());
            if (::RegEnumKeyExW(HKEY_USERS, i, buf.data(), &len, nullptr, nullptr, nullptr, nullptr) == ERROR_SUCCESS) {
                std::wstring hiveName(buf.data(), len);
                std::wstring upper = hiveName;
                std::transform(upper.begin(), upper.end(), upper.begin(), [](wchar_t c) {
                    return static_cast<wchar_t>(std::towupper(c));
                });
                loadedHkuUpper.insert(upper);

                if (EqualsIgnoreCase(hiveName, L".DEFAULT")) {
                    continue;
                }
                ctx.logger.Info(L"Processing loaded user hive: HKU\\" + hiveName);
                ProcessKeyTree(HKEY_USERS, hiveName, ctx);
            }
        }
    }

    // Mount and process offline local user hives (NTUSER.DAT & UsrClass.dat) after logoff.
    // Uses a unique temporary mount name per hive and explicitly checks/logs RegUnLoadKeyW errors.
    std::size_t mountIndex = 0;
    for (const auto& prof : userProfiles) {
        std::wstring sidUpper = prof.sidString;
        std::transform(sidUpper.begin(), sidUpper.end(), sidUpper.begin(), [](wchar_t c) {
            return static_cast<wchar_t>(std::towupper(c));
        });

        const std::wstring ntuserPath = prof.profileDir + L"\\NTUSER.DAT";
        const std::wstring usrClassPath = prof.profileDir + L"\\AppData\\Local\\Microsoft\\Windows\\UsrClass.dat";

        auto processOfflineHive = [&](const std::wstring& hivePath, const std::wstring& loadedKeyCheck) {
            if (!FileExists(hivePath)) {
                return;
            }
            if (loadedHkuUpper.count(loadedKeyCheck) > 0) {
                return;
            }
            if (ctx.config.dryRun) {
                ctx.logger.Info(L"[DRY-RUN] Offline user hive queued for LocalSystem mount: " + hivePath);
                return;
            }

            const std::wstring mountName = L"WinSidShift_TempHive_" + std::to_wstring(mountIndex++);
            ctx.logger.Info(L"Mounting offline user hive (" + mountName + L"): " + hivePath);
            ScopedMountedHive mounted(HKEY_USERS, mountName);
            LONG err = ERROR_SUCCESS;
            if (!mounted.Mount(hivePath, err)) {
                ctx.logger.Error(L"RegLoadKeyW failed for " + hivePath + L" (error " + std::to_wstring(err) + L")");
                ++ctx.stats.errorsEncountered;
                return;
            }

            ProcessKeyTree(HKEY_USERS, mountName, ctx);

            const LONG unloadErr = mounted.Unload();
            if (unloadErr != ERROR_SUCCESS) {
                ctx.logger.Error(L"RegUnLoadKeyW failed for " + mountName + L" (" + hivePath +
                                 L", error " + std::to_wstring(unloadErr) + L")");
                ++ctx.stats.errorsEncountered;
            }
        };

        processOfflineHive(ntuserPath, sidUpper);
        processOfflineHive(usrClassPath, sidUpper + L"_CLASSES");
    }

    ctx.logger.Info(L"Registry phase complete. Keys scanned: " + std::to_wstring(ctx.stats.registryKeysScanned) +
                    L", values updated: " + std::to_wstring(ctx.stats.registryValuesUpdated) +
                    L", ACLs updated: " + std::to_wstring(ctx.stats.registryAclsUpdated) +
                    L", keys renamed: " + std::to_wstring(ctx.stats.registryKeysRenamed));
    return ExitCode::Ok;
}

} // namespace winsidshift
