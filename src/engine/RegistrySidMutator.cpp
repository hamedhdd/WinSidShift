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

bool EndsWithIgnoreCase(const std::wstring& str, const std::wstring& suffix) {
    if (str.size() < suffix.size()) {
        return false;
    }
    const std::size_t offset = str.size() - suffix.size();
    for (std::size_t i = 0; i < suffix.size(); ++i) {
        if (std::towlower(str[offset + i]) != std::towlower(suffix[i])) {
            return false;
        }
    }
    return true;
}

bool SubKeyExists(HKEY parent, const std::wstring& childName) {
    HKEY raw = nullptr;
    const LONG st = ::RegOpenKeyExW(parent, childName.c_str(), 0, KEY_READ | KEY_WOW64_64KEY, &raw);
    if (st == ERROR_SUCCESS) {
        ::RegCloseKey(raw);
        return true;
    }
    // A key that denies KEY_READ still exists and will collide with RegRenameKey
    return st == ERROR_ACCESS_DENIED;
}

std::wstring ReadSubKeySzValue(HKEY parent, const std::wstring& subKeyName, const wchar_t* valueName) {
    HKEY raw = nullptr;
    if (::RegOpenKeyExW(parent, subKeyName.c_str(), 0, KEY_READ | KEY_WOW64_64KEY, &raw) != ERROR_SUCCESS) {
        return {};
    }
    UniqueRegKey guard(raw);
    DWORD type = 0;
    DWORD byteSize = 0;
    if (::RegQueryValueExW(guard.get(), valueName, nullptr, &type, nullptr, &byteSize) != ERROR_SUCCESS ||
        (type != REG_SZ && type != REG_EXPAND_SZ) || byteSize < sizeof(wchar_t)) {
        return {};
    }
    std::vector<wchar_t> buf((byteSize / sizeof(wchar_t)) + 1, L'\0');
    if (::RegQueryValueExW(guard.get(), valueName, nullptr, &type,
                           reinterpret_cast<LPBYTE>(buf.data()), &byteSize) != ERROR_SUCCESS) {
        return {};
    }
    return std::wstring(buf.data());
}

bool ReadSubKeyDwordValue(HKEY parent, const std::wstring& subKeyName, const wchar_t* valueName, DWORD& outVal) {
    HKEY raw = nullptr;
    if (::RegOpenKeyExW(parent, subKeyName.c_str(), 0, KEY_READ | KEY_WOW64_64KEY, &raw) != ERROR_SUCCESS) {
        return false;
    }
    UniqueRegKey guard(raw);
    DWORD type = 0;
    DWORD size = sizeof(DWORD);
    return ::RegQueryValueExW(guard.get(), valueName, nullptr, &type,
                              reinterpret_cast<LPBYTE>(&outVal), &size) == ERROR_SUCCESS &&
           type == REG_DWORD;
}

// Returns true ONLY when collidingKey looks like a stale temporary/duplicate ProfileList entry:
// - Parent path ends with \ProfileList, AND
//   (a) State has PROFILE_TEMP_ASSIGNED (0x800) or .bak entry flag (0x8000), OR
//   (b) ProfileImagePath is under \Users\TEMP (e.g., C:\Users\TEMP or C:\Users\TEMP.HOST), OR
//   (c) ProfileImagePath is a Windows-generated duplicate of sourceKey's path (e.g., C:\Users\hamed.HOST.000).
// Note: Used only to classify warning vs. error — colliding keys are NEVER deleted.
bool IsClearlyStaleProfileListEntry(
    HKEY parent,
    const std::wstring& displayPath,
    const std::wstring& sourceKeyName,
    const std::wstring& collidingKeyName) {
    if (!EndsWithIgnoreCase(displayPath, L"\\ProfileList")) {
        return false;
    }

    DWORD stateFlags = 0;
    if (ReadSubKeyDwordValue(parent, collidingKeyName, L"State", stateFlags)) {
        constexpr DWORD kTempProfileBits = 0x00000800u | 0x00008000u;
        if ((stateFlags & kTempProfileBits) != 0) {
            return true;
        }
    }

    const std::wstring collidePath = ReadSubKeySzValue(parent, collidingKeyName, L"ProfileImagePath");
    if (collidePath.empty()) {
        return false;
    }

    auto toLower = [](std::wstring s) {
        std::transform(s.begin(), s.end(), s.begin(), [](wchar_t c) {
            return static_cast<wchar_t>(std::towlower(c));
        });
        return s;
    };

    const std::wstring collideLower = toLower(collidePath);
    if (collideLower.find(L"\\users\\temp") != std::wstring::npos) {
        // Match ...\Users\TEMP or ...\Users\TEMP.*
        const auto pos = collideLower.find(L"\\users\\temp");
        const std::size_t after = pos + 11;
        if (after == collideLower.size() || collideLower[after] == L'.' || collideLower[after] == L'\\') {
            return true;
        }
    }

    const std::wstring sourcePath = ReadSubKeySzValue(parent, sourceKeyName, L"ProfileImagePath");
    if (!sourcePath.empty()) {
        const std::wstring sourceLower = toLower(sourcePath);
        if (collideLower.rfind(sourceLower + L".", 0) == 0) {
            return true; // e.g., C:\Users\hamed.DESKTOP-XXXX or .000 colliding with C:\Users\hamed
        }
    }

    return false;
}

std::wstring MakeUniqueBackupKeyName(HKEY parent, const std::wstring& baseName) {
    const std::wstring first = baseName + L".WinSidShift-bak";
    if (!SubKeyExists(parent, first)) {
        return first;
    }
    for (int i = 1; i < 1000; ++i) {
        const std::wstring candidate = first + L"-" + std::to_wstring(i);
        if (!SubKeyExists(parent, candidate)) {
            return candidate;
        }
    }
    return {};
}

struct SafeRenameOutcome {
    bool succeeded = false;
    bool hadNonStaleCollisionOrError = false;
    std::wstring preservedBackupName;
};

// Attempts RegRenameKey(parent, oldName, newName), falling back to opening oldName with
// REG_OPTION_BACKUP_RESTORE (honoring SeBackupPrivilege/SeRestorePrivilege) and calling
// RegRenameKey(hChild, nullptr, newName) so TrustedInstaller / NT SERVICE\WSearch keys
// that omit DELETE for SYSTEM rename cleanly without error 5.
LONG RenameKeyWithBackupPrivilege(
    HKEY parent,
    const std::wstring& oldName,
    const std::wstring& newName) {
    const LONG fastSt = ::RegRenameKey(parent, oldName.c_str(), newName.c_str());
    if (fastSt != ERROR_ACCESS_DENIED) {
        return fastSt;
    }

    HKEY rawChild = nullptr;
    const LONG openSt = ::RegOpenKeyExW(
        parent,
        oldName.c_str(),
        REG_OPTION_BACKUP_RESTORE,
        KEY_WRITE | DELETE | KEY_WOW64_64KEY,
        &rawChild);
    if (openSt != ERROR_SUCCESS || rawChild == nullptr) {
        return fastSt;
    }
    UniqueRegKey childGuard(rawChild);
    return ::RegRenameKey(childGuard.get(), nullptr, newName.c_str());
}

// Atomically renames oldName -> newName using RegRenameKey ONLY (preserving all custom
// security descriptors and NEVER deleting colliding keys).
// If newName already exists:
// - Moves newName aside to <newName>.WinSidShift-bak first.
// - Calls RegRenameKey(oldName -> newName).
// - If that rename fails, rolls back <backupName> -> newName so nothing changes.
// - If that rename succeeds, ALWAYS preserves <backupName> in place:
//     * Clearly stale ProfileList entry -> logs WARN (errorsEncountered unchanged).
//     * Any other collision            -> logs ERROR and increments errorsEncountered.
SafeRenameOutcome RenameSubKeySafely(
    HKEY parent,
    const std::wstring& oldName,
    const std::wstring& newName,
    const std::wstring& displayPath,
    ILogger& logger) {
    SafeRenameOutcome outcome;

    if (!SubKeyExists(parent, newName)) {
        const LONG renSt = RenameKeyWithBackupPrivilege(parent, oldName, newName);
        if (renSt == ERROR_SUCCESS) {
            outcome.succeeded = true;
        } else {
            logger.Error(L"RegRenameKey failed (error " + std::to_wstring(renSt) + L"): " +
                         displayPath + L"\\" + oldName);
            outcome.hadNonStaleCollisionOrError = true;
        }
        return outcome;
    }

    const bool isStaleProfile = IsClearlyStaleProfileListEntry(parent, displayPath, oldName, newName);
    const std::wstring backupName = MakeUniqueBackupKeyName(parent, newName);
    if (backupName.empty()) {
        logger.Error(L"Could not allocate unique backup name for colliding key: " + displayPath + L"\\" + newName);
        outcome.hadNonStaleCollisionOrError = true;
        return outcome;
    }

    const LONG moveAsideSt = RenameKeyWithBackupPrivilege(parent, newName, backupName);
    if (moveAsideSt != ERROR_SUCCESS) {
        logger.Error(L"Could not move colliding key aside (error " + std::to_wstring(moveAsideSt) + L"): " +
                     displayPath + L"\\" + newName + L" (both keys left untouched)");
        outcome.hadNonStaleCollisionOrError = true;
        return outcome;
    }

    const LONG renSt = RenameKeyWithBackupPrivilege(parent, oldName, newName);
    if (renSt != ERROR_SUCCESS) {
        // Atomic rollback: restore colliding key back to newName so zero data is ever lost
        const LONG rollbackSt = RenameKeyWithBackupPrivilege(parent, backupName, newName);
        if (rollbackSt != ERROR_SUCCESS) {
            logger.Error(L"RegRenameKey failed (error " + std::to_wstring(renSt) + L") AND rollback of " +
                         backupName + L" failed (error " + std::to_wstring(rollbackSt) + L"): " +
                         displayPath + L"\\" + oldName);
        } else {
            logger.Error(L"RegRenameKey failed (error " + std::to_wstring(renSt) + L"); restored original key: " +
                         displayPath + L"\\" + newName);
        }
        outcome.hadNonStaleCollisionOrError = true;
        return outcome;
    }

    outcome.succeeded = true;
    outcome.preservedBackupName = backupName;

    if (isStaleProfile) {
        logger.Warn(L"Moved stale ProfileList collision aside to " + displayPath + L"\\" + backupName +
                    L" (preserved, not deleted).");
    } else {
        logger.Error(L"Collision renaming " + displayPath + L"\\" + oldName + L" -> " + newName +
                     L": preserved pre-existing key with its permissions at " + displayPath + L"\\" + backupName);
        outcome.hadNonStaleCollisionOrError = true;
    }

    return outcome;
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
            const std::wstring childLower = toLowerStr(childName);
            if (renamedTargetsLower.count(childLower) > 0) {
                continue; // Already replaced by an earlier rename in this directory
            }
            if (childLower.find(L".winsidshift-bak") != std::wstring::npos) {
                continue; // Never re-rename or mutate preserved collision backups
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
                    const SafeRenameOutcome outcome = RenameSubKeySafely(key, childName, renamed, displayPath, ctx.logger);
                    if (outcome.succeeded) {
                        effectiveName = renamed;
                        renamedTargetsLower.insert(toLowerStr(renamed));
                        if (!outcome.preservedBackupName.empty()) {
                            renamedTargetsLower.insert(toLowerStr(outcome.preservedBackupName));
                        }
                        ++ctx.stats.registryKeysRenamed;
                    }
                    if (outcome.hadNonStaleCollisionOrError) {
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
