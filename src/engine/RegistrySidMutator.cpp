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

// RAII guard ensuring RegUnLoadKeyW is always called even on early return or exception.
class ScopedMountedHive {
public:
    ScopedMountedHive(HKEY root, std::wstring mountName)
        : root_(root), mountName_(std::move(mountName)) {}

    bool Mount(const std::wstring& hiveFilePath, LONG& errOut) {
        errOut = ::RegLoadKeyW(root_, mountName_.c_str(), hiveFilePath.c_str());
        mounted_ = (errOut == ERROR_SUCCESS);
        return mounted_;
    }

    ~ScopedMountedHive() {
        if (mounted_) {
            ::RegUnLoadKeyW(root_, mountName_.c_str());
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

// Opens a subkey, falling back to REG_OPTION_BACKUP_RESTORE (for TrustedInstaller-owned keys)
// when normal RegOpenKeyExW returns ERROR_ACCESS_DENIED.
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
        // Fallback using REG_OPTION_BACKUP_RESTORE (requires SeBackupPrivilege)
        if (::RegCreateKeyExW(parent, childName.c_str(), 0, nullptr, REG_OPTION_BACKUP_RESTORE,
                              KEY_READ | READ_CONTROL | KEY_WOW64_64KEY, nullptr, &raw, nullptr) == ERROR_SUCCESS) {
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
    // TrustedInstaller / protected key fallback via REG_OPTION_BACKUP_RESTORE
    if (::RegCreateKeyExW(parent, childName.c_str(), 0, nullptr, REG_OPTION_BACKUP_RESTORE,
                          fullWithSacl, nullptr, &raw, nullptr) == ERROR_SUCCESS) {
        hasSaclAccessOut = true;
        return raw;
    }
    if (::RegCreateKeyExW(parent, childName.c_str(), 0, nullptr, REG_OPTION_BACKUP_RESTORE,
                          fullNoSacl, nullptr, &raw, nullptr) == ERROR_SUCCESS) {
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

void RewriteKeySecurity(HKEY key, bool hasSaclAccess, MutationContext& ctx) {
    SECURITY_INFORMATION secInfo =
        OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;
    if (hasSaclAccess) {
        secInfo |= SACL_SECURITY_INFORMATION;
    }

    DWORD sdSize = 0;
    LONG st = ::RegGetKeySecurity(key, secInfo, nullptr, &sdSize);
    if (st != ERROR_INSUFFICIENT_BUFFER || sdSize == 0) {
        if (hasSaclAccess) {
            // Retry without SACL if refused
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

void RewriteKeyValues(HKEY key, MutationContext& ctx) {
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

    // 1. Snapshot all values BEFORE modifying any of them (never mutate during RegEnumValueW!)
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

    // 2. Process and update snapshotted values safely
    for (auto& snap : values) {
        if (snap.type == REG_BINARY || snap.type == REG_NONE) {
            const std::size_t hits = Sid::ReplaceBinaryOccurrences(
                snap.data, ctx.oldMachineSid, ctx.newMachineSid, ctx.config.dryRun);
            if (hits > 0) {
                if (!ctx.config.dryRun) {
                    if (::RegSetValueExW(key, snap.name.c_str(), 0, snap.type,
                                         snap.data.data(), static_cast<DWORD>(snap.data.size())) != ERROR_SUCCESS) {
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
                    if (::RegSetValueExW(key, snap.name.c_str(), 0, snap.type,
                                         reinterpret_cast<const BYTE*>(text.c_str()), newBytes) != ERROR_SUCCESS) {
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
                    if (::RegSetValueExW(key, snap.name.c_str(), 0, snap.type,
                                         reinterpret_cast<const BYTE*>(rebuilt.c_str()), newBytes) != ERROR_SUCCESS) {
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

// Collects local user profiles from ProfileList matching oldMachineSid BEFORE ProfileList is renamed.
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

} // namespace

bool RegistrySidMutator::ShouldRun(const MutationContext& ctx) const {
    return !ctx.config.noSidChange;
}

void RegistrySidMutator::ProcessKeyHandle(
    HKEY key,
    const std::wstring& displayPath,
    MutationContext& ctx) {
    // Never rewrite our own state store key so /REVERT and /REPEAT stay intact!
    if (StartsWithIgnoreCase(displayPath, L"HKLM\\SOFTWARE\\WinSidShift")) {
        return;
    }
    // Skip known duplicate symbolic link roots (already walked via ControlSet00x and HKLM\SAM)
    if (EqualsIgnoreCase(displayPath, L"HKLM\\SYSTEM\\CurrentControlSet") ||
        EqualsIgnoreCase(displayPath, L"HKLM\\SECURITY\\SAM")) {
        return;
    }

    ++ctx.stats.registryKeysScanned;

    // 1. Rewrite snapshotted values under this key
    RewriteKeyValues(key, ctx);

    // 2. Enumerate subkeys first (snapshot list before recursing/renaming)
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

        for (const auto& childName : subKeys) {
            // Skip registry symbolic links so we never double-walk linked subtrees
            if (IsRegistrySymbolicLink(key, childName)) {
                continue;
            }

            std::wstring effectiveName = childName;
            std::wstring renamed = childName;
            const std::size_t nameHits = Sid::ReplaceStringOccurrences(
                renamed, ctx.oldMachineSid, ctx.newMachineSid, ctx.config.dryRun);

            if (nameHits > 0) {
                if (!ctx.config.dryRun) {
                    if (::RegRenameKey(key, childName.c_str(), renamed.c_str()) == ERROR_SUCCESS) {
                        effectiveName = renamed;
                        ++ctx.stats.registryKeysRenamed;
                    } else {
                        ++ctx.stats.errorsEncountered;
                    }
                } else {
                    ++ctx.stats.registryKeysRenamed;
                }
            }

            bool hasSacl = false;
            HKEY rawChild = OpenSubKeyWithBackupFallback(key, effectiveName, ctx.config.dryRun, hasSacl);
            if (rawChild != nullptr) {
                UniqueRegKey childGuard(rawChild);
                ProcessKeyHandle(childGuard.get(), displayPath + L"\\" + effectiveName, ctx);
                RewriteKeySecurity(childGuard.get(), hasSacl, ctx);
            } else if (!ctx.config.dryRun) {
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
    ProcessKeyHandle(guard.get(), rootName + L"\\" + subPath, ctx);
    RewriteKeySecurity(guard.get(), hasSacl, ctx);
}

ExitCode RegistrySidMutator::Execute(MutationContext& ctx) {
    ctx.logger.Info(L"Starting Registry & SAM/SECURITY SID phase" +
                    std::wstring(ctx.config.dryRun ? L" [DRY-RUN]" : L"") + L"...");

    // Collect local user profile paths BEFORE HKLM\SOFTWARE renames ProfileList\<oldSid> subkeys!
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

    // Collect currently loaded user hives under HKEY_USERS so we don't attempt RegLoadKeyW on them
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

    // Mount and process offline local user hives (NTUSER.DAT & UsrClass.dat) after logoff
    static constexpr const wchar_t* kTempMountName = L"WinSidShift_TempUserHive";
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
                return; // Already processed while loaded under HKU
            }
            if (ctx.config.dryRun) {
                ctx.logger.Info(L"[DRY-RUN] Offline user hive queued for LocalSystem mount: " + hivePath);
                return;
            }

            ctx.logger.Info(L"Mounting offline user hive: " + hivePath);
            ScopedMountedHive mounted(HKEY_USERS, kTempMountName);
            LONG err = ERROR_SUCCESS;
            if (!mounted.Mount(hivePath, err)) {
                ctx.logger.Error(L"Failed to mount offline hive " + hivePath + L" (error " + std::to_wstring(err) + L")");
                ++ctx.stats.errorsEncountered;
                return;
            }
            ProcessKeyTree(HKEY_USERS, kTempMountName, ctx);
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
