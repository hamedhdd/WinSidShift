#include "engine/RegistrySidMutator.hpp"
#include "engine/SecurityDescriptorRewriter.hpp"
#include "core/WinHandle.hpp"

#include <algorithm>
#include <cwctype>
#include <vector>

namespace winsidshift {

namespace {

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

void RewriteKeySecurity(HKEY key, MutationContext& ctx) {
    SECURITY_INFORMATION secInfo =
        OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;
    DWORD sdSize = 0;
    LONG st = ::RegGetKeySecurity(key, secInfo, nullptr, &sdSize);
    if (st != ERROR_INSUFFICIENT_BUFFER || sdSize == 0) {
        return;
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

    std::vector<wchar_t> nameBuf(static_cast<std::size_t>(maxValueNameLen) + 2, L'\0');
    std::vector<std::uint8_t> dataBuf(static_cast<std::size_t>(maxValueDataLen) + 4, 0);

    for (DWORD i = 0; i < valueCount; ++i) {
        DWORD nameLen = static_cast<DWORD>(nameBuf.size());
        DWORD dataLen = static_cast<DWORD>(dataBuf.size());
        DWORD type = 0;

        LONG st = ::RegEnumValueW(key, i, nameBuf.data(), &nameLen, nullptr, &type, dataBuf.data(), &dataLen);
        if (st != ERROR_SUCCESS) {
            continue;
        }

        const std::wstring valueName(nameBuf.data(), nameLen);

        if (type == REG_BINARY || type == REG_NONE) {
            std::vector<std::uint8_t> slice(dataBuf.begin(), dataBuf.begin() + dataLen);
            const std::size_t hits = Sid::ReplaceBinaryOccurrences(
                slice, ctx.oldMachineSid, ctx.newMachineSid, ctx.config.dryRun);
            if (hits > 0) {
                if (!ctx.config.dryRun) {
                    if (::RegSetValueExW(key, valueName.c_str(), 0, type,
                                         slice.data(), static_cast<DWORD>(slice.size())) != ERROR_SUCCESS) {
                        ++ctx.stats.errorsEncountered;
                        continue;
                    }
                }
                ++ctx.stats.registryValuesUpdated;
            }
        } else if (type == REG_SZ || type == REG_EXPAND_SZ) {
            if (dataLen < sizeof(wchar_t)) {
                continue;
            }
            const std::size_t wcharCount = dataLen / sizeof(wchar_t);
            std::wstring text(reinterpret_cast<const wchar_t*>(dataBuf.data()), wcharCount);
            while (!text.empty() && text.back() == L'\0') {
                text.pop_back();
            }
            const std::size_t hits = Sid::ReplaceStringOccurrences(
                text, ctx.oldMachineSid, ctx.newMachineSid, ctx.config.dryRun);
            if (hits > 0) {
                if (!ctx.config.dryRun) {
                    const DWORD newBytes = static_cast<DWORD>((text.size() + 1) * sizeof(wchar_t));
                    if (::RegSetValueExW(key, valueName.c_str(), 0, type,
                                         reinterpret_cast<const BYTE*>(text.c_str()), newBytes) != ERROR_SUCCESS) {
                        ++ctx.stats.errorsEncountered;
                        continue;
                    }
                }
                ++ctx.stats.registryValuesUpdated;
            }
        } else if (type == REG_MULTI_SZ) {
            if (dataLen < sizeof(wchar_t)) {
                continue;
            }
            const std::size_t wcharCount = dataLen / sizeof(wchar_t);
            const auto* rawW = reinterpret_cast<const wchar_t*>(dataBuf.data());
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
                    if (::RegSetValueExW(key, valueName.c_str(), 0, type,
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

    ++ctx.stats.registryKeysScanned;

    // 1. Rewrite values under this key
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

        const REGSAM access = ctx.config.dryRun
            ? (KEY_READ | READ_CONTROL | KEY_WOW64_64KEY)
            : (KEY_READ | KEY_WRITE | READ_CONTROL | WRITE_DAC | WRITE_OWNER | KEY_WOW64_64KEY);

        for (const auto& childName : subKeys) {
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

            HKEY rawChild = nullptr;
            LONG openSt = ::RegOpenKeyExW(key, effectiveName.c_str(), 0, access, &rawChild);
            if (openSt != ERROR_SUCCESS && !ctx.config.dryRun) {
                // Fallback to lower access if WRITE_OWNER/WRITE_DAC denied on a protected system key
                openSt = ::RegOpenKeyExW(key, effectiveName.c_str(), 0,
                                         KEY_READ | KEY_WRITE | READ_CONTROL | KEY_WOW64_64KEY, &rawChild);
            }
            if (openSt != ERROR_SUCCESS) {
                openSt = ::RegOpenKeyExW(key, effectiveName.c_str(), 0,
                                         KEY_READ | READ_CONTROL | KEY_WOW64_64KEY, &rawChild);
            }
            if (openSt == ERROR_SUCCESS && rawChild != nullptr) {
                UniqueRegKey childGuard(rawChild);
                ProcessKeyHandle(childGuard.get(), displayPath + L"\\" + effectiveName, ctx);
            }
        }
    }

    // 3. Rewrite this key's security descriptor last (bottom-up so we don't lock ourselves out of children)
    RewriteKeySecurity(key, ctx);
}

void RegistrySidMutator::ProcessKeyTree(
    HKEY root,
    const std::wstring& subPath,
    MutationContext& ctx,
    bool /*isProtectedStateSubtreeCheck*/) {
    const REGSAM access = ctx.config.dryRun
        ? (KEY_READ | READ_CONTROL | KEY_WOW64_64KEY)
        : (KEY_READ | KEY_WRITE | READ_CONTROL | WRITE_DAC | WRITE_OWNER | KEY_WOW64_64KEY);

    HKEY rawKey = nullptr;
    LONG st = ::RegOpenKeyExW(root, subPath.c_str(), 0, access, &rawKey);
    if (st != ERROR_SUCCESS) {
        st = ::RegOpenKeyExW(root, subPath.c_str(), 0, KEY_READ | READ_CONTROL | KEY_WOW64_64KEY, &rawKey);
    }
    if (st != ERROR_SUCCESS || rawKey == nullptr) {
        ctx.logger.Warn(L"Could not open registry subtree: " + subPath + L" (error " + std::to_wstring(st) + L")");
        return;
    }

    UniqueRegKey guard(rawKey);
    const std::wstring rootName = (root == HKEY_LOCAL_MACHINE) ? L"HKLM"
                                : (root == HKEY_USERS)         ? L"HKU"
                                : (root == HKEY_CURRENT_USER)  ? L"HKCU"
                                                               : L"HKEY";
    ProcessKeyHandle(guard.get(), rootName + L"\\" + subPath, ctx);
}

ExitCode RegistrySidMutator::Execute(MutationContext& ctx) {
    ctx.logger.Info(L"Starting Registry & SAM/SECURITY SID phase" +
                    std::wstring(ctx.config.dryRun ? L" [DRY-RUN]" : L"") + L"...");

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

    // Also process any loaded user hives under HKEY_USERS (excluding .DEFAULT which was just processed)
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
                if (StartsWithIgnoreCase(hiveName, L".DEFAULT")) {
                    continue;
                }
                ctx.logger.Info(L"Processing user hive: HKU\\" + hiveName);
                ProcessKeyTree(HKEY_USERS, hiveName, ctx);
            }
        }
    }

    ctx.logger.Info(L"Registry phase complete. Keys scanned: " + std::to_wstring(ctx.stats.registryKeysScanned) +
                    L", values updated: " + std::to_wstring(ctx.stats.registryValuesUpdated) +
                    L", ACLs updated: " + std::to_wstring(ctx.stats.registryAclsUpdated) +
                    L", keys renamed: " + std::to_wstring(ctx.stats.registryKeysRenamed));
    return ExitCode::Ok;
}

} // namespace winsidshift
