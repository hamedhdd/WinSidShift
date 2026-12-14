#include "engine/IdentifiersMutator.hpp"
#include "core/WinHandle.hpp"

#include <windows.h>
#include <rpc.h>
#include <cstdio>
#include <vector>

namespace winsidshift {

namespace {

bool WriteRegStringVal(HKEY root, const wchar_t* subKey, const wchar_t* valName, const std::wstring& val) {
    HKEY raw = nullptr;
    if (::RegOpenKeyExW(root, subKey, 0, KEY_WRITE | KEY_WOW64_64KEY, &raw) != ERROR_SUCCESS) {
        return false;
    }
    UniqueRegKey guard(raw);
    const DWORD bytes = static_cast<DWORD>((val.size() + 1) * sizeof(wchar_t));
    return ::RegSetValueExW(guard.get(), valName, 0, REG_SZ,
                            reinterpret_cast<const BYTE*>(val.c_str()), bytes) == ERROR_SUCCESS;
}

bool DeleteRegValueIfPresent(HKEY root, const wchar_t* subKey, const wchar_t* valName) {
    HKEY raw = nullptr;
    const LONG openSt = ::RegOpenKeyExW(root, subKey, 0, KEY_WRITE | KEY_WOW64_64KEY, &raw);
    if (openSt == ERROR_FILE_NOT_FOUND) {
        return true; // Key absent; nothing to clear
    }
    if (openSt != ERROR_SUCCESS) {
        return false;
    }
    UniqueRegKey guard(raw);
    const LONG st = ::RegDeleteValueW(guard.get(), valName);
    return st == ERROR_SUCCESS || st == ERROR_FILE_NOT_FOUND;
}

// Renames actual GUID-named subkeys under HKLM\SOFTWARE\Classes\CID to freshly generated GUIDs.
bool ResetMsdtcCidSubkeys(bool dryRun, ILogger& logger) {
    HKEY rawCid = nullptr;
    const REGSAM access = dryRun ? (KEY_READ | KEY_WOW64_64KEY) : (KEY_READ | KEY_WRITE | KEY_WOW64_64KEY);
    const LONG openSt = ::RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Classes\\CID", 0, access, &rawCid);
    if (openSt == ERROR_FILE_NOT_FOUND) {
        logger.Info(L"MSDTC CID key not present; skipping.");
        return false;
    }
    if (openSt != ERROR_SUCCESS) {
        logger.Warn(L"Could not open HKLM\\SOFTWARE\\Classes\\CID (error " + std::to_wstring(openSt) + L").");
        return false;
    }
    UniqueRegKey cidGuard(rawCid);

    DWORD subCount = 0;
    DWORD maxLen = 0;
    if (::RegQueryInfoKeyW(cidGuard.get(), nullptr, nullptr, nullptr, &subCount, &maxLen,
                           nullptr, nullptr, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS ||
        subCount == 0) {
        return false;
    }

    // Snapshot subkey names first (never rename while enumerating)
    std::vector<std::wstring> cidKeys;
    cidKeys.reserve(subCount);
    std::vector<wchar_t> nameBuf(static_cast<std::size_t>(maxLen) + 2, L'\0');
    for (DWORD i = 0; i < subCount; ++i) {
        DWORD len = static_cast<DWORD>(nameBuf.size());
        if (::RegEnumKeyExW(cidGuard.get(), i, nameBuf.data(), &len, nullptr, nullptr, nullptr, nullptr) == ERROR_SUCCESS) {
            cidKeys.emplace_back(nameBuf.data(), len);
        }
    }

    bool anyRenamed = false;
    for (const auto& oldGuid : cidKeys) {
        const std::wstring newGuid = IdentifiersMutator::GenerateGuidString(false);
        if (newGuid.empty()) {
            continue;
        }
        if (dryRun) {
            logger.Info(L"Resetting MSDTC CID subkey " + oldGuid + L" -> " + newGuid + L" [DRY-RUN]");
            anyRenamed = true;
        } else {
            const LONG renSt = ::RegRenameKey(cidGuard.get(), oldGuid.c_str(), newGuid.c_str());
            if (renSt == ERROR_SUCCESS) {
                anyRenamed = true;
            } else {
                logger.Warn(L"Failed to rename MSDTC CID subkey " + oldGuid + L" (error " + std::to_wstring(renSt) + L")");
            }
        }
    }
    return anyRenamed;
}

} // namespace

std::wstring IdentifiersMutator::GenerateGuidString(bool withBraces) {
    GUID guid{};
    if (::UuidCreate(&guid) != RPC_S_OK) {
        return {};
    }
    wchar_t buf[48]{};
    std::swprintf(
        buf, sizeof(buf) / sizeof(buf[0]),
        withBraces
            ? L"{%08lX-%04hX-%04hX-%02hhX%02hhX-%02hhX%02hhX%02hhX%02hhX%02hhX%02hhX}"
            : L"%08lx-%04hx-%04hx-%02hhx%02hhx-%02hhx%02hhx%02hhx%02hhx%02hhx%02hhx",
        guid.Data1, guid.Data2, guid.Data3,
        guid.Data4[0], guid.Data4[1], guid.Data4[2], guid.Data4[3],
        guid.Data4[4], guid.Data4[5], guid.Data4[6], guid.Data4[7]);
    return std::wstring(buf);
}

bool IdentifiersMutator::ShouldRun(const MutationContext& ctx) const {
    return !ctx.config.noSidChange;
}

ExitCode IdentifiersMutator::Execute(MutationContext& ctx) {
    const bool dry = ctx.config.dryRun;
    const std::wstring tag = dry ? L" [DRY-RUN]" : L"";

    // 1. MachineGuid (restore saved value on /REVERT if available)
    if (!ctx.config.skipMachineGuid) {
        const std::wstring targetGuid = ctx.restoreMachineGuid.value_or(GenerateGuidString(false));
        ctx.logger.Info((ctx.restoreMachineGuid.has_value() ? L"Restoring MachineGuid -> " : L"Resetting MachineGuid -> ") + targetGuid + tag);
        if (dry || WriteRegStringVal(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Cryptography", L"MachineGuid", targetGuid)) {
            ++ctx.stats.identifiersReset;
        } else {
            ctx.logger.Error(L"Failed to update MachineGuid.");
            ++ctx.stats.errorsEncountered;
        }
    }

    // 2. SQMClient MachineId (restore saved value on /REVERT if available)
    if (!ctx.config.skipMachineId) {
        const std::wstring targetSqm = ctx.restoreMachineId.value_or(GenerateGuidString(true));
        ctx.logger.Info((ctx.restoreMachineId.has_value() ? L"Restoring SQMClient MachineId -> " : L"Resetting SQMClient MachineId -> ") + targetSqm + tag);
        if (dry || WriteRegStringVal(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\SQMClient", L"MachineId", targetSqm)) {
            ++ctx.stats.identifiersReset;
        } else {
            ctx.logger.Error(L"Failed to update SQMClient MachineId.");
            ++ctx.stats.errorsEncountered;
        }
    }

    // 3. WSUS SusClientId & SusClientIdValidation
    if (!ctx.config.skipWsusId) {
        ctx.logger.Info(L"Resetting WSUS SusClientId & SusClientIdValidation" + tag);
        const bool ok = dry || (
            DeleteRegValueIfPresent(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\WindowsUpdate", L"SusClientId") &&
            DeleteRegValueIfPresent(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\WindowsUpdate", L"SusClientIdValidation"));
        if (ok) {
            ++ctx.stats.identifiersReset;
        } else {
            ctx.logger.Error(L"Failed to clear WSUS SusClientId.");
            ++ctx.stats.errorsEncountered;
        }
    }

    // 4. DHCPv6 DUID
    if (!ctx.config.skipDhcpv6Duid) {
        ctx.logger.Info(L"Resetting Tcpip6 Dhcpv6DUID" + tag);
        if (dry || DeleteRegValueIfPresent(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Services\\Tcpip6\\Parameters", L"Dhcpv6DUID")) {
            ++ctx.stats.identifiersReset;
        } else {
            ctx.logger.Error(L"Failed to clear Tcpip6 Dhcpv6DUID.");
            ++ctx.stats.errorsEncountered;
        }
    }

    // 5. MSDTC CID (rename actual GUID subkeys under HKLM\SOFTWARE\Classes\CID)
    if (!ctx.config.skipMsdtcCid) {
        if (ResetMsdtcCidSubkeys(dry, ctx.logger)) {
            ++ctx.stats.identifiersReset;
        }
    }

    // 6. IdentityCRL Device ID
    if (!ctx.config.skipDeviceId) {
        ctx.logger.Info(L"Resetting IdentityCRL Device ID" + tag);
        if (dry) {
            ++ctx.stats.identifiersReset;
        } else {
            const LONG st = ::RegDeleteTreeW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\IdentityCRL\\DeviceIdentities");
            if (st == ERROR_SUCCESS || st == ERROR_FILE_NOT_FOUND) {
                ++ctx.stats.identifiersReset;
            } else {
                ctx.logger.Error(L"Failed to delete IdentityCRL\\DeviceIdentities (error " + std::to_wstring(st) + L").");
                ++ctx.stats.errorsEncountered;
            }
        }
    }

    // 7. Global Device ID (only forced with /GDID; skipped by default when activated or /NGDID)
    if (ctx.config.forceGlobalDeviceId && !ctx.config.skipGlobalDeviceId) {
        const std::wstring newGdid = GenerateGuidString(true);
        ctx.logger.Info(L"Resetting Global Device ID (/GDID) -> " + newGdid + tag);
        if (dry || WriteRegStringVal(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\SQMClient", L"GlobalDeviceId", newGdid)) {
            ++ctx.stats.identifiersReset;
        } else {
            ctx.logger.Error(L"Failed to update GlobalDeviceId.");
            ++ctx.stats.errorsEncountered;
        }
    }

    return ExitCode::Ok;
}

} // namespace winsidshift
