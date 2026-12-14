#include "engine/IdentifiersMutator.hpp"
#include "core/WinHandle.hpp"

#include <windows.h>
#include <rpc.h>
#include <cstdio>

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
    if (::RegOpenKeyExW(root, subKey, 0, KEY_WRITE | KEY_WOW64_64KEY, &raw) != ERROR_SUCCESS) {
        return false;
    }
    UniqueRegKey guard(raw);
    const LONG st = ::RegDeleteValueW(guard.get(), valName);
    return st == ERROR_SUCCESS || st == ERROR_FILE_NOT_FOUND;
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

    // 1. MachineGuid
    if (!ctx.config.skipMachineGuid) {
        const std::wstring newGuid = GenerateGuidString(false);
        ctx.logger.Info(L"Resetting MachineGuid -> " + newGuid + tag);
        if (!dry) {
            WriteRegStringVal(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Cryptography", L"MachineGuid", newGuid);
        }
        ++ctx.stats.identifiersReset;
    }

    // 2. SQMClient MachineId
    if (!ctx.config.skipMachineId) {
        const std::wstring newSqm = GenerateGuidString(true);
        ctx.logger.Info(L"Resetting SQMClient MachineId -> " + newSqm + tag);
        if (!dry) {
            WriteRegStringVal(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\SQMClient", L"MachineId", newSqm);
        }
        ++ctx.stats.identifiersReset;
    }

    // 3. WSUS SusClientId & SusClientIdValidation
    if (!ctx.config.skipWsusId) {
        ctx.logger.Info(L"Resetting WSUS SusClientId & SusClientIdValidation" + tag);
        if (!dry) {
            DeleteRegValueIfPresent(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\WindowsUpdate", L"SusClientId");
            DeleteRegValueIfPresent(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\WindowsUpdate", L"SusClientIdValidation");
        }
        ++ctx.stats.identifiersReset;
    }

    // 4. DHCPv6 DUID
    if (!ctx.config.skipDhcpv6Duid) {
        ctx.logger.Info(L"Resetting Tcpip6 Dhcpv6DUID" + tag);
        if (!dry) {
            DeleteRegValueIfPresent(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Services\\Tcpip6\\Parameters", L"Dhcpv6DUID");
        }
        ++ctx.stats.identifiersReset;
    }

    // 5. MSDTC CID
    if (!ctx.config.skipMsdtcCid) {
        const std::wstring newCid = GenerateGuidString(true);
        ctx.logger.Info(L"Resetting MSDTC CID -> " + newCid + tag);
        if (!dry) {
            WriteRegStringVal(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Classes\\CID\\{00000000-0000-0000-0000-000000000000}", L"Description", newCid);
        }
        ++ctx.stats.identifiersReset;
    }

    // 6. IdentityCRL Device ID
    if (!ctx.config.skipDeviceId) {
        ctx.logger.Info(L"Resetting IdentityCRL Device ID" + tag);
        if (!dry) {
            ::RegDeleteTreeW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\IdentityCRL\\DeviceIdentities");
        }
        ++ctx.stats.identifiersReset;
    }

    // 7. Global Device ID (only forced with /GDID; skipped by default when activated or /NGDID)
    if (ctx.config.forceGlobalDeviceId && !ctx.config.skipGlobalDeviceId) {
        const std::wstring newGdid = GenerateGuidString(true);
        ctx.logger.Info(L"Resetting Global Device ID (/GDID) -> " + newGdid + tag);
        if (!dry) {
            WriteRegStringVal(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\SQMClient", L"GlobalDeviceId", newGdid);
        }
        ++ctx.stats.identifiersReset;
    }

    return ExitCode::Ok;
}

} // namespace winsidshift
