#include "engine/ComputerNameMutator.hpp"
#include "core/WinHandle.hpp"

#include <windows.h>

namespace winsidshift {

namespace {

bool SetRegSz(HKEY root, const wchar_t* subKey, const wchar_t* valueName, const std::wstring& value) {
    HKEY rawKey = nullptr;
    if (::RegCreateKeyExW(root, subKey, 0, nullptr, REG_OPTION_NON_VOLATILE,
                          KEY_WRITE | KEY_WOW64_64KEY, nullptr, &rawKey, nullptr) != ERROR_SUCCESS) {
        return false;
    }
    UniqueRegKey key(rawKey);
    const DWORD byteSize = static_cast<DWORD>((value.size() + 1) * sizeof(wchar_t));
    return ::RegSetValueExW(key.get(), valueName, 0, REG_SZ,
                            reinterpret_cast<const BYTE*>(value.c_str()), byteSize) == ERROR_SUCCESS;
}

} // namespace

bool ComputerNameMutator::ShouldRun(const MutationContext& ctx) const {
    return ctx.config.computerName.has_value() || ctx.config.computerDescr.has_value();
}

ExitCode ComputerNameMutator::Execute(MutationContext& ctx) {
    if (ctx.config.computerName.has_value()) {
        const std::wstring& newName = *ctx.config.computerName;
        ctx.logger.Info(L"Setting computer name to: " + newName +
                        std::wstring(ctx.config.dryRun ? L" [DRY-RUN]" : L""));
        if (!ctx.config.dryRun) {
            bool allOk = true;
            if (!::SetComputerNameExW(ComputerNamePhysicalDnsHostname, newName.c_str())) {
                ctx.logger.Error(L"SetComputerNameExW(DnsHostname) failed (error " + std::to_wstring(::GetLastError()) + L")");
                allOk = false;
            }
            const std::wstring netbios = newName.size() > 15 ? newName.substr(0, 15) : newName;
            if (!::SetComputerNameExW(ComputerNamePhysicalNetBIOS, netbios.c_str())) {
                ctx.logger.Error(L"SetComputerNameExW(NetBIOS) failed (error " + std::to_wstring(::GetLastError()) + L")");
                allOk = false;
            }
            if (!SetRegSz(HKEY_LOCAL_MACHINE,
                          L"SYSTEM\\CurrentControlSet\\Control\\ComputerName\\ComputerName",
                          L"ComputerName", netbios)) {
                allOk = false;
            }
            if (!SetRegSz(HKEY_LOCAL_MACHINE,
                          L"SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters",
                          L"NV Hostname", newName)) {
                allOk = false;
            }
            if (!SetRegSz(HKEY_LOCAL_MACHINE,
                          L"SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters",
                          L"Hostname", newName)) {
                allOk = false;
            }
            if (!allOk) {
                ++ctx.stats.errorsEncountered;
            }
        }
    }

    if (ctx.config.computerDescr.has_value()) {
        const std::wstring& descr = *ctx.config.computerDescr;
        ctx.logger.Info(L"Setting computer description to: " + descr +
                        std::wstring(ctx.config.dryRun ? L" [DRY-RUN]" : L""));
        if (!ctx.config.dryRun) {
            if (!SetRegSz(HKEY_LOCAL_MACHINE,
                          L"SYSTEM\\CurrentControlSet\\Services\\LanmanServer\\Parameters",
                          L"srvcomment", descr)) {
                ctx.logger.Error(L"Failed to write LanmanServer\\Parameters\\srvcomment.");
                ++ctx.stats.errorsEncountered;
            }
        }
    }

    return ExitCode::Ok;
}

} // namespace winsidshift
