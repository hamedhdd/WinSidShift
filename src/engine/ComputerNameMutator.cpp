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
            if (!::SetComputerNameExW(ComputerNamePhysicalDnsHostname, newName.c_str())) {
                ctx.logger.Warn(L"SetComputerNameExW(DnsHostname) returned error " + std::to_wstring(::GetLastError()));
            }
            // NetBIOS name is truncated to 15 characters if DNS name is longer
            const std::wstring netbios = newName.size() > 15 ? newName.substr(0, 15) : newName;
            ::SetComputerNameExW(ComputerNamePhysicalNetBIOS, netbios.c_str());

            SetRegSz(HKEY_LOCAL_MACHINE,
                     L"SYSTEM\\CurrentControlSet\\Control\\ComputerName\\ComputerName",
                     L"ComputerName", netbios);
            SetRegSz(HKEY_LOCAL_MACHINE,
                     L"SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters",
                     L"NV Hostname", newName);
            SetRegSz(HKEY_LOCAL_MACHINE,
                     L"SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters",
                     L"Hostname", newName);
        }
    }

    if (ctx.config.computerDescr.has_value()) {
        const std::wstring& descr = *ctx.config.computerDescr;
        ctx.logger.Info(L"Setting computer description to: " + descr +
                        std::wstring(ctx.config.dryRun ? L" [DRY-RUN]" : L""));
        if (!ctx.config.dryRun) {
            SetRegSz(HKEY_LOCAL_MACHINE,
                     L"SYSTEM\\CurrentControlSet\\Services\\LanmanServer\\Parameters",
                     L"srvcomment", descr);
        }
    }

    return ExitCode::Ok;
}

} // namespace winsidshift
