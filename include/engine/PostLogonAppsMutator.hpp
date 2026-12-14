#pragma once

#include "core/Interfaces.hpp"

#include <string>
#include <vector>

namespace winsidshift {

// Registers an auto-expiring (30-day) per-user logon Scheduled Task (\WinSidShift_PostLogon)
// that runs once per user on first logon after a SID change (unless /NPP is set) to
// re-register Windows Security Center (Microsoft.SecHealthUI) and ONLY that user's own
// Store/UWP/Inbox apps for their new SID (skipping IsFramework packages).
// Supports /RESETALLAPPS, /RESETAPPS=<list>, and /RESETAPPSFILE=<file>.
class PostLogonAppsMutator final : public ISystemMutator {
public:
    std::wstring Name() const override { return L"Post-Logon UWP / Store App Repair Scheduler"; }
    bool ShouldRun(const MutationContext& ctx) const override;
    ExitCode Execute(MutationContext& ctx) override;

    // Removes \WinSidShift_PostLogon and staged postlogon.ps1 (called on /RMTNOW).
    static bool Cleanup(ILogger& logger);

    // Pure unit-testable builder for the PowerShell post-logon repair script.
    static std::wstring BuildPostLogonScript(
        const std::wstring& versionTag,
        const std::wstring& oldMachineSid,
        const std::wstring& newMachineSid,
        bool resetAllApps,
        const std::wstring& resetAppsFilter);

    // Validates and parses a semicolon-separated /RESETAPPS= filter into safe tokens.
    static std::vector<std::wstring> ParseFilterTokens(const std::wstring& filterList);
};

} // namespace winsidshift
