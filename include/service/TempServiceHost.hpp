#pragma once

#include "core/Interfaces.hpp"

#include <functional>
#include <string>

namespace winsidshift {

class TempServiceHost final : public IServiceHost {
public:
    static constexpr const wchar_t* kServiceName = L"WinSidShiftSvc";
    static constexpr const wchar_t* kDisplayName = L"WinSidShift Temporary SID Change Service";

    bool IsRunningAsSystem() const override;
    bool EnableWorkerPrivileges(std::vector<std::wstring>& missingPrivs) const override;
    ExitCode InstallAndLaunchWorker(const std::wstring& exePath, const std::wstring& workerArgs, ILogger& logger) override;
    bool UninstallService(ILogger& logger) override;
    void LogoffInteractiveUsers(ILogger& logger) override;
    bool TriggerPowerAction(FinishAction action, ILogger& logger) override;

    // Entry point invoked by main() when launched by the Windows SCM with /SERVICE.
    static int RunServiceDispatcher(std::function<ExitCode()> workerCallback);
};

} // namespace winsidshift
