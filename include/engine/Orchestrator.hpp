#pragma once

#include "core/Interfaces.hpp"
#include "preflight/PreFlightChecks.hpp"

#include <memory>
#include <vector>

namespace winsidshift {

// Coordinates the full WinSidShift lifecycle:
// - Utility modes (/CLEARMSG, /RMTNOW)
// - Interactive pre-flight checks, confirmation, structured state persistence, and service handoff
// - /DRYRUN simulation directly in-process
// - /SERVICE LocalSystem background execution (/REVERT, /REPEAT, normal)
class Orchestrator {
public:
    Orchestrator(
        ILogger& logger,
        IStateStore& stateStore,
        IServiceHost& serviceHost,
        bool registerDefaults = true);

    void RegisterMutator(std::unique_ptr<ISystemMutator> mutator);
    void ClearPreFlightChecks();

    ExitCode Run(const Config& config, const std::wstring& executablePath);
    ExitCode RunServiceWorker();

    // Helper for reading current MachineGuid / MachineId before mutation.
    static std::wstring ReadCurrentMachineGuid();
    static std::wstring ReadCurrentMachineId();

private:
    ExitCode ExecuteMutationPipeline(
        const Config& config,
        const Sid& oldSid,
        const Sid& newSid,
        const std::optional<std::wstring>& restoreGuid,
        const std::optional<std::wstring>& restoreId,
        MutationStats& statsOut);

    ILogger& logger_;
    IStateStore& stateStore_;
    IServiceHost& serviceHost_;
    PreFlightRunner preFlight_;
    std::vector<std::unique_ptr<ISystemMutator>> mutators_;
};

} // namespace winsidshift
