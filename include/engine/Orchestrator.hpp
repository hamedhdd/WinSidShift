#pragma once

#include "core/Interfaces.hpp"
#include "preflight/PreFlightChecks.hpp"

#include <memory>
#include <vector>

namespace winsidshift {

// Coordinates the full WinSidShift lifecycle:
// - Utility modes (/CLEARMSG, /RMTNOW)
// - Interactive pre-flight checks, confirmation, state persistence, and service handoff
// - /DRYRUN simulation directly in-process
// - /SERVICE LocalSystem background execution (/REVERT, /REPEAT, normal)
class Orchestrator {
public:
    Orchestrator(
        ILogger& logger,
        IStateStore& stateStore,
        IServiceHost& serviceHost);

    void RegisterMutator(std::unique_ptr<ISystemMutator> mutator);

    ExitCode Run(const Config& config, const std::wstring& executablePath);
    ExitCode RunServiceWorker();

private:
    ExitCode ExecuteMutationPipeline(const Config& config, const Sid& oldSid, const Sid& newSid);
    static std::wstring SerializeConfigArgs(const Config& config);

    ILogger& logger_;
    IStateStore& stateStore_;
    IServiceHost& serviceHost_;
    PreFlightRunner preFlight_;
    std::vector<std::unique_ptr<ISystemMutator>> mutators_;
};

} // namespace winsidshift
