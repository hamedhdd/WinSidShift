#include "engine/Orchestrator.hpp"
#include "cli/CliParser.hpp"
#include "engine/ComputerNameMutator.hpp"
#include "engine/IdentifiersMutator.hpp"
#include "engine/MachineSidProvider.hpp"
#include "engine/NtfsAclMutator.hpp"
#include "engine/RegistrySidMutator.hpp"
#include "engine/StateStore.hpp"
#include "service/LogonBanner.hpp"

#include <iostream>
#include <sstream>

namespace winsidshift {

namespace {

std::vector<std::wstring> SplitArgs(const std::wstring& argsLine) {
    std::vector<std::wstring> out;
    std::wistringstream iss(argsLine);
    std::wstring token;
    while (iss >> token) {
        out.push_back(token);
    }
    return out;
}

} // namespace

Orchestrator::Orchestrator(
    ILogger& logger,
    IStateStore& stateStore,
    IServiceHost& serviceHost)
    : logger_(logger), stateStore_(stateStore), serviceHost_(serviceHost) {
    // Register default Phase 1 mutators in safe execution order (OCP)
    RegisterMutator(std::make_unique<RegistrySidMutator>());
    RegisterMutator(std::make_unique<NtfsAclMutator>());
    RegisterMutator(std::make_unique<ComputerNameMutator>());
    RegisterMutator(std::make_unique<IdentifiersMutator>());
}

void Orchestrator::RegisterMutator(std::unique_ptr<ISystemMutator> mutator) {
    if (mutator) {
        mutators_.push_back(std::move(mutator));
    }
}

std::wstring Orchestrator::SerializeConfigArgs(const Config& config) {
    std::wstring args;
    auto add = [&](const std::wstring& s) {
        if (!args.empty()) {
            args.push_back(L' ');
        }
        args += s;
    };

    if (config.mode == ActionMode::Revert) add(L"/REVERT");
    if (config.mode == ActionMode::Repeat) add(L"/REPEAT");
    if (config.finishAction == FinishAction::Reboot) add(L"/R");
    if (config.finishAction == FinishAction::Shutdown) add(L"/S");
    if (config.noSidChange) add(L"/NS");
    if (config.removeTracesAfter) add(L"/RMT");
    if (config.forceUnsupported) add(L"/FF");
    if (config.skipMachineGuid) add(L"/NMG");
    if (config.skipMachineId) add(L"/NMID");
    if (config.skipWsusId) add(L"/NW");
    if (config.skipDhcpv6Duid) add(L"/NDUID");
    if (config.skipMsdtcCid) add(L"/NCID");
    if (config.skipDeviceId) add(L"/NDI");
    if (config.forceGlobalDeviceId) add(L"/GDID");
    if (config.skipGlobalDeviceId) add(L"/NGDID");
    if (config.computerName.has_value()) add(L"/COMPNAME=" + *config.computerName);
    if (config.computerDescr.has_value()) add(L"/COMPDESCR=" + *config.computerDescr);
    if (!config.drivesFilter.empty()) add(L"/D=" + config.drivesFilter);
    if (!config.logFilePath.empty()) add(L"/LOG=" + config.logFilePath);
    return args;
}

ExitCode Orchestrator::ExecuteMutationPipeline(const Config& config, const Sid& oldSid, const Sid& newSid) {
    MutationContext ctx{ config, oldSid, newSid, logger_, {} };

    for (const auto& mutator : mutators_) {
        if (!mutator->ShouldRun(ctx)) {
            logger_.Info(L"Skipping stage: " + mutator->Name());
            continue;
        }
        logger_.Info(L"Executing stage: " + mutator->Name());
        const ExitCode rc = mutator->Execute(ctx);
        if (rc != ExitCode::Ok) {
            logger_.Error(L"Stage failed: " + mutator->Name() + L" (code " + std::to_wstring(ToInt(rc)) + L")");
            return rc;
        }
    }

    logger_.Info(L"=== Summary ===");
    logger_.Info(L"  Old Machine SID       : " + oldSid.ToString());
    logger_.Info(L"  New Machine SID       : " + newSid.ToString());
    logger_.Info(L"  Registry keys scanned : " + std::to_wstring(ctx.stats.registryKeysScanned));
    logger_.Info(L"  Registry vals updated : " + std::to_wstring(ctx.stats.registryValuesUpdated));
    logger_.Info(L"  Registry ACLs updated : " + std::to_wstring(ctx.stats.registryAclsUpdated));
    logger_.Info(L"  Registry keys renamed : " + std::to_wstring(ctx.stats.registryKeysRenamed));
    logger_.Info(L"  NTFS objects scanned  : " + std::to_wstring(ctx.stats.ntfsObjectsScanned));
    logger_.Info(L"  NTFS ACLs updated     : " + std::to_wstring(ctx.stats.ntfsAclsUpdated));
    logger_.Info(L"  Identifiers reset     : " + std::to_wstring(ctx.stats.identifiersReset));
    logger_.Info(L"  Non-fatal errors      : " + std::to_wstring(ctx.stats.errorsEncountered));
    return ExitCode::Ok;
}

ExitCode Orchestrator::Run(const Config& config, const std::wstring& executablePath) {
    for (const auto& warn : config.parseWarnings) {
        logger_.Warn(warn);
    }

    // Immediate maintenance modes
    if (config.mode == ActionMode::ClearMessage) {
        const auto saved = stateStore_.Load();
        return LogonBanner::Restore(saved, logger_) ? ExitCode::Ok : ExitCode::SystemError;
    }

    if (config.mode == ActionMode::RemoveTracesNow) {
        logger_.Info(L"Removing WinSidShift state traces (HKLM\\Software\\WinSidShift)...");
        if (!stateStore_.Clear()) {
            logger_.Error(L"Failed to clear WinSidShift state store.");
            return ExitCode::SystemError;
        }
        logger_.Info(L"Traces removed. /REVERT is no longer possible for prior runs.");
        return ExitCode::Ok;
    }

    // Pre-flight checks
    const ExitCode preRc = preFlight_.RunAll(config, logger_);
    if (preRc != ExitCode::Ok) {
        return preRc;
    }

    // Determine Old and New Machine SIDs
    Sid oldSid;
    Sid newSid;

    if (config.mode == ActionMode::Revert || config.mode == ActionMode::Repeat) {
        const auto saved = stateStore_.Load();
        if (!saved.has_value() || saved->oldSid.empty() || saved->newSid.empty()) {
            logger_.Error(L"No previous WinSidShift operation found in state store.");
            return ExitCode::NoPreviousChange;
        }
        auto parsedOld = Sid::FromString(saved->oldSid);
        auto parsedNew = Sid::FromString(saved->newSid);
        if (!parsedOld.has_value() || !parsedNew.has_value()) {
            logger_.Error(L"Saved SID state is corrupted.");
            return ExitCode::InvalidSid;
        }
        if (config.mode == ActionMode::Revert) {
            // Swap: revert from newSid back to oldSid
            oldSid = *parsedNew;
            newSid = *parsedOld;
            logger_.Info(L"Prepared /REVERT: " + oldSid.ToString() + L" -> " + newSid.ToString());
        } else {
            // Repeat: re-apply oldSid -> newSid
            oldSid = *parsedOld;
            newSid = *parsedNew;
            logger_.Info(L"Prepared /REPEAT: " + oldSid.ToString() + L" -> " + newSid.ToString());
        }
    } else {
        auto currentSid = MachineSidProvider::GetCurrentMachineSid();
        if (!currentSid.has_value() || !currentSid->IsMachineDomainSid()) {
            logger_.Error(L"Failed to query current machine SID from LSA.");
            return ExitCode::SystemError;
        }
        oldSid = *currentSid;

        if (config.noSidChange) {
            newSid = oldSid;
        } else if (config.explicitSid.has_value()) {
            auto explicitParsed = Sid::FromString(*config.explicitSid);
            if (!explicitParsed.has_value()) {
                return ExitCode::InvalidSid;
            }
            newSid = *explicitParsed;
        } else {
            auto generated = Sid::GenerateRandomMachineSid();
            if (!generated.has_value()) {
                logger_.Error(L"Failed to generate random machine SID.");
                return ExitCode::SystemError;
            }
            newSid = *generated;
        }
    }

    logger_.Info(L"Current Machine SID : " + oldSid.ToString());
    logger_.Info(L"Target Machine SID  : " + newSid.ToString());
    if (config.computerName.has_value()) {
        logger_.Info(L"Target Computer Name: " + *config.computerName);
    }

    // Dry-run executes directly in-process with zero mutations
    if (config.dryRun) {
        logger_.Info(L"Running in /DRYRUN simulation mode (no system state will be modified).");
        return ExecuteMutationPipeline(config, oldSid, newSid);
    }

    // Confirmation prompt unless /F is specified
    if (!config.forceNoPrompt) {
        std::wcout << L"\nWARNING: WinSidShift will log you off, change the machine SID in the background,\n"
                   << L"and " << (config.finishAction == FinishAction::Reboot ? L"REBOOT" : L"SHUT DOWN")
                   << L" this computer when finished.\n"
                   << L"Ensure you have a verified full disk backup before continuing.\n"
                   << L"Type YES to proceed: ";
        std::wstring answer;
        std::getline(std::wcin, answer);
        if (answer != L"YES") {
            logger_.Info(L"Operation cancelled by user.");
            return ExitCode::Interrupted;
        }
    }

    // Persist state before launching background service
    OperationState state;
    if (auto existing = stateStore_.Load(); existing.has_value()) {
        state = *existing;
    }
    state.oldSid = oldSid.ToString();
    state.newSid = newSid.ToString();
    state.status = L"InProgress";
    state.oldComputerName = MachineSidProvider::GetCurrentComputerName();
    state.newComputerName = config.computerName.value_or(state.oldComputerName);
    state.startedUtc = RegistryStateStore::CurrentUtcIso8601();
    state.pendingArgs = SerializeConfigArgs(config);

    LogonBanner::Activate(state, logger_);
    if (!stateStore_.Save(state)) {
        logger_.Error(L"Failed to save operation state to HKLM\\Software\\WinSidShift.");
        LogonBanner::Restore(state, logger_);
        return ExitCode::SystemError;
    }

    // Hand off execution to temporary LocalSystem service (needed for SAM/SECURITY hive writes)
    return serviceHost_.InstallAndLaunchWorker(executablePath, L"/SERVICE", logger_);
}

ExitCode Orchestrator::RunServiceWorker() {
    logger_.Info(L"WinSidShift service worker started as LocalSystem.");

    // Enable required privileges in the service token
    PrivilegeCheck::EnablePrivilege(SE_BACKUP_NAME);
    PrivilegeCheck::EnablePrivilege(SE_RESTORE_NAME);
    PrivilegeCheck::EnablePrivilege(SE_SECURITY_NAME);
    PrivilegeCheck::EnablePrivilege(SE_TAKE_OWNERSHIP_NAME);
    PrivilegeCheck::EnablePrivilege(SE_SHUTDOWN_NAME);

    auto stateOpt = stateStore_.Load();
    if (!stateOpt.has_value()) {
        logger_.Error(L"Service worker could not load saved state from HKLM\\Software\\WinSidShift.");
        serviceHost_.UninstallService(logger_);
        return ExitCode::NoPreviousChange;
    }
    OperationState state = *stateOpt;

    // Reconstruct Config from saved PendingArgs
    auto parsed = CliParser::Parse(SplitArgs(state.pendingArgs));
    Config config = parsed.config;
    config.forceNoPrompt = true;

    auto oldSidOpt = Sid::FromString(state.oldSid);
    auto newSidOpt = Sid::FromString(state.newSid);
    if (!oldSidOpt.has_value() || !newSidOpt.has_value()) {
        logger_.Error(L"Invalid saved SIDs in service worker.");
        LogonBanner::Restore(state, logger_);
        serviceHost_.UninstallService(logger_);
        return ExitCode::InvalidSid;
    }

    // Log off interactive sessions so user hives are flushed and idle
    serviceHost_.LogoffInteractiveUsers(logger_);

    // Execute all registered mutators
    const ExitCode rc = ExecuteMutationPipeline(config, *oldSidOpt, *newSidOpt);

    state.completedUtc = RegistryStateStore::CurrentUtcIso8601();
    state.status = (rc == ExitCode::Ok)
        ? (config.mode == ActionMode::Revert ? L"Reverted" : L"Completed")
        : L"Failed";
    stateStore_.Save(state);

    // Restore logon banner
    LogonBanner::Restore(state, logger_);

    // Optionally remove traces if /RMT was requested
    if (rc == ExitCode::Ok && config.removeTracesAfter) {
        stateStore_.Clear();
    }

    // Remove temporary service
    serviceHost_.UninstallService(logger_);

    // Reboot or shut down
    if (rc == ExitCode::Ok) {
        serviceHost_.TriggerPowerAction(config.finishAction, logger_);
    }

    return rc;
}

} // namespace winsidshift
