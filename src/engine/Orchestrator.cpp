#include "engine/Orchestrator.hpp"
#include "core/WinHandle.hpp"
#include "engine/ComputerNameMutator.hpp"
#include "engine/IdentifiersMutator.hpp"
#include "engine/MachineSidProvider.hpp"
#include "engine/NtfsAclMutator.hpp"
#include "engine/PostLogonAppsMutator.hpp"
#include "engine/RegistrySidMutator.hpp"
#include "engine/StateStore.hpp"

#include <windows.h>
#include <iostream>
#include <vector>

namespace winsidshift {

namespace {

std::wstring ReadRegSzHelper(HKEY root, const wchar_t* subKey, const wchar_t* valueName) {
    HKEY raw = nullptr;
    if (::RegOpenKeyExW(root, subKey, 0, KEY_READ | KEY_WOW64_64KEY, &raw) != ERROR_SUCCESS) {
        return {};
    }
    UniqueRegKey guard(raw);
    DWORD type = 0;
    DWORD size = 0;
    if (::RegQueryValueExW(guard.get(), valueName, nullptr, &type, nullptr, &size) != ERROR_SUCCESS ||
        type != REG_SZ || size < sizeof(wchar_t)) {
        return {};
    }
    std::vector<wchar_t> buf((size / sizeof(wchar_t)) + 1, L'\0');
    if (::RegQueryValueExW(guard.get(), valueName, nullptr, &type,
                           reinterpret_cast<LPBYTE>(buf.data()), &size) != ERROR_SUCCESS) {
        return {};
    }
    return std::wstring(buf.data());
}

} // namespace

Orchestrator::Orchestrator(
    ILogger& logger,
    IStateStore& stateStore,
    IServiceHost& serviceHost,
    ILogonBanner& logonBanner,
    bool registerDefaults)
    : logger_(logger), stateStore_(stateStore), serviceHost_(serviceHost), logonBanner_(logonBanner) {
    if (registerDefaults) {
        RegisterMutator(std::make_unique<RegistrySidMutator>());
        RegisterMutator(std::make_unique<NtfsAclMutator>());
        RegisterMutator(std::make_unique<ComputerNameMutator>());
        RegisterMutator(std::make_unique<IdentifiersMutator>());
        RegisterMutator(std::make_unique<PostLogonAppsMutator>());
    }
}

void Orchestrator::RegisterMutator(std::unique_ptr<ISystemMutator> mutator) {
    if (mutator) {
        mutators_.push_back(std::move(mutator));
    }
}

void Orchestrator::ClearPreFlightChecks() {
    preFlight_.Clear();
}

std::wstring Orchestrator::ReadCurrentMachineGuid() {
    return ReadRegSzHelper(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Cryptography", L"MachineGuid");
}

std::wstring Orchestrator::ReadCurrentMachineId() {
    return ReadRegSzHelper(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\SQMClient", L"MachineId");
}

ExitCode Orchestrator::ExecuteMutationPipeline(
    const Config& config,
    const Sid& oldSid,
    const Sid& newSid,
    const std::optional<std::wstring>& restoreGuid,
    const std::optional<std::wstring>& restoreId,
    MutationStats& statsOut) {
    MutationContext ctx{ config, oldSid, newSid, logger_, {}, restoreGuid, restoreId };

    for (const auto& mutator : mutators_) {
        if (!mutator->ShouldRun(ctx)) {
            logger_.Info(L"Skipping stage: " + mutator->Name());
            continue;
        }
        logger_.Info(L"Executing stage: " + mutator->Name());
        const ExitCode rc = mutator->Execute(ctx);
        if (rc != ExitCode::Ok) {
            statsOut = ctx.stats;
            logger_.Error(L"Stage failed: " + mutator->Name() + L" (code " + std::to_wstring(ToInt(rc)) + L")");
            return rc;
        }
    }

    statsOut = ctx.stats;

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
    logger_.Info(L"  Errors encountered    : " + std::to_wstring(ctx.stats.errorsEncountered));

    if (ctx.stats.errorsEncountered > 0) {
        logger_.Warn(L"Completed with " + std::to_wstring(ctx.stats.errorsEncountered) +
                     L" error(s). Inspect the log before removing recovery traces.");
    }
    return ExitCode::Ok;
}

ExitCode Orchestrator::Run(const Config& config, const std::wstring& executablePath) {
    for (const auto& warn : config.parseWarnings) {
        logger_.Warn(warn);
    }

    // Immediate maintenance modes
    if (config.mode == ActionMode::ClearMessage) {
        const auto saved = stateStore_.Load();
        return logonBanner_.Restore(saved, logger_) ? ExitCode::Ok : ExitCode::SystemError;
    }

    if (config.mode == ActionMode::RemoveTracesNow) {
        logger_.Info(L"Removing WinSidShift state traces (HKLM\\Software\\WinSidShift) and post-logon task...");
        RegistrySidMutator::RestoreSearchServiceIfSaved(logger_);
        PostLogonAppsMutator::Cleanup(logger_);
        if (!stateStore_.Clear()) {
            logger_.Error(L"Failed to clear WinSidShift state store.");
            return ExitCode::SystemError;
        }
        logger_.Info(L"Traces removed. /REVERT is no longer possible for prior runs.");
        return ExitCode::Ok;
    }

    // Pre-flight checks (strictly read-only)
    const ExitCode preRc = preFlight_.RunAll(config, logger_);
    if (preRc != ExitCode::Ok) {
        return preRc;
    }

    Sid oldSid;
    Sid newSid;
    Config effectiveConfig = config;
    std::optional<std::wstring> restoreGuid;
    std::optional<std::wstring> restoreId;

    const auto existingState = stateStore_.Load();

    if (config.mode == ActionMode::Revert || config.mode == ActionMode::Repeat) {
        if (!existingState.has_value() || existingState->oldSid.empty() || existingState->newSid.empty()) {
            logger_.Error(L"No previous WinSidShift operation found in state store.");
            return ExitCode::NoPreviousChange;
        }
        auto parsedOld = Sid::FromString(existingState->oldSid);
        auto parsedNew = Sid::FromString(existingState->newSid);
        if (!parsedOld.has_value() || !parsedNew.has_value()) {
            logger_.Error(L"Saved SID state is corrupted.");
            return ExitCode::InvalidSid;
        }
        if (config.mode == ActionMode::Revert) {
            oldSid = *parsedNew;
            newSid = *parsedOld;
            if (!effectiveConfig.computerName.has_value() &&
                !existingState->oldComputerName.empty() &&
                existingState->oldComputerName != existingState->newComputerName) {
                effectiveConfig.computerName = existingState->oldComputerName;
            }
            if (!existingState->savedMachineGuid.empty()) {
                restoreGuid = existingState->savedMachineGuid;
            }
            if (!existingState->savedMachineId.empty()) {
                restoreId = existingState->savedMachineId;
            }
            logger_.Info(L"Prepared /REVERT: " + oldSid.ToString() + L" -> " + newSid.ToString());
        } else {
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
    if (effectiveConfig.computerName.has_value()) {
        logger_.Info(L"Target Computer Name: " + *effectiveConfig.computerName);
    }

    // Dry-run executes directly in-process with zero mutations
    if (effectiveConfig.dryRun) {
        logger_.Info(L"Running in /DRYRUN simulation mode (no system state will be modified).");
        if (!serviceHost_.IsRunningAsSystem()) {
            logger_.Warn(L"Note: /DRYRUN is running in-process (not as NT AUTHORITY\\SYSTEM). "
                         L"Unloaded offline user hives (NTUSER.DAT/UsrClass.dat) are listed rather than mounted, "
                         L"and any hives/files restricted to SYSTEM will be reported as unreadable.");
        }
        MutationStats stats{};
        return ExecuteMutationPipeline(effectiveConfig, oldSid, newSid, restoreGuid, restoreId, stats);
    }

    // Confirmation prompt unless /F is specified
    if (!effectiveConfig.forceNoPrompt) {
        std::wcout << L"\nWARNING: WinSidShift will log you off, change the machine SID in the background,\n"
                   << L"and " << (effectiveConfig.finishAction == FinishAction::Reboot ? L"REBOOT" : L"SHUT DOWN")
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

    // Persist structured state before launching background service.
    // Preserve prior OldSid/NewSid revert info when running /NS (name-only) so we never clobber it.
    OperationState state = existingState.value_or(OperationState{});
    if (!effectiveConfig.noSidChange) {
        if (effectiveConfig.mode == ActionMode::Normal) {
            state.oldSid = oldSid.ToString();
            state.newSid = newSid.ToString();
            state.oldComputerName = MachineSidProvider::GetCurrentComputerName();
            state.newComputerName = effectiveConfig.computerName.value_or(state.oldComputerName);
            state.savedMachineGuid = ReadCurrentMachineGuid();
            state.savedMachineId = ReadCurrentMachineId();
        }
    } else if (state.oldSid.empty()) {
        state.oldSid = oldSid.ToString();
        state.newSid = newSid.ToString();
    }

    state.status = L"InProgress";
    state.startedUtc = RegistryStateStore::CurrentUtcIso8601();
    state.hasPendingConfig = true;
    state.pendingConfig = effectiveConfig;

    logonBanner_.Activate(state, logger_);
    if (!stateStore_.Save(state)) {
        logger_.Error(L"Failed to save operation state to HKLM\\Software\\WinSidShift.");
        logonBanner_.Restore(state, logger_);
        return ExitCode::SystemError;
    }

    return serviceHost_.InstallAndLaunchWorker(executablePath, L"/SERVICE", logger_);
}

ExitCode Orchestrator::RunServiceWorker() {
    logger_.Info(L"WinSidShift service worker started as LocalSystem.");

    auto stateOpt = stateStore_.Load();

    std::vector<std::wstring> missingPrivs;
    if (!serviceHost_.EnableWorkerPrivileges(missingPrivs)) {
        std::wstring joined;
        for (std::size_t i = 0; i < missingPrivs.size(); ++i) {
            if (i > 0) {
                joined += L", ";
            }
            joined += missingPrivs[i];
        }
        logger_.Error(L"LocalSystem worker is missing required privilege(s): " +
                      (joined.empty() ? L"(unknown)" : joined) +
                      L". Aborting before modifying the system.");
        if (stateOpt.has_value()) {
            stateOpt->status = L"Failed";
            stateOpt->hasPendingConfig = false;
            stateStore_.Save(*stateOpt);
        }
        logonBanner_.Restore(stateOpt, logger_);
        serviceHost_.UninstallService(logger_);
        return ExitCode::NotAdministrator;
    }

    if (!stateOpt.has_value() || !stateOpt->hasPendingConfig) {
        logger_.Error(L"Service worker could not load structured pending configuration from state store.");
        logonBanner_.Restore(stateOpt, logger_);
        serviceHost_.UninstallService(logger_);
        return ExitCode::NoPreviousChange;
    }
    OperationState state = *stateOpt;
    Config config = state.pendingConfig;
    config.forceNoPrompt = true;

    auto savedOldOpt = Sid::FromString(state.oldSid);
    auto savedNewOpt = Sid::FromString(state.newSid);
    if (!savedOldOpt.has_value() || !savedNewOpt.has_value()) {
        logger_.Error(L"Invalid saved SIDs in service worker.");
        state.status = L"Failed";
        state.hasPendingConfig = false;
        stateStore_.Save(state);
        logonBanner_.Restore(state, logger_);
        serviceHost_.UninstallService(logger_);
        return ExitCode::InvalidSid;
    }

    Sid runOldSid = (config.mode == ActionMode::Revert) ? *savedNewOpt : *savedOldOpt;
    Sid runNewSid = (config.mode == ActionMode::Revert) ? *savedOldOpt : *savedNewOpt;

    std::optional<std::wstring> restoreGuid;
    std::optional<std::wstring> restoreId;
    if (config.mode == ActionMode::Revert) {
        if (!state.savedMachineGuid.empty()) restoreGuid = state.savedMachineGuid;
        if (!state.savedMachineId.empty())   restoreId = state.savedMachineId;
    }

    serviceHost_.LogoffInteractiveUsers(logger_);

    MutationStats stats{};
    const ExitCode rc = ExecuteMutationPipeline(config, runOldSid, runNewSid, restoreGuid, restoreId, stats);

    state.completedUtc = RegistryStateStore::CurrentUtcIso8601();
    state.hasPendingConfig = false;
    if (rc != ExitCode::Ok) {
        state.status = L"Failed";
    } else if (stats.errorsEncountered > 0) {
        state.status = L"CompletedWithErrors";
    } else {
        state.status = (config.mode == ActionMode::Revert) ? L"Reverted" : L"Completed";
    }
    stateStore_.Save(state);

    logonBanner_.Restore(state, logger_);
    RegistrySidMutator::RestoreSearchServiceIfSaved(logger_);

    if (rc == ExitCode::Ok && stats.errorsEncountered == 0 && config.removeTracesAfter) {
        stateStore_.Clear();
    }

    serviceHost_.UninstallService(logger_);

    if (rc == ExitCode::Ok) {
        serviceHost_.TriggerPowerAction(config.finishAction, logger_);
    }

    return (rc == ExitCode::Ok && stats.errorsEncountered > 0) ? ExitCode::GeneralError : rc;
}

} // namespace winsidshift
