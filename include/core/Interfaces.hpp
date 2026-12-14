#pragma once

#include "core/Config.hpp"
#include "core/ExitCode.hpp"
#include "core/Sid.hpp"

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace winsidshift {

enum class LogLevel {
    Debug,
    Info,
    Warn,
    Error
};

// DIP: Abstract logging interface so core engine has no direct console/file coupling.
class ILogger {
public:
    virtual ~ILogger() = default;
    virtual void Log(LogLevel level, const std::wstring& message) = 0;

    void Debug(const std::wstring& msg) { Log(LogLevel::Debug, msg); }
    void Info(const std::wstring& msg) { Log(LogLevel::Info, msg); }
    void Warn(const std::wstring& msg) { Log(LogLevel::Warn, msg); }
    void Error(const std::wstring& msg) { Log(LogLevel::Error, msg); }
};

struct PreFlightResult {
    bool passed = true;
    ExitCode exitCode = ExitCode::Ok;
    std::wstring checkName;
    std::wstring message;
    bool isWarningOnly = false;
};

// OCP & SRP: Each pre-flight safety check is an independent component.
class IPreFlightCheck {
public:
    virtual ~IPreFlightCheck() = default;
    virtual std::wstring Name() const = 0;
    virtual PreFlightResult Evaluate(const Config& config, ILogger& logger) = 0;
};

struct OperationState {
    std::wstring oldSid;
    std::wstring newSid;
    std::wstring status; // "InProgress", "Completed", "CompletedWithErrors", "Reverted", "Failed"
    std::wstring oldComputerName;
    std::wstring newComputerName;
    std::wstring startedUtc;
    std::wstring completedUtc;
    std::wstring savedLegalNoticeCaption;
    std::wstring savedLegalNoticeText;

    // Saved original machine identifiers for /REVERT restoration
    std::wstring savedMachineGuid;
    std::wstring savedMachineId;

    // Structured handoff config (stored as individual typed registry values — no whitespace splitting)
    bool hasPendingConfig = false;
    Config pendingConfig;
};

// DIP: Persistent state store (HKLM\Software\WinSidShift).
class IStateStore {
public:
    virtual ~IStateStore() = default;
    virtual std::optional<OperationState> Load() const = 0;
    virtual bool Save(const OperationState& state) = 0;
    virtual bool Clear() = 0;
    virtual bool Exists() const = 0;
};

struct MutationStats {
    std::uint64_t registryKeysScanned = 0;
    std::uint64_t registryKeysRenamed = 0;
    std::uint64_t registryValuesUpdated = 0;
    std::uint64_t registryAclsUpdated = 0;
    std::uint64_t ntfsObjectsScanned = 0;
    std::uint64_t ntfsAclsUpdated = 0;
    std::uint64_t identifiersReset = 0;
    std::uint64_t errorsEncountered = 0;
};

struct MutationContext {
    const Config& config;
    Sid oldMachineSid;
    Sid newMachineSid;
    ILogger& logger;
    MutationStats stats;
    std::optional<std::wstring> restoreMachineGuid;
    std::optional<std::wstring> restoreMachineId;
};

// OCP & SRP: Each mutation stage implements ISystemMutator.
class ISystemMutator {
public:
    virtual ~ISystemMutator() = default;
    virtual std::wstring Name() const = 0;
    virtual bool ShouldRun(const MutationContext& ctx) const = 0;
    virtual ExitCode Execute(MutationContext& ctx) = 0;
};

// DIP: Logon-screen warning banner abstraction (prevents tests from touching HKLM).
class ILogonBanner {
public:
    virtual ~ILogonBanner() = default;
    virtual bool Activate(OperationState& state, ILogger& logger) = 0;
    virtual bool Restore(const std::optional<OperationState>& state, ILogger& logger) = 0;
};

// DIP: Service host abstraction for LocalSystem background execution.
class IServiceHost {
public:
    virtual ~IServiceHost() = default;
    virtual bool IsRunningAsSystem() const = 0;
    virtual bool EnableWorkerPrivileges(std::vector<std::wstring>& missingPrivs) const = 0;
    virtual ExitCode InstallAndLaunchWorker(const std::wstring& exePath, const std::wstring& workerArgs, ILogger& logger) = 0;
    virtual bool UninstallService(ILogger& logger) = 0;
    virtual void LogoffInteractiveUsers(ILogger& logger) = 0;
    virtual bool TriggerPowerAction(FinishAction action, ILogger& logger) = 0;
};

} // namespace winsidshift
