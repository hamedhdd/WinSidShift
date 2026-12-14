#pragma once

#include "core/Interfaces.hpp"

#include <memory>
#include <vector>

namespace winsidshift {

struct PrivilegeEvaluationInput {
    bool isElevated = false;
    bool canCreateService = false;
    bool isDryRun = false;
    std::vector<std::wstring> missingWorkerPrivs;
};

class PrivilegeCheck final : public IPreFlightCheck {
public:
    std::wstring Name() const override { return L"Privilege & Elevation Check"; }
    PreFlightResult Evaluate(const Config& config, ILogger& logger) override;

    static bool EnablePrivilege(const wchar_t* privilegeName);
    static bool EnableAllWorkerPrivileges(std::vector<std::wstring>* missingOut = nullptr);
    static bool HasServiceCreationAccess();
    static PreFlightResult EvaluatePolicy(const PrivilegeEvaluationInput& input);
};

class ArchitectureCheck final : public IPreFlightCheck {
public:
    std::wstring Name() const override { return L"Architecture Check"; }
    PreFlightResult Evaluate(const Config& config, ILogger& logger) override;
};

class DomainControllerCheck final : public IPreFlightCheck {
public:
    std::wstring Name() const override { return L"Domain Controller Check"; }
    PreFlightResult Evaluate(const Config& config, ILogger& logger) override;
};

class MultiUserCheck final : public IPreFlightCheck {
public:
    std::wstring Name() const override { return L"Multi-User Session Check"; }
    PreFlightResult Evaluate(const Config& config, ILogger& logger) override;
};

class PendingRebootCheck final : public IPreFlightCheck {
public:
    std::wstring Name() const override { return L"Pending Reboot Check"; }
    PreFlightResult Evaluate(const Config& config, ILogger& logger) override;
};

class UcpdCheck final : public IPreFlightCheck {
public:
    std::wstring Name() const override { return L"UCPD Driver Check"; }
    PreFlightResult Evaluate(const Config& config, ILogger& logger) override;
};

class BitLockerCheck final : public IPreFlightCheck {
public:
    std::wstring Name() const override { return L"BitLocker Protection Check"; }
    PreFlightResult Evaluate(const Config& config, ILogger& logger) override;
};

class AntivirusCheck final : public IPreFlightCheck {
public:
    std::wstring Name() const override { return L"Real-Time Antivirus Check"; }
    PreFlightResult Evaluate(const Config& config, ILogger& logger) override;
};

class PreFlightRunner {
public:
    PreFlightRunner();
    void RegisterCheck(std::unique_ptr<IPreFlightCheck> check);
    void Clear() { checks_.clear(); }

    // Returns ExitCode::Ok if all checks pass (or only warnings in /DRYRUN or /FF).
    ExitCode RunAll(const Config& config, ILogger& logger) const;

private:
    std::vector<std::unique_ptr<IPreFlightCheck>> checks_;
};

} // namespace winsidshift
