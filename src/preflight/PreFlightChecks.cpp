#include "preflight/PreFlightChecks.hpp"
#include "core/WinHandle.hpp"

#include <windows.h>
#include <comdef.h>
#include <dsrole.h>
#include <wbemidl.h>
#include <wtsapi32.h>
#include <set>

namespace winsidshift {

namespace {

bool RegistryKeyExists(HKEY root, const wchar_t* subKey) {
    HKEY key = nullptr;
    if (::RegOpenKeyExW(root, subKey, 0, KEY_READ | KEY_WOW64_64KEY, &key) == ERROR_SUCCESS) {
        ::RegCloseKey(key);
        return true;
    }
    return false;
}

bool ReadRegDword(HKEY root, const wchar_t* subKey, const wchar_t* valueName, DWORD& outVal) {
    HKEY key = nullptr;
    if (::RegOpenKeyExW(root, subKey, 0, KEY_READ | KEY_WOW64_64KEY, &key) != ERROR_SUCCESS) {
        return false;
    }
    UniqueRegKey guard(key);
    DWORD type = 0;
    DWORD size = sizeof(DWORD);
    if (::RegQueryValueExW(key, valueName, nullptr, &type, reinterpret_cast<LPBYTE>(&outVal), &size) != ERROR_SUCCESS) {
        return false;
    }
    return type == REG_DWORD;
}

bool IsElevatedProcess() {
    HANDLE rawToken = nullptr;
    if (!::OpenProcessToken(::GetCurrentProcess(), TOKEN_QUERY, &rawToken)) {
        return false;
    }
    UniqueHandle token(rawToken);
    TOKEN_ELEVATION elev{};
    DWORD retLen = 0;
    if (!::GetTokenInformation(token.get(), TokenElevation, &elev, sizeof(elev), &retLen)) {
        return false;
    }
    return elev.TokenIsElevated != 0;
}

} // namespace

bool PrivilegeCheck::EnablePrivilege(const wchar_t* privilegeName) {
    HANDLE rawToken = nullptr;
    if (!::OpenProcessToken(::GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &rawToken)) {
        return false;
    }
    UniqueHandle token(rawToken);

    LUID luid{};
    if (!::LookupPrivilegeValueW(nullptr, privilegeName, &luid)) {
        return false;
    }

    TOKEN_PRIVILEGES tp{};
    tp.PrivilegeCount = 1;
    tp.Privileges[0].Luid = luid;
    tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;

    ::SetLastError(ERROR_SUCCESS);
    if (!::AdjustTokenPrivileges(token.get(), FALSE, &tp, sizeof(tp), nullptr, nullptr)) {
        return false;
    }
    return ::GetLastError() == ERROR_SUCCESS;
}

bool PrivilegeCheck::EnableAllWorkerPrivileges(std::vector<std::wstring>* missingOut) {
    static constexpr const wchar_t* kWorkerPrivs[] = {
        SE_BACKUP_NAME,
        SE_RESTORE_NAME,
        SE_SECURITY_NAME,
        SE_TAKE_OWNERSHIP_NAME,
        SE_SHUTDOWN_NAME
    };

    if (missingOut != nullptr) {
        missingOut->clear();
    }

    bool allEnabled = true;
    for (const wchar_t* priv : kWorkerPrivs) {
        if (!EnablePrivilege(priv)) {
            allEnabled = false;
            if (missingOut != nullptr) {
                missingOut->emplace_back(priv);
            }
        }
    }
    return allEnabled;
}

bool PrivilegeCheck::HasServiceCreationAccess() {
    UniqueScHandle scm(::OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CREATE_SERVICE | SC_MANAGER_CONNECT));
    return scm != nullptr;
}

PreFlightResult PrivilegeCheck::EvaluatePolicy(const PrivilegeEvaluationInput& input) {
    PreFlightResult res;
    res.checkName = L"Privilege & Elevation Check";

    if (!input.isElevated) {
        if (input.isDryRun) {
            res.passed = true;
            res.isWarningOnly = true;
            res.message = L"Not running as Administrator (continuing in /DRYRUN with limited read access).";
            return res;
        }
        res.passed = false;
        res.exitCode = ExitCode::NotAdministrator;
        res.message = L"WinSidShift must be run from an elevated Administrator prompt.";
        return res;
    }

    if (!input.isDryRun && !input.canCreateService) {
        res.passed = false;
        res.exitCode = ExitCode::NotAdministrator;
        res.message = L"Elevated process lacks Service Control Manager access (SC_MANAGER_CREATE_SERVICE) required to launch the LocalSystem worker.";
        return res;
    }

    if (!input.missingWorkerPrivs.empty()) {
        std::wstring joined;
        for (std::size_t i = 0; i < input.missingWorkerPrivs.size(); ++i) {
            if (i > 0) {
                joined += L", ";
            }
            joined += input.missingWorkerPrivs[i];
        }
        res.passed = true;
        res.isWarningOnly = true;
        if (input.isDryRun) {
            res.message = L"Could not enable privilege(s) in /DRYRUN: " + joined +
                          L" (some restricted hives/SACLs may be unreadable).";
        } else {
            res.message = L"Caller token lacks worker privilege(s): " + joined +
                          L" (commonly restricted on BUILTIN\\Administrators by Domain GPO). "
                          L"Continuing because mutations run under NT AUTHORITY\\SYSTEM, which strictly enforces all required privileges before modifying the system.";
        }
        return res;
    }

    res.message = L"Elevated with SCM access and required backup/restore/security privileges.";
    return res;
}

PreFlightResult PrivilegeCheck::Evaluate(const Config& config, ILogger& /*logger*/) {
    PrivilegeEvaluationInput input;
    input.isDryRun = config.dryRun;
    input.isElevated = IsElevatedProcess();
    if (input.isElevated) {
        input.canCreateService = config.dryRun ? true : HasServiceCreationAccess();
        EnableAllWorkerPrivileges(&input.missingWorkerPrivs);
    }
    return EvaluatePolicy(input);
}

PreFlightResult ArchitectureCheck::Evaluate(const Config& /*config*/, ILogger& /*logger*/) {
    PreFlightResult res;
    res.checkName = Name();

    BOOL isWow64 = FALSE;
    if (::IsWow64Process(::GetCurrentProcess(), &isWow64) && isWow64) {
        res.passed = false;
        res.exitCode = ExitCode::WrongArchitecture;
        res.message = L"Running under WOW64; use the native architecture build (sidshift64.exe).";
        return res;
    }

    res.message = L"Native x64 execution verified.";
    return res;
}

PreFlightResult DomainControllerCheck::Evaluate(const Config& /*config*/, ILogger& /*logger*/) {
    PreFlightResult res;
    res.checkName = Name();

    PDSROLE_PRIMARY_DOMAIN_INFO_BASIC info = nullptr;
    const DWORD status = ::DsRoleGetPrimaryDomainInformation(
        nullptr,
        DsRolePrimaryDomainInfoBasic,
        reinterpret_cast<PBYTE*>(&info));
    if (status == ERROR_SUCCESS && info != nullptr) {
        const auto role = info->MachineRole;
        ::DsRoleFreeMemory(info);
        if (role == DsRole_RoleBackupDomainController || role == DsRole_RolePrimaryDomainController) {
            res.passed = false;
            res.exitCode = ExitCode::UnsupportedWindowsVersion;
            res.message = L"Cannot run on a Domain Controller. Demote the DC first.";
            return res;
        }
    }

    res.message = L"Machine is not a Domain Controller.";
    return res;
}

PreFlightResult MultiUserCheck::Evaluate(const Config& config, ILogger& /*logger*/) {
    PreFlightResult res;
    res.checkName = Name();

    PWTS_SESSION_INFOW sessions = nullptr;
    DWORD count = 0;
    if (!::WTSEnumerateSessionsW(WTS_CURRENT_SERVER_HANDLE, 0, 1, &sessions, &count)) {
        res.isWarningOnly = true;
        res.message = L"Unable to enumerate terminal sessions; continuing.";
        return res;
    }

    std::set<std::wstring> loggedInUsers;
    for (DWORD i = 0; i < count; ++i) {
        if (sessions[i].SessionId == 0) {
            continue; // Services session
        }
        if (sessions[i].State != WTSActive && sessions[i].State != WTSDisconnected) {
            continue;
        }
        LPWSTR userName = nullptr;
        DWORD bytes = 0;
        if (::WTSQuerySessionInformationW(WTS_CURRENT_SERVER_HANDLE, sessions[i].SessionId,
                                          WTSUserName, &userName, &bytes) &&
            userName != nullptr) {
            if (userName[0] != L'\0') {
                loggedInUsers.insert(std::wstring(userName));
            }
            ::WTSFreeMemory(userName);
        }
    }
    ::WTSFreeMemory(sessions);

    if (loggedInUsers.size() > 1) {
        res.passed = config.dryRun || config.forceUnsupported;
        res.isWarningOnly = res.passed;
        res.exitCode = ExitCode::AnotherUserLoggedOn;
        res.message = L"Multiple users are currently logged on (" + std::to_wstring(loggedInUsers.size()) +
                      L" sessions). Log off other users before running.";
        return res;
    }

    res.message = L"Single-user session check passed.";
    return res;
}

PreFlightResult PendingRebootCheck::Evaluate(const Config& config, ILogger& /*logger*/) {
    PreFlightResult res;
    res.checkName = Name();

    const bool cbsPending = RegistryKeyExists(
        HKEY_LOCAL_MACHINE,
        L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Component Based Servicing\\RebootPending");
    const bool wuPending = RegistryKeyExists(
        HKEY_LOCAL_MACHINE,
        L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\WindowsUpdate\\Auto Update\\RebootRequired");

    if (cbsPending || wuPending) {
        res.passed = config.dryRun || config.forceUnsupported;
        res.isWarningOnly = res.passed;
        res.exitCode = ExitCode::RebootNeededUpdate;
        res.message = L"A system reboot is pending (CBS or Windows Update). Reboot the computer first.";
        return res;
    }

    res.message = L"No pending system reboot detected.";
    return res;
}

PreFlightResult UcpdCheck::Evaluate(const Config& config, ILogger& /*logger*/) {
    PreFlightResult res;
    res.checkName = Name();

    // Strictly read-only: never stops or modifies the UCPD service during pre-flight.
    UniqueScHandle scm(::OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT));
    if (!scm) {
        res.message = L"UCPD check skipped (could not open SCM).";
        return res;
    }

    UniqueScHandle svc(::OpenServiceW(scm.get(), L"UCPD", SERVICE_QUERY_STATUS));
    if (!svc) {
        res.message = L"UCPD driver not present.";
        return res;
    }

    SERVICE_STATUS status{};
    if (::QueryServiceStatus(svc.get(), &status) && status.dwCurrentState == SERVICE_RUNNING) {
        res.passed = config.dryRun || config.forceUnsupported;
        res.isWarningOnly = res.passed;
        res.exitCode = ExitCode::RebootNeededUcpd;
        res.message = L"UCPD driver is active. Disable/stop UCPD (sc config UCPD start= disabled) and reboot first.";
        return res;
    }

    res.message = L"UCPD driver is not running.";
    return res;
}

PreFlightResult BitLockerCheck::Evaluate(const Config& config, ILogger& /*logger*/) {
    PreFlightResult res;
    res.checkName = Name();

    const HRESULT hrInit = ::CoInitializeEx(nullptr, COINIT_MULTITHREADED);
    const bool shouldUninit = SUCCEEDED(hrInit);

    bool bitLockerActive = false;
    std::wstring protectedVolumes;

    IWbemLocator* pLoc = nullptr;
    HRESULT hr = ::CoCreateInstance(CLSID_WbemLocator, nullptr, CLSCTX_INPROC_SERVER,
                                    IID_IWbemLocator, reinterpret_cast<void**>(&pLoc));
    if (SUCCEEDED(hr) && pLoc != nullptr) {
        IWbemServices* pSvc = nullptr;
        hr = pLoc->ConnectServer(
            _bstr_t(L"ROOT\\CIMV2\\Security\\MicrosoftVolumeEncryption"),
            nullptr, nullptr, nullptr, 0, nullptr, nullptr, &pSvc);
        if (SUCCEEDED(hr) && pSvc != nullptr) {
            ::CoSetProxyBlanket(pSvc, RPC_C_AUTHN_WINNT, RPC_C_AUTHZ_NONE, nullptr,
                                RPC_C_AUTHN_LEVEL_CALL, RPC_C_IMP_LEVEL_IMPERSONATE, nullptr, EOAC_NONE);
            IEnumWbemClassObject* pEnum = nullptr;
            hr = pSvc->ExecQuery(
                _bstr_t(L"WQL"),
                _bstr_t(L"SELECT DriveLetter, ProtectionStatus, ConversionStatus FROM Win32_EncryptableVolume"),
                WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY,
                nullptr, &pEnum);
            if (SUCCEEDED(hr) && pEnum != nullptr) {
                IWbemClassObject* pObj = nullptr;
                ULONG uReturn = 0;
                while (pEnum->Next(WBEM_INFINITE, 1, &pObj, &uReturn) == S_OK && uReturn > 0) {
                    VARIANT vtDrive{}, vtProt{}, vtConv{};
                    ::VariantInit(&vtDrive);
                    ::VariantInit(&vtProt);
                    ::VariantInit(&vtConv);

                    pObj->Get(L"DriveLetter", 0, &vtDrive, nullptr, nullptr);
                    pObj->Get(L"ProtectionStatus", 0, &vtProt, nullptr, nullptr);
                    pObj->Get(L"ConversionStatus", 0, &vtConv, nullptr, nullptr);

                    const LONG prot = (vtProt.vt == VT_I4 || vtProt.vt == VT_UI4) ? vtProt.lVal : 0;
                    const LONG conv = (vtConv.vt == VT_I4 || vtConv.vt == VT_UI4) ? vtConv.lVal : 0;
                    // ProtectionStatus != 0 (ON) or ConversionStatus != 0 (Not Fully Decrypted)
                    if (prot != 0 || conv != 0) {
                        bitLockerActive = true;
                        if (vtDrive.vt == VT_BSTR && vtDrive.bstrVal != nullptr) {
                            if (!protectedVolumes.empty()) {
                                protectedVolumes += L", ";
                            }
                            protectedVolumes += vtDrive.bstrVal;
                        }
                    }
                    ::VariantClear(&vtDrive);
                    ::VariantClear(&vtProt);
                    ::VariantClear(&vtConv);
                    pObj->Release();
                }
                pEnum->Release();
            }
            pSvc->Release();
        }
        pLoc->Release();
    }

    if (shouldUninit) {
        ::CoUninitialize();
    }

    if (bitLockerActive) {
        // BitLocker MUST NEVER be bypassed lightly — even /FF should warn strongly; only /DRYRUN allows continuing.
        res.passed = config.dryRun;
        res.isWarningOnly = config.dryRun;
        res.exitCode = ExitCode::BitLockerEnabled;
        res.message = L"BitLocker encryption is active on volume(s): " +
                      (protectedVolumes.empty() ? L"(unknown)" : protectedVolumes) +
                      L". Turn off BitLocker (manage-bde -off) and wait for Fully Decrypted first!";
        return res;
    }

    res.message = L"No active BitLocker volumes detected.";
    return res;
}

PreFlightResult AntivirusCheck::Evaluate(const Config& config, ILogger& /*logger*/) {
    PreFlightResult res;
    res.checkName = Name();

    // Read-only inspection of Windows Defender real-time protection status.
    // Never modifies or disables Defender!
    bool defenderRunning = false;
    UniqueScHandle scm(::OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT));
    if (scm) {
        UniqueScHandle svc(::OpenServiceW(scm.get(), L"WinDefend", SERVICE_QUERY_STATUS));
        if (svc) {
            SERVICE_STATUS status{};
            if (::QueryServiceStatus(svc.get(), &status) && status.dwCurrentState == SERVICE_RUNNING) {
                defenderRunning = true;
            }
        }
    }

    DWORD rtpDisabled = 0;
    const bool hasRtpFlag = ReadRegDword(
        HKEY_LOCAL_MACHINE,
        L"SOFTWARE\\Microsoft\\Windows Defender\\Real-Time Protection",
        L"DisableRealtimeMonitoring",
        rtpDisabled);

    if (defenderRunning && (!hasRtpFlag || rtpDisabled == 0)) {
        // Allow /REVERT to proceed with a warning so users are never locked out of rollback
        // if Windows Security Center UI is unavailable after a SID change.
        const bool allowProceed = config.dryRun || config.forceUnsupported || (config.mode == ActionMode::Revert);
        res.passed = allowProceed;
        res.isWarningOnly = allowProceed;
        res.exitCode = ExitCode::AntivirusEnabled;
        res.message = (config.mode == ActionMode::Revert)
            ? L"Windows Defender real-time protection is ON; continuing /REVERT with read-before-write protection."
            : L"Windows Defender real-time protection is ON. Disable real-time antivirus before running (or pass /FF).";
        return res;
    }

    res.message = L"Windows Defender real-time protection is off or inactive.";
    return res;
}

PreFlightRunner::PreFlightRunner() {
    RegisterCheck(std::make_unique<ArchitectureCheck>());
    RegisterCheck(std::make_unique<PrivilegeCheck>());
    RegisterCheck(std::make_unique<DomainControllerCheck>());
    RegisterCheck(std::make_unique<BitLockerCheck>());
    RegisterCheck(std::make_unique<PendingRebootCheck>());
    RegisterCheck(std::make_unique<UcpdCheck>());
    RegisterCheck(std::make_unique<MultiUserCheck>());
    RegisterCheck(std::make_unique<AntivirusCheck>());
}

void PreFlightRunner::RegisterCheck(std::unique_ptr<IPreFlightCheck> check) {
    if (check) {
        checks_.push_back(std::move(check));
    }
}

ExitCode PreFlightRunner::RunAll(const Config& config, ILogger& logger) const {
    logger.Info(L"Running pre-flight safety checks...");
    for (const auto& check : checks_) {
        const PreFlightResult r = check->Evaluate(config, logger);
        if (!r.passed) {
            logger.Error(L"[FAIL] " + r.checkName + L": " + r.message);
            return r.exitCode;
        }
        if (r.isWarningOnly) {
            logger.Warn(L"[WARN] " + r.checkName + L": " + r.message);
        } else {
            logger.Info(L"[PASS] " + r.checkName + L": " + r.message);
        }
    }
    return ExitCode::Ok;
}

} // namespace winsidshift
