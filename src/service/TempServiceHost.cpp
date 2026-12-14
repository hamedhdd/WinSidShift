#include "service/TempServiceHost.hpp"
#include "core/WinHandle.hpp"
#include "preflight/PreFlightChecks.hpp"

#include <windows.h>
#include <wtsapi32.h>
#include <cwctype>
#include <vector>

namespace winsidshift {

namespace {

bool HasLoadedDomainUserHives() {
    DWORD subCount = 0;
    DWORD maxLen = 0;
    if (::RegQueryInfoKeyW(HKEY_USERS, nullptr, nullptr, nullptr, &subCount, &maxLen,
                           nullptr, nullptr, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS ||
        subCount == 0) {
        return false;
    }
    std::vector<wchar_t> buf(static_cast<std::size_t>(maxLen) + 2, L'\0');
    for (DWORD i = 0; i < subCount; ++i) {
        DWORD len = static_cast<DWORD>(buf.size());
        if (::RegEnumKeyExW(HKEY_USERS, i, buf.data(), &len, nullptr, nullptr, nullptr, nullptr) == ERROR_SUCCESS) {
            std::wstring name(buf.data(), len);
            if (name.size() >= 9 &&
                (name[0] == L'S' || name[0] == L's') &&
                name.compare(1, 8, L"-1-5-21-") == 0) {
                return true;
            }
        }
    }
    return false;
}

SERVICE_STATUS_HANDLE g_statusHandle = nullptr;
SERVICE_STATUS g_serviceStatus{};
std::function<ExitCode()> g_workerCallback;

void ReportServiceStatus(DWORD currentState, DWORD win32ExitCode = NO_ERROR, DWORD waitHint = 0) {
    g_serviceStatus.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
    g_serviceStatus.dwCurrentState = currentState;
    g_serviceStatus.dwWin32ExitCode = win32ExitCode;
    g_serviceStatus.dwWaitHint = waitHint;
    g_serviceStatus.dwControlsAccepted = (currentState == SERVICE_RUNNING) ? SERVICE_ACCEPT_STOP : 0;

    if (g_statusHandle != nullptr) {
        ::SetServiceStatus(g_statusHandle, &g_serviceStatus);
    }
}

void WINAPI ServiceCtrlHandler(DWORD ctrlCode) {
    if (ctrlCode == SERVICE_CONTROL_STOP) {
        ReportServiceStatus(SERVICE_STOP_PENDING, NO_ERROR, 3000);
    }
}

void WINAPI ServiceMain(DWORD /*argc*/, LPWSTR* /*argv*/) {
    g_statusHandle = ::RegisterServiceCtrlHandlerW(TempServiceHost::kServiceName, ServiceCtrlHandler);
    if (g_statusHandle == nullptr) {
        return;
    }

    ReportServiceStatus(SERVICE_START_PENDING, NO_ERROR, 5000);
    ReportServiceStatus(SERVICE_RUNNING, NO_ERROR, 0);

    ExitCode result = ExitCode::SystemError;
    if (g_workerCallback) {
        result = g_workerCallback();
    }

    ReportServiceStatus(SERVICE_STOPPED, result == ExitCode::Ok ? NO_ERROR : static_cast<DWORD>(ToInt(result)), 0);
}

} // namespace

bool TempServiceHost::IsRunningAsSystem() const {
    HANDLE rawToken = nullptr;
    if (!::OpenProcessToken(::GetCurrentProcess(), TOKEN_QUERY, &rawToken)) {
        return false;
    }
    UniqueHandle token(rawToken);

    DWORD size = 0;
    ::GetTokenInformation(token.get(), TokenUser, nullptr, 0, &size);
    if (size == 0) {
        return false;
    }
    std::vector<std::uint8_t> buf(size);
    if (!::GetTokenInformation(token.get(), TokenUser, buf.data(), size, &size)) {
        return false;
    }
    const auto* user = reinterpret_cast<const TOKEN_USER*>(buf.data());
    return ::IsWellKnownSid(user->User.Sid, WinLocalSystemSid) != FALSE;
}

bool TempServiceHost::EnableWorkerPrivileges(std::vector<std::wstring>& missingPrivs) const {
    return PrivilegeCheck::EnableAllWorkerPrivileges(&missingPrivs);
}

ExitCode TempServiceHost::InstallAndLaunchWorker(
    const std::wstring& exePath,
    const std::wstring& workerArgs,
    ILogger& logger) {
    UniqueScHandle scm(::OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CREATE_SERVICE | SC_MANAGER_CONNECT));
    if (!scm) {
        logger.Error(L"Failed to open Service Control Manager (error " + std::to_wstring(::GetLastError()) + L").");
        return ExitCode::SystemError;
    }

    // Check if an existing service instance is already running
    {
        UniqueScHandle existing(::OpenServiceW(scm.get(), kServiceName, SERVICE_QUERY_STATUS | DELETE));
        if (existing) {
            SERVICE_STATUS st{};
            if (::QueryServiceStatus(existing.get(), &st) && st.dwCurrentState != SERVICE_STOPPED) {
                logger.Error(L"Another WinSidShift service instance is already running.");
                return ExitCode::AlreadyRunning;
            }
            ::DeleteService(existing.get());
        }
    }

    // Always quote exePath to prevent CWE-428 unquoted service path vulnerability.
    const std::wstring binPath = L"\"" + exePath + L"\" " + workerArgs;

    UniqueScHandle svc(::CreateServiceW(
        scm.get(),
        kServiceName,
        kDisplayName,
        SERVICE_ALL_ACCESS,
        SERVICE_WIN32_OWN_PROCESS,
        SERVICE_DEMAND_START,
        SERVICE_ERROR_NORMAL,
        binPath.c_str(),
        nullptr,
        nullptr,
        nullptr,
        nullptr, // LocalSystem account
        nullptr));
    if (!svc) {
        logger.Error(L"Failed to create temporary service (error " + std::to_wstring(::GetLastError()) + L").");
        return ExitCode::SystemError;
    }

    logger.Info(L"Temporary LocalSystem service installed. Starting background SID change phase...");
    if (!::StartServiceW(svc.get(), 0, nullptr)) {
        const DWORD err = ::GetLastError();
        logger.Error(L"Failed to start temporary service (error " + std::to_wstring(err) + L").");
        ::DeleteService(svc.get());
        return ExitCode::NotStarted;
    }

    return ExitCode::Ok;
}

bool TempServiceHost::UninstallService(ILogger& logger) {
    UniqueScHandle scm(::OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT));
    if (!scm) {
        return false;
    }
    UniqueScHandle svc(::OpenServiceW(scm.get(), kServiceName, DELETE));
    if (!svc) {
        return true; // Already removed
    }
    if (!::DeleteService(svc.get())) {
        logger.Warn(L"Failed to delete temporary service (error " + std::to_wstring(::GetLastError()) + L").");
        return false;
    }
    logger.Info(L"Temporary service marked for removal.");
    return true;
}

void TempServiceHost::LogoffInteractiveUsers(ILogger& logger) {
    PWTS_SESSION_INFOW sessions = nullptr;
    DWORD count = 0;
    if (!::WTSEnumerateSessionsW(WTS_CURRENT_SERVER_HANDLE, 0, 1, &sessions, &count)) {
        return;
    }

    for (DWORD i = 0; i < count; ++i) {
        if (sessions[i].SessionId == 0) {
            continue;
        }
        if (sessions[i].State == WTSActive || sessions[i].State == WTSDisconnected) {
            logger.Info(L"Logging off user session " + std::to_wstring(sessions[i].SessionId) + L"...");
            ::WTSLogoffSession(WTS_CURRENT_SERVER_HANDLE, sessions[i].SessionId, TRUE);
        }
    }
    ::WTSFreeMemory(sessions);

    // Wait up to 20s for ProfSvc to finish asynchronously unloading user hives (NTUSER.DAT / UsrClass.dat)
    // so ProfileList is not modified while a user hive is still actively mounted.
    if (HasLoadedDomainUserHives()) {
        logger.Info(L"Waiting for User Profile Service to finish unloading user registry hives...");
        for (int i = 0; i < 40; ++i) {
            ::Sleep(500);
            if (!HasLoadedDomainUserHives()) {
                logger.Info(L"All domain/local user hives unloaded cleanly.");
                return;
            }
        }
        logger.Warn(L"One or more user hives remained loaded after 20s; will process them in-place.");
    }
}

bool TempServiceHost::TriggerPowerAction(FinishAction action, ILogger& logger) {
    if (action == FinishAction::None) {
        return true;
    }
    PrivilegeCheck::EnablePrivilege(SE_SHUTDOWN_NAME);

    const BOOL reboot = (action == FinishAction::Reboot) ? TRUE : FALSE;
    logger.Info(reboot ? L"Initiating system reboot..." : L"Initiating system shutdown...");

    wchar_t msg[] = L"WinSidShift has completed the machine SID change.";
    const BOOL ok = ::InitiateSystemShutdownExW(
        nullptr,
        msg,
        5,     // 5-second grace period
        TRUE,  // force apps closed
        reboot,
        SHTDN_REASON_MAJOR_OPERATINGSYSTEM | SHTDN_REASON_MINOR_RECONFIG | SHTDN_REASON_FLAG_PLANNED);
    if (!ok) {
        logger.Error(L"InitiateSystemShutdownExW failed (error " + std::to_wstring(::GetLastError()) + L").");
        return false;
    }
    return true;
}

int TempServiceHost::RunServiceDispatcher(std::function<ExitCode()> workerCallback) {
    g_workerCallback = std::move(workerCallback);

    wchar_t svcName[64]{};
    wcsncpy_s(svcName, kServiceName, _TRUNCATE);

    SERVICE_TABLE_ENTRYW table[] = {
        { svcName, ServiceMain },
        { nullptr, nullptr }
    };

    if (!::StartServiceCtrlDispatcherW(table)) {
        return ToInt(ExitCode::NotStarted);
    }
    return ToInt(ExitCode::Ok);
}

} // namespace winsidshift
