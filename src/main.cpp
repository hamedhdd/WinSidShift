#include "cli/CliParser.hpp"
#include "core/Logger.hpp"
#include "engine/Orchestrator.hpp"
#include "engine/StateStore.hpp"
#include "service/LogonBanner.hpp"
#include "service/TempServiceHost.hpp"

#include <windows.h>
#include <iostream>
#include <vector>

namespace {

std::wstring GetCurrentExecutablePath() {
    std::vector<wchar_t> buf(MAX_PATH, L'\0');
    for (;;) {
        const DWORD len = ::GetModuleFileNameW(nullptr, buf.data(), static_cast<DWORD>(buf.size()));
        if (len == 0) {
            return {};
        }
        if (len < buf.size() - 1) {
            return std::wstring(buf.data(), len);
        }
        buf.resize(buf.size() * 2, L'\0');
    }
}

std::wstring GetDefaultServiceLogPath() {
    wchar_t winDir[MAX_PATH]{};
    const UINT len = ::GetWindowsDirectoryW(winDir, MAX_PATH);
    if (len > 0 && len < MAX_PATH) {
        std::wstring path(winDir, len);
        if (!path.empty() && path.back() != L'\\') {
            path.push_back(L'\\');
        }
        return path + L"Logs\\WinSidShift.log";
    }
    return L"C:\\Windows\\Logs\\WinSidShift.log";
}

} // namespace

int wmain(int argc, wchar_t* argv[]) {
    using namespace winsidshift;

    const CliParseResult parsed = CliParser::Parse(argc, argv);
    if (parsed.exitCode != ExitCode::Ok) {
        std::wcerr << L"Error: " << parsed.errorMessage << L"\n";
        return ToInt(parsed.exitCode);
    }

    if (parsed.config.mode == ActionMode::ShowHelp) {
        std::wcout << CliParser::GetHelpText();
        return ToInt(ExitCode::Ok);
    }

    // Service worker mode: launched by Windows Service Control Manager as LocalSystem.
    // Always write the service log to %SystemRoot%\Temp\WinSidShift.log first to prevent
    // CWE-59 symlink redirection; only mirror to a user-specified /LOG= path if its
    // parent directory is verified admin/SYSTEM-only and free of reparse points.
    if (parsed.config.mode == ActionMode::ServiceWorker) {
        return TempServiceHost::RunServiceDispatcher([&]() -> ExitCode {
            RegistryStateStore stateStore;
            const std::wstring defaultSvcLog = GetDefaultServiceLogPath();
            std::wstring requestedLog;
            if (auto saved = stateStore.Load(); saved.has_value() &&
                saved->hasPendingConfig && !saved->pendingConfig.logFilePath.empty()) {
                requestedLog = saved->pendingConfig.logFilePath;
            }

            std::wstring activeLog = defaultSvcLog;
            bool rejectedRequestedLog = false;
            if (!requestedLog.empty()) {
                if (LogPathSecurity::IsAdminOnlyLogDestination(requestedLog)) {
                    activeLog = requestedLog;
                } else {
                    rejectedRequestedLog = true;
                }
            }

            ConsoleFileLogger logger(activeLog, false);
            if (rejectedRequestedLog) {
                logger.Warn(L"Requested /LOG path '" + requestedLog +
                            L"' is not in an admin-only non-symlink directory; logging to " + defaultSvcLog + L" instead.");
            }

            TempServiceHost serviceHost;
            LogonBanner logonBanner;
            Orchestrator orchestrator(logger, stateStore, serviceHost, logonBanner);
            return orchestrator.RunServiceWorker();
        });
    }

    // Interactive CLI mode
    ConsoleFileLogger logger(parsed.config.logFilePath, true);
    RegistryStateStore stateStore;
    TempServiceHost serviceHost;
    LogonBanner logonBanner;
    Orchestrator orchestrator(logger, stateStore, serviceHost, logonBanner);

    const std::wstring exePath = GetCurrentExecutablePath();
    const ExitCode rc = orchestrator.Run(parsed.config, exePath);
    return ToInt(rc);
}
