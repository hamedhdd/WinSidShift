#include "cli/CliParser.hpp"
#include "core/Logger.hpp"
#include "engine/IdentifiersMutator.hpp"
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

    // Boot-time MSDTC reset mode: invoked by \WinSidShift_ResetMSDTC scheduled task as SYSTEM.
    // Runs msdtc -uninstall && msdtc -install, verifies exit codes, and removes the task only on success.
    if (parsed.config.mode == ActionMode::MsdtcReset) {
        ConsoleFileLogger logger(GetDefaultServiceLogPath(), false);
        return ToInt(IdentifiersMutator::ExecuteMsdtcBootReset(logger));
    }

    // Service worker mode: launched by Windows Service Control Manager as LocalSystem.
    // Always writes exclusively to %SystemRoot%\Logs\WinSidShift.log (admin/SYSTEM-only
    // directory) and never opens user-supplied /LOG= paths as SYSTEM.
    if (parsed.config.mode == ActionMode::ServiceWorker) {
        return TempServiceHost::RunServiceDispatcher([&]() -> ExitCode {
            const std::wstring svcLogPath = GetDefaultServiceLogPath();
            ConsoleFileLogger logger(svcLogPath, false);
            RegistryStateStore stateStore;
            TempServiceHost serviceHost;
            LogonBanner logonBanner;
            Orchestrator orchestrator(logger, stateStore, serviceHost, logonBanner);
            return orchestrator.RunServiceWorker();
        });
    }

    // Interactive CLI mode (atomic FILE_FLAG_OPEN_REPARSE_POINT handle validation in ConsoleFileLogger)
    ConsoleFileLogger logger(parsed.config.logFilePath, true);
    if (!parsed.config.logFilePath.empty()) {
        if (!logger.IsFileOpen()) {
            logger.Warn(L"Could not open interactive log file (or target is a symlink/reparse point): " +
                        parsed.config.logFilePath);
        } else if (!LogPathSecurity::IsAdminOnlyLogDestination(parsed.config.logFilePath)) {
            logger.Warn(L"Interactive /LOG path is in a directory writable by non-administrators: " +
                        parsed.config.logFilePath);
        }
        if (!parsed.config.dryRun) {
            logger.Info(L"Note: Background LocalSystem service logs are written to " + GetDefaultServiceLogPath());
        }
    }
    RegistryStateStore stateStore;
    TempServiceHost serviceHost;
    LogonBanner logonBanner;
    Orchestrator orchestrator(logger, stateStore, serviceHost, logonBanner);

    const std::wstring exePath = GetCurrentExecutablePath();
    const ExitCode rc = orchestrator.Run(parsed.config, exePath);
    return ToInt(rc);
}
