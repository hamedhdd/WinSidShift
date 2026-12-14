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
    // Always writes exclusively to %SystemRoot%\Logs\WinSidShift.log (admin/SYSTEM-only
    // directory) and never opens user-supplied /LOG= paths as SYSTEM, eliminating CWE-59
    // symlink/parent-rename redirection entirely by design.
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

    // Interactive CLI mode
    ConsoleFileLogger logger(parsed.config.logFilePath, true);
    if (!parsed.config.logFilePath.empty() && !parsed.config.dryRun) {
        logger.Info(L"Note: Background LocalSystem service logs are written to " + GetDefaultServiceLogPath());
    }
    RegistryStateStore stateStore;
    TempServiceHost serviceHost;
    LogonBanner logonBanner;
    Orchestrator orchestrator(logger, stateStore, serviceHost, logonBanner);

    const std::wstring exePath = GetCurrentExecutablePath();
    const ExitCode rc = orchestrator.Run(parsed.config, exePath);
    return ToInt(rc);
}
