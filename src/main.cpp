#include "cli/CliParser.hpp"
#include "core/Logger.hpp"
#include "engine/Orchestrator.hpp"
#include "engine/StateStore.hpp"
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

    // Service worker mode: launched by Windows Service Control Manager
    if (parsed.config.mode == ActionMode::ServiceWorker) {
        const std::wstring defaultSvcLog = L"C:\\Windows\\Temp\\WinSidShift.log";
        return TempServiceHost::RunServiceDispatcher([&]() -> ExitCode {
            ConsoleFileLogger logger(defaultSvcLog, false);
            RegistryStateStore stateStore;
            TempServiceHost serviceHost;
            Orchestrator orchestrator(logger, stateStore, serviceHost);
            return orchestrator.RunServiceWorker();
        });
    }

    // Interactive CLI mode
    ConsoleFileLogger logger(parsed.config.logFilePath, true);
    RegistryStateStore stateStore;
    TempServiceHost serviceHost;
    Orchestrator orchestrator(logger, stateStore, serviceHost);

    const std::wstring exePath = GetCurrentExecutablePath();
    const ExitCode rc = orchestrator.Run(parsed.config, exePath);
    return ToInt(rc);
}
