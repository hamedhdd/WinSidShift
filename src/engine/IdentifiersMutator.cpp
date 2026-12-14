#include "engine/IdentifiersMutator.hpp"
#include "core/WinHandle.hpp"

#include <windows.h>
#include <comdef.h>
#include <rpc.h>
#include <taskschd.h>
#include <cstdio>
#include <vector>

namespace winsidshift {

namespace {

constexpr const wchar_t* kMsdtcTaskName = L"WinSidShift_ResetMSDTC";

bool WriteRegStringVal(HKEY root, const wchar_t* subKey, const wchar_t* valName, const std::wstring& val) {
    HKEY raw = nullptr;
    if (::RegOpenKeyExW(root, subKey, 0, KEY_WRITE | KEY_WOW64_64KEY, &raw) != ERROR_SUCCESS) {
        return false;
    }
    UniqueRegKey guard(raw);
    const DWORD bytes = static_cast<DWORD>((val.size() + 1) * sizeof(wchar_t));
    return ::RegSetValueExW(guard.get(), valName, 0, REG_SZ,
                            reinterpret_cast<const BYTE*>(val.c_str()), bytes) == ERROR_SUCCESS;
}

bool DeleteRegValueIfPresent(HKEY root, const wchar_t* subKey, const wchar_t* valName) {
    HKEY raw = nullptr;
    const LONG openSt = ::RegOpenKeyExW(root, subKey, 0, KEY_WRITE | KEY_WOW64_64KEY, &raw);
    if (openSt == ERROR_FILE_NOT_FOUND) {
        return true;
    }
    if (openSt != ERROR_SUCCESS) {
        return false;
    }
    UniqueRegKey guard(raw);
    const LONG st = ::RegDeleteValueW(guard.get(), valName);
    return st == ERROR_SUCCESS || st == ERROR_FILE_NOT_FOUND;
}

bool KeyExists(HKEY root, const wchar_t* subKey) {
    HKEY raw = nullptr;
    if (::RegOpenKeyExW(root, subKey, 0, KEY_READ | KEY_WOW64_64KEY, &raw) == ERROR_SUCCESS) {
        ::RegCloseKey(raw);
        return true;
    }
    return false;
}

std::wstring GetSystem32Dir() {
    wchar_t buf[MAX_PATH]{};
    const UINT len = ::GetSystemDirectoryW(buf, MAX_PATH);
    if (len > 0 && len < MAX_PATH) {
        std::wstring dir(buf, len);
        if (!dir.empty() && dir.back() != L'\\') {
            dir.push_back(L'\\');
        }
        return dir;
    }
    return L"C:\\Windows\\System32\\";
}

// Helper to append an IExecAction to a Task Scheduler 2.0 action collection without cmd.exe.
bool AddExecAction(IActionCollection* actions, const std::wstring& exePath, const std::wstring& args) {
    IAction* action = nullptr;
    if (FAILED(actions->Create(TASK_ACTION_EXEC, &action)) || action == nullptr) {
        return false;
    }
    IExecAction* execAction = nullptr;
    const HRESULT hrQi = action->QueryInterface(IID_IExecAction, reinterpret_cast<void**>(&execAction));
    action->Release();
    if (FAILED(hrQi) || execAction == nullptr) {
        return false;
    }

    const HRESULT hr1 = execAction->put_Path(_bstr_t(exePath.c_str()));
    const HRESULT hr2 = execAction->put_Arguments(_bstr_t(args.c_str()));
    execAction->Release();
    return SUCCEEDED(hr1) && SUCCEEDED(hr2);
}

// Removes any pending WinSidShift_ResetMSDTC boot task (called on /REVERT).
void RemoveMsdtcBootTaskIfPresent(bool dryRun, ILogger& logger, std::uint64_t& errorsOut) {
    if (dryRun) {
        logger.Info(L"Removing pending MSDTC boot task if present [DRY-RUN].");
        return;
    }

    const HRESULT hrInit = ::CoInitializeEx(nullptr, COINIT_MULTITHREADED);
    const bool shouldUninit = SUCCEEDED(hrInit);

    ITaskService* pService = nullptr;
    HRESULT hr = ::CoCreateInstance(CLSID_TaskScheduler, nullptr, CLSCTX_INPROC_SERVER,
                                    IID_ITaskService, reinterpret_cast<void**>(&pService));
    if (SUCCEEDED(hr) && pService != nullptr) {
        hr = pService->Connect(_variant_t(), _variant_t(), _variant_t(), _variant_t());
        if (SUCCEEDED(hr)) {
            ITaskFolder* pRoot = nullptr;
            hr = pService->GetFolder(_bstr_t(L"\\"), &pRoot);
            if (SUCCEEDED(hr) && pRoot != nullptr) {
                const HRESULT hrDel = pRoot->DeleteTask(_bstr_t(kMsdtcTaskName), 0);
                if (SUCCEEDED(hrDel)) {
                    logger.Info(L"Removed pending MSDTC boot reset task (\\WinSidShift_ResetMSDTC).");
                } else if (hrDel != HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND)) {
                    logger.Error(L"Failed to remove pending MSDTC boot task (HRESULT " + std::to_wstring(hrDel) + L").");
                    ++errorsOut;
                }
                pRoot->Release();
            }
        }
        pService->Release();
    }

    if (shouldUninit) {
        ::CoUninitialize();
    }
}

// Registers a one-time boot-triggered (TASK_TRIGGER_BOOT) Scheduled Task running as
// NT AUTHORITY\SYSTEM (Session 0, hidden, no console window, works on headless/non-admin systems).
// Executes three sequential direct actions (no cmd.exe):
//   1. msdtc.exe -uninstall
//   2. msdtc.exe -install
//   3. schtasks.exe /Delete /TN "\WinSidShift_ResetMSDTC" /F
bool ScheduleMsdtcBootResetTask(bool dryRun, ILogger& logger, std::uint64_t& errorsOut) {
    if (!KeyExists(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Classes\\CID")) {
        logger.Info(L"MSDTC CID key not present; skipping MSDTC reset.");
        return false;
    }

    const std::wstring sys32 = GetSystem32Dir();
    const std::wstring msdtcExe = sys32 + L"msdtc.exe";
    const std::wstring schtasksExe = sys32 + L"schtasks.exe";
    const DWORD attrs = ::GetFileAttributesW(msdtcExe.c_str());
    if (attrs == INVALID_FILE_ATTRIBUTES || (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0) {
        logger.Info(L"msdtc.exe not present; skipping MSDTC reset.");
        return false;
    }

    if (dryRun) {
        logger.Info(L"Scheduling one-time SYSTEM boot task (\\WinSidShift_ResetMSDTC) for msdtc -uninstall/-install [DRY-RUN].");
        return true;
    }

    const HRESULT hrInit = ::CoInitializeEx(nullptr, COINIT_MULTITHREADED);
    const bool shouldUninit = SUCCEEDED(hrInit);
    bool registered = false;

    ITaskService* pService = nullptr;
    HRESULT hr = ::CoCreateInstance(CLSID_TaskScheduler, nullptr, CLSCTX_INPROC_SERVER,
                                    IID_ITaskService, reinterpret_cast<void**>(&pService));
    if (SUCCEEDED(hr) && pService != nullptr) {
        hr = pService->Connect(_variant_t(), _variant_t(), _variant_t(), _variant_t());
        if (SUCCEEDED(hr)) {
            ITaskFolder* pRoot = nullptr;
            hr = pService->GetFolder(_bstr_t(L"\\"), &pRoot);
            if (SUCCEEDED(hr) && pRoot != nullptr) {
                ITaskDefinition* pTask = nullptr;
                hr = pService->NewTask(0, &pTask);
                if (SUCCEEDED(hr) && pTask != nullptr) {
                    // Principal: NT AUTHORITY\SYSTEM with highest privileges
                    IPrincipal* pPrincipal = nullptr;
                    if (SUCCEEDED(pTask->get_Principal(&pPrincipal)) && pPrincipal != nullptr) {
                        pPrincipal->put_UserId(_bstr_t(L"NT AUTHORITY\\SYSTEM"));
                        pPrincipal->put_LogonType(TASK_LOGON_SERVICE_ACCOUNT);
                        pPrincipal->put_RunLevel(TASK_RUNLEVEL_HIGHEST);
                        pPrincipal->Release();
                    }

                    // Settings: hidden, run on battery, start when available
                    ITaskSettings* pSettings = nullptr;
                    if (SUCCEEDED(pTask->get_Settings(&pSettings)) && pSettings != nullptr) {
                        pSettings->put_StartWhenAvailable(VARIANT_TRUE);
                        pSettings->put_DisallowStartIfOnBatteries(VARIANT_FALSE);
                        pSettings->put_StopIfGoingOnBatteries(VARIANT_FALSE);
                        pSettings->put_Hidden(VARIANT_TRUE);
                        pSettings->Release();
                    }

                    // Trigger: ONSTART (at system boot, before any user logs on)
                    bool triggerOk = false;
                    ITriggerCollection* pTriggers = nullptr;
                    if (SUCCEEDED(pTask->get_Triggers(&pTriggers)) && pTriggers != nullptr) {
                        ITrigger* pTrigger = nullptr;
                        if (SUCCEEDED(pTriggers->Create(TASK_TRIGGER_BOOT, &pTrigger)) && pTrigger != nullptr) {
                            pTrigger->put_Enabled(VARIANT_TRUE);
                            triggerOk = true;
                            pTrigger->Release();
                        }
                        pTriggers->Release();
                    }

                    // Actions: uninstall MSDTC, reinstall MSDTC, delete this task
                    bool actionsOk = false;
                    IActionCollection* pActions = nullptr;
                    if (SUCCEEDED(pTask->get_Actions(&pActions)) && pActions != nullptr) {
                        const bool a1 = AddExecAction(pActions, msdtcExe, L"-uninstall");
                        const bool a2 = AddExecAction(pActions, msdtcExe, L"-install");
                        const bool a3 = AddExecAction(pActions, schtasksExe, L"/Delete /TN \"\\WinSidShift_ResetMSDTC\" /F");
                        actionsOk = a1 && a2 && a3;
                        pActions->Release();
                    }

                    if (triggerOk && actionsOk) {
                        IRegisteredTask* pRegTask = nullptr;
                        hr = pRoot->RegisterTaskDefinition(
                            _bstr_t(kMsdtcTaskName),
                            pTask,
                            TASK_CREATE_OR_UPDATE,
                            _variant_t(L"NT AUTHORITY\\SYSTEM"),
                            _variant_t(),
                            TASK_LOGON_SERVICE_ACCOUNT,
                            _variant_t(L""),
                            &pRegTask);
                        if (SUCCEEDED(hr) && pRegTask != nullptr) {
                            registered = true;
                            pRegTask->Release();
                        }
                    }
                    pTask->Release();
                }
                pRoot->Release();
            }
        }
        pService->Release();
    }

    if (shouldUninit) {
        ::CoUninitialize();
    }

    if (!registered) {
        logger.Error(L"Failed to register MSDTC boot reset task (\\WinSidShift_ResetMSDTC, HRESULT " +
                     std::to_wstring(hr) + L").");
        ++errorsOut;
        return false;
    }

    logger.Info(L"Registered one-time SYSTEM boot task (\\WinSidShift_ResetMSDTC) to reset MSDTC at startup.");
    return true;
}

} // namespace

std::wstring IdentifiersMutator::GenerateGuidString(bool withBraces) {
    GUID guid{};
    if (::UuidCreate(&guid) != RPC_S_OK) {
        return {};
    }
    wchar_t buf[48]{};
    std::swprintf(
        buf, sizeof(buf) / sizeof(buf[0]),
        withBraces
            ? L"{%08lX-%04hX-%04hX-%02hhX%02hhX-%02hhX%02hhX%02hhX%02hhX%02hhX%02hhX}"
            : L"%08lx-%04hx-%04hx-%02hhx%02hhx-%02hhx%02hhx-%02hhx%02hhx%02hhx%02hhx",
        guid.Data1, guid.Data2, guid.Data3,
        guid.Data4[0], guid.Data4[1], guid.Data4[2], guid.Data4[3],
        guid.Data4[4], guid.Data4[5], guid.Data4[6], guid.Data4[7]);
    return std::wstring(buf);
}

bool IdentifiersMutator::ShouldRun(const MutationContext& ctx) const {
    return !ctx.config.noSidChange;
}

ExitCode IdentifiersMutator::Execute(MutationContext& ctx) {
    const bool dry = ctx.config.dryRun;
    const std::wstring tag = dry ? L" [DRY-RUN]" : L"";

    // 1. MachineGuid (restore saved value on /REVERT if available)
    if (!ctx.config.skipMachineGuid) {
        const std::wstring targetGuid = ctx.restoreMachineGuid.value_or(GenerateGuidString(false));
        ctx.logger.Info((ctx.restoreMachineGuid.has_value() ? L"Restoring MachineGuid -> " : L"Resetting MachineGuid -> ") + targetGuid + tag);
        if (dry || WriteRegStringVal(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Cryptography", L"MachineGuid", targetGuid)) {
            ++ctx.stats.identifiersReset;
        } else {
            ctx.logger.Error(L"Failed to update MachineGuid.");
            ++ctx.stats.errorsEncountered;
        }
    }

    // 2. SQMClient MachineId (restore saved value on /REVERT if available)
    if (!ctx.config.skipMachineId) {
        const std::wstring targetSqm = ctx.restoreMachineId.value_or(GenerateGuidString(true));
        ctx.logger.Info((ctx.restoreMachineId.has_value() ? L"Restoring SQMClient MachineId -> " : L"Resetting SQMClient MachineId -> ") + targetSqm + tag);
        if (dry || WriteRegStringVal(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\SQMClient", L"MachineId", targetSqm)) {
            ++ctx.stats.identifiersReset;
        } else {
            ctx.logger.Error(L"Failed to update SQMClient MachineId.");
            ++ctx.stats.errorsEncountered;
        }
    }

    // 3. WSUS SusClientId & SusClientIdValidation
    if (!ctx.config.skipWsusId) {
        ctx.logger.Info(L"Resetting WSUS SusClientId & SusClientIdValidation" + tag);
        const bool ok = dry || (
            DeleteRegValueIfPresent(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\WindowsUpdate", L"SusClientId") &&
            DeleteRegValueIfPresent(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\WindowsUpdate", L"SusClientIdValidation"));
        if (ok) {
            ++ctx.stats.identifiersReset;
        } else {
            ctx.logger.Error(L"Failed to clear WSUS SusClientId.");
            ++ctx.stats.errorsEncountered;
        }
    }

    // 4. DHCPv6 DUID
    if (!ctx.config.skipDhcpv6Duid) {
        ctx.logger.Info(L"Resetting Tcpip6 Dhcpv6DUID" + tag);
        if (dry || DeleteRegValueIfPresent(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Services\\Tcpip6\\Parameters", L"Dhcpv6DUID")) {
            ++ctx.stats.identifiersReset;
        } else {
            ctx.logger.Error(L"Failed to clear Tcpip6 Dhcpv6DUID.");
            ++ctx.stats.errorsEncountered;
        }
    }

    // 5. MSDTC CID: register one-time boot-triggered SYSTEM task; remove pending task on /REVERT
    if (!ctx.config.skipMsdtcCid) {
        if (ctx.config.mode == ActionMode::Revert) {
            RemoveMsdtcBootTaskIfPresent(dry, ctx.logger, ctx.stats.errorsEncountered);
        } else if (ScheduleMsdtcBootResetTask(dry, ctx.logger, ctx.stats.errorsEncountered)) {
            ++ctx.stats.identifiersReset;
        }
    }

    // 6. IdentityCRL Device ID
    if (!ctx.config.skipDeviceId) {
        ctx.logger.Info(L"Resetting IdentityCRL Device ID" + tag);
        if (dry) {
            ++ctx.stats.identifiersReset;
        } else {
            const LONG st = ::RegDeleteTreeW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\IdentityCRL\\DeviceIdentities");
            if (st == ERROR_SUCCESS || st == ERROR_FILE_NOT_FOUND) {
                ++ctx.stats.identifiersReset;
            } else {
                ctx.logger.Error(L"Failed to delete IdentityCRL\\DeviceIdentities (error " + std::to_wstring(st) + L").");
                ++ctx.stats.errorsEncountered;
            }
        }
    }

    // 7. Global Device ID (only forced with /GDID; skipped by default when activated or /NGDID)
    if (ctx.config.forceGlobalDeviceId && !ctx.config.skipGlobalDeviceId) {
        const std::wstring newGdid = GenerateGuidString(true);
        ctx.logger.Info(L"Resetting Global Device ID (/GDID) -> " + newGdid + tag);
        if (dry || WriteRegStringVal(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\SQMClient", L"GlobalDeviceId", newGdid)) {
            ++ctx.stats.identifiersReset;
        } else {
            ctx.logger.Error(L"Failed to update GlobalDeviceId.");
            ++ctx.stats.errorsEncountered;
        }
    }

    return ExitCode::Ok;
}

} // namespace winsidshift
