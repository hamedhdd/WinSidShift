#include "engine/IdentifiersMutator.hpp"
#include "core/Logger.hpp"
#include "core/WinHandle.hpp"

#include <windows.h>
#include <comdef.h>
#include <objbase.h>
#include <rpc.h>
#include <sddl.h>
#include <taskschd.h>
#include <algorithm>
#include <cstdio>
#include <cwctype>
#include <set>
#include <vector>

namespace winsidshift {

namespace {

constexpr const wchar_t* kMsdtcTaskName = L"WinSidShift_ResetMSDTC";
constexpr const wchar_t* kStateKeyPath = L"SOFTWARE\\WinSidShift";
constexpr const wchar_t* kMsdtcAttemptsValue = L"MsdtcResetAttempts";
constexpr DWORD kMaxMsdtcAttempts = 3;

std::wstring FormatHResult(HRESULT hr) {
    wchar_t buf[16]{};
    std::swprintf(buf, sizeof(buf) / sizeof(buf[0]), L"0x%08lX", static_cast<unsigned long>(hr));
    return std::wstring(buf);
}

std::wstring GetSelfExecutablePath() {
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

std::wstring GetWindowsDirWithSlash() {
    wchar_t buf[MAX_PATH]{};
    const UINT len = ::GetWindowsDirectoryW(buf, MAX_PATH);
    if (len > 0 && len < MAX_PATH) {
        std::wstring dir(buf, len);
        if (!dir.empty() && dir.back() != L'\\') {
            dir.push_back(L'\\');
        }
        return dir;
    }
    return L"C:\\Windows\\";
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

std::wstring GetStagedDirPath() {
    return GetWindowsDirWithSlash() + L"WinSidShift";
}

std::wstring GetStagedExePath() {
    return GetStagedDirPath() + L"\\sidshift64.exe";
}

// Copies the running executable into a protected admin/SYSTEM-only staging directory
// (%SystemRoot%\WinSidShift\sidshift64.exe) so the boot task never depends on a
// user-writable folder or removable USB drive (prevents SYSTEM binary swapping).
bool StageExecutableForBootTask(ILogger& logger, std::wstring& stagedPathOut) {
    const std::wstring selfExe = GetSelfExecutablePath();
    if (selfExe.empty()) {
        logger.Error(L"Could not resolve current executable path for boot task staging.");
        return false;
    }

    const std::wstring stageDir = GetStagedDirPath();
    const std::wstring stageExe = GetStagedExePath();

    // Protected DACL: Full Control ONLY for NT AUTHORITY\SYSTEM and BUILTIN\Administrators
    PSECURITY_DESCRIPTOR rawSd = nullptr;
    if (!::ConvertStringSecurityDescriptorToSecurityDescriptorW(
            L"D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)", SDDL_REVISION_1, &rawSd, nullptr) ||
        rawSd == nullptr) {
        logger.Error(L"Failed to build protected security descriptor for staging directory.");
        return false;
    }
    UniqueLocalMem<void> sdGuard(rawSd);

    SECURITY_ATTRIBUTES sa{};
    sa.nLength = sizeof(sa);
    sa.lpSecurityDescriptor = rawSd;
    sa.bInheritHandle = FALSE;

    if (!::CreateDirectoryW(stageDir.c_str(), &sa)) {
        const DWORD err = ::GetLastError();
        if (err != ERROR_ALREADY_EXISTS) {
            logger.Error(L"Failed to create staging directory " + stageDir + L" (error " + std::to_wstring(err) + L").");
            return false;
        }
    }

    // Verify the staging path passes strict admin-only allowlist & ancestor symlink checks
    if (!LogPathSecurity::IsAdminOnlyLogDestination(stageExe)) {
        logger.Error(L"Staging path failed strict admin-only directory security check: " + stageExe);
        return false;
    }

    if (!::CopyFileW(selfExe.c_str(), stageExe.c_str(), FALSE)) {
        const DWORD err = ::GetLastError();
        logger.Error(L"Failed to copy executable to " + stageExe + L" (error " + std::to_wstring(err) + L").");
        return false;
    }

    stagedPathOut = stageExe;
    return true;
}

void CleanupStagedExecutable(ILogger& logger) {
    const std::wstring stageExe = GetStagedExePath();
    const std::wstring stageDir = GetStagedDirPath();

    if (::GetFileAttributesW(stageExe.c_str()) != INVALID_FILE_ATTRIBUTES) {
        if (!::DeleteFileW(stageExe.c_str())) {
            // Running binary cannot delete itself immediately; schedule removal on next reboot.
            if (::MoveFileExW(stageExe.c_str(), nullptr, MOVEFILE_DELAY_UNTIL_REBOOT)) {
                logger.Info(L"Scheduled staged executable cleanup on next reboot: " + stageExe);
            }
        }
    }
    if (::GetFileAttributesW(stageDir.c_str()) != INVALID_FILE_ATTRIBUTES) {
        if (!::RemoveDirectoryW(stageDir.c_str())) {
            ::MoveFileExW(stageDir.c_str(), nullptr, MOVEFILE_DELAY_UNTIL_REBOOT);
        }
    }
}

DWORD IncrementMsdtcAttemptCounter() {
    HKEY raw = nullptr;
    if (::RegCreateKeyExW(HKEY_LOCAL_MACHINE, kStateKeyPath, 0, nullptr, REG_OPTION_NON_VOLATILE,
                          KEY_READ | KEY_WRITE | KEY_WOW64_64KEY, nullptr, &raw, nullptr) != ERROR_SUCCESS) {
        return 1;
    }
    UniqueRegKey guard(raw);

    DWORD count = 0;
    DWORD type = 0;
    DWORD size = sizeof(DWORD);
    if (::RegQueryValueExW(guard.get(), kMsdtcAttemptsValue, nullptr, &type,
                           reinterpret_cast<LPBYTE>(&count), &size) != ERROR_SUCCESS ||
        type != REG_DWORD) {
        count = 0;
    }
    ++count;
    ::RegSetValueExW(guard.get(), kMsdtcAttemptsValue, 0, REG_DWORD,
                     reinterpret_cast<const BYTE*>(&count), sizeof(DWORD));
    return count;
}

void ClearMsdtcAttemptCounter() {
    bool isEmpty = false;
    {
        HKEY raw = nullptr;
        if (::RegOpenKeyExW(HKEY_LOCAL_MACHINE, kStateKeyPath, 0,
                            KEY_READ | KEY_WRITE | KEY_WOW64_64KEY, &raw) != ERROR_SUCCESS) {
            return;
        }
        UniqueRegKey guard(raw);
        ::RegDeleteValueW(guard.get(), kMsdtcAttemptsValue);

        DWORD subKeys = 0;
        DWORD values = 0;
        if (::RegQueryInfoKeyW(guard.get(), nullptr, nullptr, nullptr, &subKeys, nullptr, nullptr,
                               &values, nullptr, nullptr, nullptr, nullptr) == ERROR_SUCCESS &&
            subKeys == 0 && values == 0) {
            isEmpty = true;
        }
    }
    // If /RMT cleared the state key earlier, remove the empty key left behind by the retry counter.
    if (isEmpty) {
        ::RegDeleteKeyExW(HKEY_LOCAL_MACHINE, kStateKeyPath, KEY_WOW64_64KEY, 0);
    }
}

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

std::vector<std::wstring> EnumerateSubKeyNames(HKEY root, const wchar_t* subKey) {
    std::vector<std::wstring> names;
    HKEY raw = nullptr;
    if (::RegOpenKeyExW(root, subKey, 0, KEY_READ | KEY_WOW64_64KEY, &raw) != ERROR_SUCCESS) {
        return names;
    }
    UniqueRegKey guard(raw);

    DWORD subCount = 0;
    DWORD maxLen = 0;
    if (::RegQueryInfoKeyW(guard.get(), nullptr, nullptr, nullptr, &subCount, &maxLen,
                           nullptr, nullptr, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS ||
        subCount == 0) {
        return names;
    }

    names.reserve(subCount);
    std::vector<wchar_t> buf(static_cast<std::size_t>(maxLen) + 2, L'\0');
    for (DWORD i = 0; i < subCount; ++i) {
        DWORD len = static_cast<DWORD>(buf.size());
        if (::RegEnumKeyExW(guard.get(), i, buf.data(), &len, nullptr, nullptr, nullptr, nullptr) == ERROR_SUCCESS) {
            names.emplace_back(buf.data(), len);
        }
    }
    return names;
}

bool MsdtcServiceExists() {
    UniqueScHandle scm(::OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT));
    if (!scm) {
        return false;
    }
    UniqueScHandle svc(::OpenServiceW(scm.get(), L"MSDTC", SERVICE_QUERY_STATUS));
    return svc != nullptr;
}

bool RunHiddenProcess(const std::wstring& exePath, const std::wstring& args, DWORD& exitCodeOut, DWORD& win32ErrOut) {
    exitCodeOut = static_cast<DWORD>(-1);
    win32ErrOut = ERROR_SUCCESS;

    std::wstring cmdLine = L"\"" + exePath + L"\" " + args;
    std::vector<wchar_t> mutableCmd(cmdLine.begin(), cmdLine.end());
    mutableCmd.push_back(L'\0');

    STARTUPINFOW si{};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi{};

    if (!::CreateProcessW(
            exePath.c_str(),
            mutableCmd.data(),
            nullptr,
            nullptr,
            FALSE,
            CREATE_NO_WINDOW,
            nullptr,
            nullptr,
            &si,
            &pi)) {
        win32ErrOut = ::GetLastError();
        return false;
    }

    UniqueHandle procGuard(pi.hProcess);
    UniqueHandle threadGuard(pi.hThread);

    const DWORD waitRc = ::WaitForSingleObject(procGuard.get(), 120000);
    if (waitRc != WAIT_OBJECT_0) {
        win32ErrOut = (waitRc == WAIT_TIMEOUT) ? ERROR_TIMEOUT : ::GetLastError();
        return false;
    }
    if (!::GetExitCodeProcess(procGuard.get(), &exitCodeOut)) {
        win32ErrOut = ::GetLastError();
        return false;
    }
    return true;
}

bool RemoveMsdtcBootTaskIfPresent(bool dryRun, ILogger& logger, std::uint64_t& errorsOut) {
    if (dryRun) {
        logger.Info(L"Removing pending MSDTC boot task if present [DRY-RUN].");
        return true;
    }

    const HRESULT hrInit = ::CoInitializeEx(nullptr, COINIT_MULTITHREADED);
    const bool shouldUninit = SUCCEEDED(hrInit);
    bool removedOrAbsent = false;
    const wchar_t* failedStep = L"CoCreateInstance";
    HRESULT hr = E_FAIL;

    ITaskService* pService = nullptr;
    hr = ::CoCreateInstance(CLSID_TaskScheduler, nullptr, CLSCTX_INPROC_SERVER,
                            IID_ITaskService, reinterpret_cast<void**>(&pService));
    if (SUCCEEDED(hr) && pService != nullptr) {
        failedStep = L"ITaskService::Connect";
        hr = pService->Connect(_variant_t(), _variant_t(), _variant_t(), _variant_t());
        if (SUCCEEDED(hr)) {
            failedStep = L"ITaskService::GetFolder";
            ITaskFolder* pRoot = nullptr;
            hr = pService->GetFolder(_bstr_t(L"\\"), &pRoot);
            if (SUCCEEDED(hr) && pRoot != nullptr) {
                failedStep = L"ITaskFolder::DeleteTask";
                hr = pRoot->DeleteTask(_bstr_t(kMsdtcTaskName), 0);
                if (SUCCEEDED(hr)) {
                    logger.Info(L"Removed MSDTC boot reset task (\\WinSidShift_ResetMSDTC).");
                    removedOrAbsent = true;
                } else if (hr == HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND)) {
                    removedOrAbsent = true;
                }
                pRoot->Release();
            }
        }
        pService->Release();
    }

    if (shouldUninit) {
        ::CoUninitialize();
    }

    if (!removedOrAbsent) {
        logger.Error(std::wstring(L"Failed to remove MSDTC boot task at step ") + failedStep +
                     L" (HRESULT " + FormatHResult(hr) + L").");
        ++errorsOut;
    }
    return removedOrAbsent;
}

bool ScheduleMsdtcBootResetTask(bool dryRun, ILogger& logger, std::uint64_t& errorsOut) {
    if (!KeyExists(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Classes\\CID")) {
        logger.Info(L"MSDTC CID key not present; skipping MSDTC reset.");
        return false;
    }

    const std::wstring sys32 = GetSystem32Dir();
    const std::wstring msdtcExe = sys32 + L"msdtc.exe";
    const DWORD attrs = ::GetFileAttributesW(msdtcExe.c_str());
    if (attrs == INVALID_FILE_ATTRIBUTES || (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0) {
        logger.Info(L"msdtc.exe not present; skipping MSDTC reset.");
        return false;
    }

    if (dryRun) {
        logger.Info(L"Scheduling one-time SYSTEM boot task (\\WinSidShift_ResetMSDTC) -> \"" +
                    GetStagedExePath() + L"\" /MSDTCRESET [DRY-RUN].");
        return true;
    }

    // Stage executable into protected admin/SYSTEM-only directory (%SystemRoot%\WinSidShift)
    std::wstring stagedExe;
    if (!StageExecutableForBootTask(logger, stagedExe)) {
        ++errorsOut;
        return false;
    }
    ClearMsdtcAttemptCounter();

    const HRESULT hrInit = ::CoInitializeEx(nullptr, COINIT_MULTITHREADED);
    const bool shouldUninit = SUCCEEDED(hrInit);
    bool registered = false;
    const wchar_t* failedStep = L"CoCreateInstance";
    HRESULT hr = E_FAIL;

    ITaskService* pService = nullptr;
    hr = ::CoCreateInstance(CLSID_TaskScheduler, nullptr, CLSCTX_INPROC_SERVER,
                            IID_ITaskService, reinterpret_cast<void**>(&pService));
    if (SUCCEEDED(hr) && pService != nullptr) {
        failedStep = L"ITaskService::Connect";
        hr = pService->Connect(_variant_t(), _variant_t(), _variant_t(), _variant_t());
        if (SUCCEEDED(hr)) {
            failedStep = L"ITaskService::GetFolder";
            ITaskFolder* pRoot = nullptr;
            hr = pService->GetFolder(_bstr_t(L"\\"), &pRoot);
            if (SUCCEEDED(hr) && pRoot != nullptr) {
                failedStep = L"ITaskService::NewTask";
                ITaskDefinition* pTask = nullptr;
                hr = pService->NewTask(0, &pTask);
                if (SUCCEEDED(hr) && pTask != nullptr) {
                    IPrincipal* pPrincipal = nullptr;
                    failedStep = L"get_Principal";
                    hr = pTask->get_Principal(&pPrincipal);
                    if (SUCCEEDED(hr) && pPrincipal != nullptr) {
                        pPrincipal->put_UserId(_bstr_t(L"NT AUTHORITY\\SYSTEM"));
                        pPrincipal->put_LogonType(TASK_LOGON_SERVICE_ACCOUNT);
                        pPrincipal->put_RunLevel(TASK_RUNLEVEL_HIGHEST);
                        pPrincipal->Release();
                    }

                    if (SUCCEEDED(hr)) {
                        ITaskSettings* pSettings = nullptr;
                        failedStep = L"get_Settings";
                        hr = pTask->get_Settings(&pSettings);
                        if (SUCCEEDED(hr) && pSettings != nullptr) {
                            pSettings->put_StartWhenAvailable(VARIANT_TRUE);
                            pSettings->put_DisallowStartIfOnBatteries(VARIANT_FALSE);
                            pSettings->put_StopIfGoingOnBatteries(VARIANT_FALSE);
                            pSettings->put_Hidden(VARIANT_TRUE);
                            pSettings->Release();
                        }
                    }

                    if (SUCCEEDED(hr)) {
                        ITriggerCollection* pTriggers = nullptr;
                        failedStep = L"get_Triggers";
                        hr = pTask->get_Triggers(&pTriggers);
                        if (SUCCEEDED(hr) && pTriggers != nullptr) {
                            ITrigger* pTrigger = nullptr;
                            failedStep = L"ITriggerCollection::Create(BOOT)";
                            hr = pTriggers->Create(TASK_TRIGGER_BOOT, &pTrigger);
                            if (SUCCEEDED(hr) && pTrigger != nullptr) {
                                hr = pTrigger->put_Enabled(VARIANT_TRUE);
                                pTrigger->Release();
                            }
                            pTriggers->Release();
                        }
                    }

                    if (SUCCEEDED(hr)) {
                        IActionCollection* pActions = nullptr;
                        failedStep = L"get_Actions";
                        hr = pTask->get_Actions(&pActions);
                        if (SUCCEEDED(hr) && pActions != nullptr) {
                            IAction* pAction = nullptr;
                            failedStep = L"IActionCollection::Create(EXEC)";
                            hr = pActions->Create(TASK_ACTION_EXEC, &pAction);
                            if (SUCCEEDED(hr) && pAction != nullptr) {
                                IExecAction* pExec = nullptr;
                                failedStep = L"QueryInterface(IExecAction)";
                                hr = pAction->QueryInterface(IID_IExecAction, reinterpret_cast<void**>(&pExec));
                                pAction->Release();
                                if (SUCCEEDED(hr) && pExec != nullptr) {
                                    failedStep = L"IExecAction::put_Path";
                                    hr = pExec->put_Path(_bstr_t(stagedExe.c_str()));
                                    if (SUCCEEDED(hr)) {
                                        failedStep = L"IExecAction::put_Arguments";
                                        hr = pExec->put_Arguments(_bstr_t(L"/MSDTCRESET"));
                                    }
                                    pExec->Release();
                                }
                            }
                            pActions->Release();
                        }
                    }

                    if (SUCCEEDED(hr)) {
                        IRegisteredTask* pRegTask = nullptr;
                        failedStep = L"RegisterTaskDefinition";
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
        logger.Error(std::wstring(L"Failed to register MSDTC boot task (\\WinSidShift_ResetMSDTC) at step ") +
                     failedStep + L" (HRESULT " + FormatHResult(hr) + L").");
        CleanupStagedExecutable(logger);
        ++errorsOut;
        return false;
    }

    logger.Info(L"Registered one-time SYSTEM boot task (\\WinSidShift_ResetMSDTC) -> \"" +
                stagedExe + L"\" /MSDTCRESET.");
    return true;
}

} // namespace

std::wstring IdentifiersMutator::GenerateGuidString(bool withBraces) {
    GUID guid{};
    if (::UuidCreate(&guid) != RPC_S_OK) {
        return {};
    }

    // Use Win32 StringFromGUID2 — guaranteed {8-4-4-4-12} format (38 chars + NUL).
    wchar_t buf[40]{};
    const int chars = ::StringFromGUID2(guid, buf, static_cast<int>(std::size(buf)));
    if (chars != 39) {
        return {};
    }

    std::wstring result(buf);
    if (!withBraces) {
        // Strip leading '{' and trailing '}' and lowercase to match MachineGuid format
        result = result.substr(1, result.size() - 2);
        std::transform(result.begin(), result.end(), result.begin(), [](wchar_t c) {
            return static_cast<wchar_t>(std::towlower(c));
        });
    }
    return result;
}

bool IdentifiersMutator::DidMsdtcCidsChange(
    const std::vector<std::wstring>& beforeCids,
    const std::vector<std::wstring>& afterCids) {
    if (afterCids.empty()) {
        return false;
    }

    auto toLower = [](std::wstring s) {
        std::transform(s.begin(), s.end(), s.begin(), [](wchar_t c) {
            return static_cast<wchar_t>(std::towlower(c));
        });
        return s;
    };

    std::set<std::wstring> oldSet;
    for (const auto& id : beforeCids) {
        oldSet.insert(toLower(id));
    }

    for (const auto& id : afterCids) {
        if (oldSet.count(toLower(id)) > 0) {
            return false; // An old template CID survived!
        }
    }
    return true;
}

ExitCode IdentifiersMutator::ExecuteMsdtcBootReset(ILogger& logger) {
    const DWORD attempt = IncrementMsdtcAttemptCounter();
    const std::wstring msdtcExe = GetSystem32Dir() + L"msdtc.exe";
    logger.Info(L"Starting boot-time MSDTC CID reset (attempt " + std::to_wstring(attempt) +
                L"/" + std::to_wstring(kMaxMsdtcAttempts) + L") via " + msdtcExe + L"...");

    // Snapshot existing CID and CID.Local subkey GUIDs BEFORE running -uninstall
    const auto beforeCids = EnumerateSubKeyNames(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Classes\\CID");
    const auto beforeLocalCids = EnumerateSubKeyNames(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Classes\\CID.Local");
    logger.Info(L"Pre-reset MSDTC CIDs: CID=" + std::to_wstring(beforeCids.size()) +
                L", CID.Local=" + std::to_wstring(beforeLocalCids.size()));

    DWORD uninstallExit = 0;
    DWORD installExit = 0;
    DWORD win32Err = ERROR_SUCCESS;

    if (!RunHiddenProcess(msdtcExe, L"-uninstall", uninstallExit, win32Err)) {
        logger.Error(L"Failed to launch msdtc -uninstall (Win32 error " + std::to_wstring(win32Err) + L").");
    } else {
        logger.Info(L"msdtc -uninstall exited with code " + std::to_wstring(uninstallExit) + L".");
    }

    bool installLaunched = RunHiddenProcess(msdtcExe, L"-install", installExit, win32Err);
    if (!installLaunched) {
        logger.Error(L"Failed to launch msdtc -install (Win32 error " + std::to_wstring(win32Err) + L").");
    } else {
        logger.Info(L"msdtc -install exited with code " + std::to_wstring(installExit) + L".");
    }

    // Compare before-and-after CID subkeys to directly prove MSDTC regenerated new GUIDs
    const bool svcPresent = MsdtcServiceExists();
    const auto afterCids = EnumerateSubKeyNames(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Classes\\CID");
    const auto afterLocalCids = EnumerateSubKeyNames(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Classes\\CID.Local");
    const bool cidsChanged = DidMsdtcCidsChange(beforeCids, afterCids);
    const bool localChanged = beforeLocalCids.empty() ? true : DidMsdtcCidsChange(beforeLocalCids, afterLocalCids);
    const bool succeeded = installLaunched && svcPresent && cidsChanged && localChanged;

    if (succeeded) {
        if (installExit != 0) {
            logger.Warn(L"msdtc -install returned exit code " + std::to_wstring(installExit) +
                        L", but MSDTC service is present and all CIDs regenerated (CID=" +
                        std::to_wstring(afterCids.size()) + L", CID.Local=" +
                        std::to_wstring(afterLocalCids.size()) + L"); treating reset as succeeded.");
        } else {
            logger.Info(L"MSDTC CID regeneration verified (exit=0, service=present, new CIDs=" +
                        std::to_wstring(afterCids.size()) + L", new CID.Local=" +
                        std::to_wstring(afterLocalCids.size()) + L"). Cleaning up boot task and staged binary.");
        }
        std::uint64_t cleanupErrors = 0;
        RemoveMsdtcBootTaskIfPresent(false, logger, cleanupErrors);
        ClearMsdtcAttemptCounter();
        CleanupStagedExecutable(logger);
        return cleanupErrors == 0 ? ExitCode::Ok : ExitCode::GeneralError;
    }

    logger.Error(L"MSDTC CID reset verification failed (launched=" + std::wstring(installLaunched ? L"true" : L"false") +
                 L", uninstallExit=" + std::to_wstring(uninstallExit) +
                 L", installExit=" + std::to_wstring(installExit) +
                 L", service=" + std::wstring(svcPresent ? L"present" : L"missing") +
                 L", afterCIDs=" + std::to_wstring(afterCids.size()) +
                 L", cidsChanged=" + std::wstring(cidsChanged ? L"true" : L"false") +
                 L", localChanged=" + std::wstring(localChanged ? L"true" : L"false") + L").");

    if (attempt >= kMaxMsdtcAttempts) {
        logger.Error(L"MSDTC reset reached maximum retries (" + std::to_wstring(kMaxMsdtcAttempts) +
                     L"). Removing boot task to stop retry loop; run 'msdtc -install' manually if MSDTC is missing.");
        std::uint64_t cleanupErrors = 0;
        RemoveMsdtcBootTaskIfPresent(false, logger, cleanupErrors);
        ClearMsdtcAttemptCounter();
        CleanupStagedExecutable(logger);
        return ExitCode::GeneralError;
    }

    logger.Warn(L"Keeping \\WinSidShift_ResetMSDTC for retry on next boot (attempt " +
                std::to_wstring(attempt) + L"/" + std::to_wstring(kMaxMsdtcAttempts) + L").");
    return ExitCode::SystemError;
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

    // 5. MSDTC CID: stage exe into %SystemRoot%\WinSidShift and register SYSTEM boot task; remove + clean up on /REVERT
    if (!ctx.config.skipMsdtcCid) {
        if (ctx.config.mode == ActionMode::Revert) {
            RemoveMsdtcBootTaskIfPresent(dry, ctx.logger, ctx.stats.errorsEncountered);
            if (!dry) {
                ClearMsdtcAttemptCounter();
                CleanupStagedExecutable(ctx.logger);
            }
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

    // 8. Windows Search index reset (unless /NRS) so Search rebuilds cleanly on first logon
    if (!ctx.config.skipSearchReset) {
        ctx.logger.Info(L"Triggering Windows Search index rebuild (SetupCompletedSuccessfully=0)" + tag);
        if (dry) {
            ++ctx.stats.identifiersReset;
        } else {
            HKEY rawSearch = nullptr;
            const LONG openSt = ::RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows Search", 0,
                                                KEY_WRITE | KEY_WOW64_64KEY, &rawSearch);
            if (openSt == ERROR_SUCCESS && rawSearch != nullptr) {
                UniqueRegKey searchGuard(rawSearch);
                const DWORD zero = 0;
                const LONG setSt = ::RegSetValueExW(searchGuard.get(), L"SetupCompletedSuccessfully", 0, REG_DWORD,
                                                    reinterpret_cast<const BYTE*>(&zero), sizeof(DWORD));
                if (setSt == ERROR_SUCCESS) {
                    ++ctx.stats.identifiersReset;
                } else {
                    ctx.logger.Error(L"Failed to set Windows Search\\SetupCompletedSuccessfully=0 (error " +
                                     std::to_wstring(setSt) + L").");
                    ++ctx.stats.errorsEncountered;
                }
            } else if (openSt == ERROR_FILE_NOT_FOUND) {
                ctx.logger.Info(L"HKLM\\SOFTWARE\\Microsoft\\Windows Search key not present; skipping Search reset.");
            } else {
                ctx.logger.Error(L"Failed to open HKLM\\SOFTWARE\\Microsoft\\Windows Search for reset (error " +
                                 std::to_wstring(openSt) + L").");
                ++ctx.stats.errorsEncountered;
            }
        }
    }

    return ExitCode::Ok;
}

} // namespace winsidshift
