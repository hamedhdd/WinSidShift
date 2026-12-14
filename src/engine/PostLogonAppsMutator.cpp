#include "engine/PostLogonAppsMutator.hpp"
#include "core/Logger.hpp"
#include "core/WinHandle.hpp"
#include "engine/StateStore.hpp"

#include <windows.h>
#include <comdef.h>
#include <sddl.h>
#include <taskschd.h>
#include <cstdio>
#include <cwctype>
#include <vector>

namespace winsidshift {

namespace {

constexpr const wchar_t* kPostLogonTaskName = L"WinSidShift_PostLogon";

std::wstring FormatHResult(HRESULT hr) {
    wchar_t buf[16]{};
    std::swprintf(buf, sizeof(buf) / sizeof(buf[0]), L"0x%08lX", static_cast<unsigned long>(hr));
    return std::wstring(buf);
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

std::wstring GetStageDirPath() {
    return GetWindowsDirWithSlash() + L"WinSidShift";
}

std::wstring GetPostLogonScriptPath() {
    return GetStageDirPath() + L"\\postlogon.ps1";
}

// Sanitizes a PackageFamilyName filter token so only safe identifier/wildcard characters
// (letters, digits, '.', '-', '_', '*', '!') ever enter the generated PowerShell script.
std::wstring SanitizeFilterToken(const std::wstring& raw) {
    std::wstring out;
    out.reserve(raw.size());
    for (wchar_t c : raw) {
        const bool ok = (c >= L'A' && c <= L'Z') || (c >= L'a' && c <= L'z') ||
                        (c >= L'0' && c <= L'9') || c == L'.' || c == L'-' ||
                        c == L'_' || c == L'*';
        if (ok) {
            out.push_back(c);
        }
    }
    return out;
}

std::string WideToUtf8(const std::wstring& wide) {
    if (wide.empty()) {
        return {};
    }
    const int needed = ::WideCharToMultiByte(
        CP_UTF8, 0, wide.data(), static_cast<int>(wide.size()), nullptr, 0, nullptr, nullptr);
    if (needed <= 0) {
        return {};
    }
    std::string out(static_cast<std::size_t>(needed), '\0');
    ::WideCharToMultiByte(
        CP_UTF8, 0, wide.data(), static_cast<int>(wide.size()), out.data(), needed, nullptr, nullptr);
    return out;
}

bool WriteProtectedScriptFile(const std::wstring& scriptContent, ILogger& logger) {
    const std::wstring stageDir = GetStageDirPath();
    const std::wstring scriptPath = GetPostLogonScriptPath();

    // Protected DACL: SYSTEM & Administrators = Full Control; BUILTIN\Users = Read & Execute ONLY
    // (standard users can execute the script at logon, zero write/modify/delete permissions).
    PSECURITY_DESCRIPTOR rawSd = nullptr;
    if (!::ConvertStringSecurityDescriptorToSecurityDescriptorW(
            L"D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FRFX;;;BU)", SDDL_REVISION_1, &rawSd, nullptr) ||
        rawSd == nullptr) {
        logger.Error(L"Failed to create protected SD for post-logon staging directory.");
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
        // Ensure existing directory grants RX to BUILTIN\Users (if MSDTC staging created it SY/BA-only)
        ::SetFileSecurityW(stageDir.c_str(), DACL_SECURITY_INFORMATION, rawSd);
    }

    if (!LogPathSecurity::IsAdminOnlyLogDestination(scriptPath)) {
        logger.Error(L"Post-logon script path failed strict admin-only write check: " + scriptPath);
        return false;
    }

    HANDLE raw = ::CreateFileW(
        scriptPath.c_str(),
        GENERIC_WRITE | FILE_READ_ATTRIBUTES,
        0,
        &sa,
        CREATE_ALWAYS,
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
        nullptr);
    if (raw == INVALID_HANDLE_VALUE) {
        logger.Error(L"Failed to write post-logon script " + scriptPath +
                     L" (error " + std::to_wstring(::GetLastError()) + L").");
        return false;
    }
    UniqueHandle fileGuard(raw);

    BY_HANDLE_FILE_INFORMATION info{};
    if (!::GetFileInformationByHandle(fileGuard.get(), &info) ||
        (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
        logger.Error(L"Refusing to write post-logon script to reparse point: " + scriptPath);
        return false;
    }

    const std::string utf8 = WideToUtf8(scriptContent);
    DWORD written = 0;
    if (!::WriteFile(fileGuard.get(), utf8.data(), static_cast<DWORD>(utf8.size()), &written, nullptr) ||
        written != utf8.size()) {
        logger.Error(L"Failed to write full post-logon script content.");
        return false;
    }
    return true;
}

} // namespace

std::vector<std::wstring> PostLogonAppsMutator::ParseFilterTokens(const std::wstring& filterList) {
    std::vector<std::wstring> tokens;
    std::size_t start = 0;
    while (start < filterList.size()) {
        std::size_t end = filterList.find(L';', start);
        if (end == std::wstring::npos) {
            end = filterList.size();
        }
        const std::wstring clean = SanitizeFilterToken(filterList.substr(start, end - start));
        if (!clean.empty()) {
            tokens.push_back(clean);
        }
        start = end + 1;
    }
    return tokens;
}

std::wstring PostLogonAppsMutator::BuildPostLogonScript(
    const std::wstring& versionTag,
    bool resetAllApps,
    const std::wstring& resetAppsFilter) {
    const std::wstring safeVer = SanitizeFilterToken(versionTag);
    const auto tokens = ParseFilterTokens(resetAppsFilter);

    std::wstring includeArr = L"@(";
    std::wstring excludeArr = L"@(";
    bool firstInc = true;
    bool firstExc = true;
    for (const auto& tok : tokens) {
        if (tok[0] == L'-' && tok.size() > 1) {
            if (!firstExc) excludeArr += L", ";
            excludeArr += L"'" + tok.substr(1) + L"'";
            firstExc = false;
        } else if (tok[0] != L'-') {
            if (!firstInc) includeArr += L", ";
            includeArr += L"'" + tok + L"'";
            firstInc = false;
        }
    }
    includeArr += L")";
    excludeArr += L")";

    std::wstring ps;
    ps += L"# WinSidShift Post-Logon UWP / Store App & Security Center Repair\n";
    ps += L"$ErrorActionPreference = 'SilentlyContinue'\n";
    ps += L"$targetVer = '" + safeVer + L"'\n";
    ps += L"$regPath = 'HKCU:\\SOFTWARE\\WinSidShift'\n";
    ps += L"$doneVer = (Get-ItemProperty -Path $regPath -Name 'PostLogonVersion' -ErrorAction SilentlyContinue).PostLogonVersion\n";
    ps += L"if ($doneVer -eq $targetVer) { exit 0 }\n\n";

    ps += L"$logPath = Join-Path $env:LOCALAPPDATA 'WinSidShift_PostLogon.log'\n";
    ps += L"function Write-Log($msg) { \"[$([DateTime]::UtcNow.ToString('o'))] $msg\" | Out-File -FilePath $logPath -Append -Encoding utf8 }\n";
    ps += L"Write-Log \"Starting post-logon UWP app repair for $env:USERNAME (version=$targetVer)\"\n\n";

    ps += L"$includePatterns = " + includeArr + L"\n";
    ps += L"$excludePatterns = " + excludeArr + L"\n";
    ps += L"$doReset = $" + std::wstring(resetAllApps ? L"true" : L"false") + L"\n\n";

    ps += L"function Test-AppSelected([string]$pfn, [string]$name) {\n";
    ps += L"    foreach ($ex in $excludePatterns) {\n";
    ps += L"        if (($pfn -and $pfn -like $ex) -or ($name -and $name -like $ex)) { return $false }\n";
    ps += L"    }\n";
    ps += L"    if ($includePatterns.Count -eq 0) { return $true }\n";
    ps += L"    foreach ($inc in $includePatterns) {\n";
    ps += L"        if (($pfn -and $pfn -like $inc) -or ($name -and $name -like $inc)) { return $true }\n";
    ps += L"    }\n";
    ps += L"    return $false\n";
    ps += L"}\n\n";

    ps += L"$registered = 0\n";
    ps += L"$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)\n\n";

    // Elevated path: Get-AppxPackage -AllUsers (verified on live Windows 11)
    ps += L"if ($isAdmin) {\n";
    ps += L"    $pkgs = Get-AppxPackage -AllUsers\n";
    ps += L"    foreach ($pkg in $pkgs) {\n";
    ps += L"        if (-not (Test-AppSelected $pkg.PackageFamilyName $pkg.Name)) { continue }\n";
    ps += L"        $manifest = Join-Path $pkg.InstallLocation 'AppXManifest.xml'\n";
    ps += L"        if (Test-Path $manifest) {\n";
    ps += L"            Add-AppxPackage -DisableDevelopmentMode -Register $manifest -ErrorAction SilentlyContinue\n";
    ps += L"            if ($?) { $registered++ }\n";
    ps += L"            if ($doReset -and (Get-Command Reset-AppxPackage -ErrorAction SilentlyContinue)) {\n";
    ps += L"                Reset-AppxPackage -Package $pkg.PackageFullName -ErrorAction SilentlyContinue\n";
    ps += L"            }\n";
    ps += L"        }\n";
    ps += L"    }\n";
    ps += L"} else {\n";
    // Standard-user path: SystemApps + AppxAllUserStore (world-readable HKLM keys)
    ps += L"    $sysApps = Join-Path $env:SystemRoot 'SystemApps'\n";
    ps += L"    Get-ChildItem -Path $sysApps -Directory -ErrorAction SilentlyContinue | ForEach-Object {\n";
    ps += L"        if (-not (Test-AppSelected $_.Name $_.Name)) { return }\n";
    ps += L"        $manifest = Join-Path $_.FullName 'AppxManifest.xml'\n";
    ps += L"        if (Test-Path $manifest) {\n";
    ps += L"            Add-AppxPackage -DisableDevelopmentMode -Register $manifest -ErrorAction SilentlyContinue\n";
    ps += L"            if ($?) { $registered++ }\n";
    ps += L"        }\n";
    ps += L"    }\n";
    ps += L"    $inboxKey = 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Appx\\AppxAllUserStore\\InboxApplications'\n";
    ps += L"    Get-ChildItem -Path $inboxKey -ErrorAction SilentlyContinue | ForEach-Object {\n";
    ps += L"        if (-not (Test-AppSelected $_.PSChildName $_.PSChildName)) { return }\n";
    ps += L"        $m = (Get-ItemProperty -Path $_.PSPath -ErrorAction SilentlyContinue).Path\n";
    ps += L"        if ($m -and (Test-Path $m)) {\n";
    ps += L"            Add-AppxPackage -DisableDevelopmentMode -Register $m -ErrorAction SilentlyContinue\n";
    ps += L"            if ($?) { $registered++ }\n";
    ps += L"        }\n";
    ps += L"    }\n";
    ps += L"    $appsKey = 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Appx\\AppxAllUserStore\\Applications'\n";
    ps += L"    Get-ChildItem -Path $appsKey -ErrorAction SilentlyContinue | ForEach-Object {\n";
    ps += L"        $parts = $_.PSChildName -split '_'\n";
    ps += L"        if ($parts.Count -ge 2) {\n";
    ps += L"            $pfn = \"$($parts[0])_$($parts[-1])\"\n";
    ps += L"            if (-not (Test-AppSelected $pfn $parts[0])) { return }\n";
    ps += L"            Add-AppxPackage -RegisterByFamilyName -MainPackage $pfn -ErrorAction SilentlyContinue\n";
    ps += L"            if ($?) { $registered++ }\n";
    ps += L"        }\n";
    ps += L"    }\n";
    ps += L"}\n\n";

    ps += L"if (-not (Test-Path $regPath)) { New-Item -Path $regPath -Force | Out-Null }\n";
    ps += L"Set-ItemProperty -Path $regPath -Name 'PostLogonVersion' -Value $targetVer -Type String\n";
    ps += L"Write-Log \"Completed post-logon UWP app repair. Registered=$registered\"\n";
    return ps;
}

bool PostLogonAppsMutator::ShouldRun(const MutationContext& ctx) const {
    return !ctx.config.noSidChange && !ctx.config.noPostProcessing;
}

ExitCode PostLogonAppsMutator::Execute(MutationContext& ctx) {
    const std::wstring scriptPath = GetPostLogonScriptPath();
    if (ctx.config.dryRun) {
        ctx.logger.Info(L"Scheduling per-user post-logon UWP/Security Center repair task (\\WinSidShift_PostLogon) -> " +
                        scriptPath + L" [DRY-RUN]");
        return ExitCode::Ok;
    }

    const std::wstring versionTag = RegistryStateStore::CurrentUtcIso8601();
    const std::wstring script = BuildPostLogonScript(versionTag, ctx.config.resetAllApps, ctx.config.resetAppsFilter);
    if (!WriteProtectedScriptFile(script, ctx.logger)) {
        ++ctx.stats.errorsEncountered;
        return ExitCode::Ok;
    }

    const std::wstring psExe = GetSystem32Dir() + L"WindowsPowerShell\\v1.0\\powershell.exe";
    const std::wstring psArgs =
        L"-NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File \"" + scriptPath + L"\"";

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
                    // Principal: BUILTIN\Users group so it runs in every user's interactive logon session
                    // with highest available privileges (elevated for admins, LUA for standard users, zero UAC).
                    IPrincipal* pPrincipal = nullptr;
                    failedStep = L"get_Principal";
                    hr = pTask->get_Principal(&pPrincipal);
                    if (SUCCEEDED(hr) && pPrincipal != nullptr) {
                        pPrincipal->put_GroupId(_bstr_t(L"BUILTIN\\Users"));
                        pPrincipal->put_LogonType(TASK_LOGON_GROUP);
                        pPrincipal->put_RunLevel(TASK_RUNLEVEL_HIGHEST);
                        pPrincipal->Release();
                    }

                    if (SUCCEEDED(hr)) {
                        ITaskSettings* pSettings = nullptr;
                        failedStep = L"get_Settings";
                        hr = pTask->get_Settings(&pSettings);
                        if (SUCCEEDED(hr) && pSettings != nullptr) {
                            pSettings->put_DisallowStartIfOnBatteries(VARIANT_FALSE);
                            pSettings->put_StopIfGoingOnBatteries(VARIANT_FALSE);
                            pSettings->put_Hidden(VARIANT_TRUE);
                            pSettings->put_MultipleInstances(TASK_INSTANCES_PARALLEL);
                            pSettings->Release();
                        }
                    }

                    if (SUCCEEDED(hr)) {
                        ITriggerCollection* pTriggers = nullptr;
                        failedStep = L"get_Triggers";
                        hr = pTask->get_Triggers(&pTriggers);
                        if (SUCCEEDED(hr) && pTriggers != nullptr) {
                            ITrigger* pTrigger = nullptr;
                            failedStep = L"ITriggerCollection::Create(LOGON)";
                            hr = pTriggers->Create(TASK_TRIGGER_LOGON, &pTrigger);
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
                                    hr = pExec->put_Path(_bstr_t(psExe.c_str()));
                                    if (SUCCEEDED(hr)) {
                                        failedStep = L"IExecAction::put_Arguments";
                                        hr = pExec->put_Arguments(_bstr_t(psArgs.c_str()));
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
                            _bstr_t(kPostLogonTaskName),
                            pTask,
                            TASK_CREATE_OR_UPDATE,
                            _variant_t(),
                            _variant_t(),
                            TASK_LOGON_GROUP,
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
        ctx.logger.Error(std::wstring(L"Failed to register post-logon UWP repair task (\\WinSidShift_PostLogon) at step ") +
                         failedStep + L" (HRESULT " + FormatHResult(hr) + L").");
        ++ctx.stats.errorsEncountered;
        return ExitCode::Ok;
    }

    ctx.logger.Info(L"Registered per-user post-logon UWP/Security Center repair task (\\WinSidShift_PostLogon, version=" +
                    versionTag + L").");
    return ExitCode::Ok;
}

bool PostLogonAppsMutator::Cleanup(ILogger& logger) {
    const HRESULT hrInit = ::CoInitializeEx(nullptr, COINIT_MULTITHREADED);
    const bool shouldUninit = SUCCEEDED(hrInit);
    bool ok = true;

    ITaskService* pService = nullptr;
    if (SUCCEEDED(::CoCreateInstance(CLSID_TaskScheduler, nullptr, CLSCTX_INPROC_SERVER,
                                     IID_ITaskService, reinterpret_cast<void**>(&pService))) &&
        pService != nullptr) {
        if (SUCCEEDED(pService->Connect(_variant_t(), _variant_t(), _variant_t(), _variant_t()))) {
            ITaskFolder* pRoot = nullptr;
            if (SUCCEEDED(pService->GetFolder(_bstr_t(L"\\"), &pRoot)) && pRoot != nullptr) {
                const HRESULT hrDel = pRoot->DeleteTask(_bstr_t(kPostLogonTaskName), 0);
                if (SUCCEEDED(hrDel)) {
                    logger.Info(L"Removed post-logon task (\\WinSidShift_PostLogon).");
                } else if (hrDel != HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND)) {
                    logger.Warn(L"Failed to delete \\WinSidShift_PostLogon (HRESULT " + FormatHResult(hrDel) + L").");
                    ok = false;
                }
                pRoot->Release();
            }
        }
        pService->Release();
    }

    if (shouldUninit) {
        ::CoUninitialize();
    }

    const std::wstring scriptPath = GetPostLogonScriptPath();
    if (::GetFileAttributesW(scriptPath.c_str()) != INVALID_FILE_ATTRIBUTES) {
        ::DeleteFileW(scriptPath.c_str());
    }
    const std::wstring stageDir = GetStageDirPath();
    if (::GetFileAttributesW(stageDir.c_str()) != INVALID_FILE_ATTRIBUTES) {
        ::RemoveDirectoryW(stageDir.c_str()); // Removes if empty
    }
    return ok;
}

} // namespace winsidshift
