#include "engine/PostLogonAppsMutator.hpp"
#include "core/Logger.hpp"
#include "core/WinHandle.hpp"
#include "engine/StateStore.hpp"

#include <windows.h>
#include <comdef.h>
#include <sddl.h>
#include <taskschd.h>
#include <cstdint>
#include <cstdio>
#include <cwctype>
#include <vector>

namespace winsidshift {

namespace {

constexpr const wchar_t* kPostLogonTaskName = L"WinSidShift_PostLogon";
constexpr int kTaskExpiryDays = 30;

std::wstring FormatHResult(HRESULT hr) {
    wchar_t buf[16]{};
    std::swprintf(buf, sizeof(buf) / sizeof(buf[0]), L"0x%08lX", static_cast<unsigned long>(hr));
    return std::wstring(buf);
}

std::wstring ComputeExpiryUtcIso8601(int daysFromNow) {
    FILETIME ft{};
    ::GetSystemTimeAsFileTime(&ft);
    ULARGE_INTEGER uli{};
    uli.LowPart = ft.dwLowDateTime;
    uli.HighPart = ft.dwHighDateTime;
    constexpr std::uint64_t kTicksPerDay = 86400ULL * 10000000ULL;
    uli.QuadPart += static_cast<std::uint64_t>(daysFromNow) * kTicksPerDay;
    ft.dwLowDateTime = uli.LowPart;
    ft.dwHighDateTime = uli.HighPart;

    SYSTEMTIME st{};
    if (!::FileTimeToSystemTime(&ft, &st)) {
        return {};
    }
    wchar_t buf[32]{};
    std::swprintf(buf, sizeof(buf) / sizeof(buf[0]),
                  L"%04u-%02u-%02uT%02u:%02u:%02uZ",
                  st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);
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

// Sanitizes identifier/SID/wildcard tokens so only safe chars [A-Za-z0-9._*-] enter postlogon.ps1.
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

    // Protected DACL: SYSTEM & Administrators = Full Control; BUILTIN\Users = Read & Execute ONLY.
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
    const std::wstring& oldMachineSid,
    const std::wstring& newMachineSid,
    bool resetAllApps,
    const std::wstring& resetAppsFilter) {
    const std::wstring safeVer = SanitizeFilterToken(versionTag);
    const std::wstring safeOldSid = SanitizeFilterToken(oldMachineSid);
    const std::wstring safeNewSid = SanitizeFilterToken(newMachineSid);
    const auto tokens = ParseFilterTokens(resetAppsFilter);

    std::wstring includeArr = L"@(";
    std::wstring excludeArr = L"@(";
    bool firstInc = true;
    bool firstExc = true;
    bool hasIncludeToken = false;
    for (const auto& tok : tokens) {
        if (tok[0] == L'-' && tok.size() > 1) {
            if (!firstExc) excludeArr += L", ";
            excludeArr += L"'" + tok.substr(1) + L"'";
            firstExc = false;
        } else if (tok[0] != L'-') {
            if (!firstInc) includeArr += L", ";
            includeArr += L"'" + tok + L"'";
            firstInc = false;
            hasIncludeToken = true;
        }
    }
    includeArr += L")";
    excludeArr += L")";

    // Reset-AppxPackage runs ONLY when /RESETALLAPPS is set OR the filter contains at least one
    // explicit include pattern (an exclude-only filter like /RESETAPPS=-*Xbox* must NEVER wipe all apps).
    const bool doReset = resetAllApps || hasIncludeToken;

    std::wstring ps;
    ps += L"# WinSidShift Post-Logon Per-User UWP / Store App & Security Center Repair\n";
    ps += L"$ErrorActionPreference = 'Stop'\n";
    ps += L"$targetVer = '" + safeVer + L"'\n";
    ps += L"$oldMachineSid = '" + safeOldSid + L"'\n";
    ps += L"$newMachineSid = '" + safeNewSid + L"'\n";
    ps += L"$regPath = 'HKCU:\\SOFTWARE\\WinSidShift'\n";
    ps += L"$doneVer = (Get-ItemProperty -Path $regPath -Name 'PostLogonVersion' -ErrorAction SilentlyContinue).PostLogonVersion\n";
    ps += L"if ($doneVer -eq $targetVer) { exit 0 }\n\n";

    ps += L"$logPath = Join-Path $env:LOCALAPPDATA 'WinSidShift_PostLogon.log'\n";
    ps += L"function Write-Log($msg) { \"[$([DateTime]::UtcNow.ToString('o'))] $msg\" | Out-File -FilePath $logPath -Append -Encoding utf8 }\n";

    ps += L"$curSid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value\n";
    ps += L"$oldUserSid = $null\n";
    ps += L"if ($oldMachineSid -and $newMachineSid -and $curSid.StartsWith($newMachineSid + '-', [StringComparison]::OrdinalIgnoreCase)) {\n";
    ps += L"    $oldUserSid = $oldMachineSid + $curSid.Substring($newMachineSid.Length)\n";
    ps += L"}\n";
    ps += L"Write-Log \"Starting post-logon UWP app repair for $env:USERNAME (curSid=$curSid, oldUserSid=$oldUserSid, version=$targetVer)\"\n\n";

    ps += L"$includePatterns = " + includeArr + L"\n";
    ps += L"$excludePatterns = " + excludeArr + L"\n";
    ps += L"$doReset = $" + std::wstring(doReset ? L"true" : L"false") + L"\n";
    ps += L"$sysAppsRoot = (Join-Path $env:SystemRoot 'SystemApps').ToLowerInvariant()\n\n";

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
    ps += L"$skippedInUse = 0\n";
    ps += L"$failed = 0\n";
    ps += L"$mySessionId = [System.Diagnostics.Process]::GetCurrentProcess().SessionId\n";
    ps += L"function Test-HasExplorer { return [bool](Get-Process -Name explorer -ErrorAction SilentlyContinue | Where-Object { $_.SessionId -eq $mySessionId }) }\n";
    ps += L"$explorerSeen = Test-HasExplorer\n\n";

    ps += L"function Test-IsShellPackage([string]$pfn, [string]$name) {\n";
    ps += L"    $patterns = @('MicrosoftWindows.Client.*', 'Microsoft.Windows.ShellExperienceHost*', 'Microsoft.Windows.StartMenuExperienceHost*', 'Microsoft.Windows.FileExplorer*')\n";
    ps += L"    foreach ($pat in $patterns) {\n";
    ps += L"        if (($pfn -and $pfn -like $pat) -or ($name -and $name -like $pat)) { return $true }\n";
    ps += L"    }\n";
    ps += L"    return $false\n";
    ps += L"}\n\n";

    ps += L"function Invoke-RegisterManifest([string]$manifestPath, [string]$label) {\n";
    ps += L"    try {\n";
    ps += L"        Add-AppxPackage -DisableDevelopmentMode -Register $manifestPath -ErrorAction Stop\n";
    ps += L"        $script:registered++\n";
    ps += L"    } catch {\n";
    ps += L"        # 0x80073D02 (-2147009278) = package resources currently in use (already active)\n";
    ps += L"        if ($_.Exception.HResult -eq -2147009278 -or $_.Exception.Message -match '0x80073D02') {\n";
    ps += L"            $script:skippedInUse++\n";
    ps += L"        } else {\n";
    ps += L"            $script:failed++\n";
    ps += L"            Write-Log \"FAIL register $label : $($_.Exception.Message)\"\n";
    ps += L"        }\n";
    ps += L"    }\n";
    ps += L"}\n\n";

    ps += L"function Invoke-RegisterFamily([string]$pfn) {\n";
    ps += L"    try {\n";
    ps += L"        Add-AppxPackage -RegisterByFamilyName -MainPackage $pfn -ErrorAction Stop\n";
    ps += L"        $script:registered++\n";
    ps += L"    } catch {\n";
    ps += L"        if ($_.Exception.HResult -eq -2147009278 -or $_.Exception.Message -match '0x80073D02') {\n";
    ps += L"            $script:skippedInUse++\n";
    ps += L"        } else {\n";
    ps += L"            $script:failed++\n";
    ps += L"            Write-Log \"FAIL register-pfn $pfn : $($_.Exception.Message)\"\n";
    ps += L"        }\n";
    ps += L"    }\n";
    ps += L"}\n\n";

    ps += L"# Load this user's own renamed per-user AppxAllUserStore entries (excludes other users' apps)\n";
    ps += L"try {\n";
    ps += L"    $userStoreKey = \"HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Appx\\AppxAllUserStore\\$curSid\"\n";
    ps += L"    $userOwnedFullNames = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)\n";
    ps += L"    if (Test-Path $userStoreKey) {\n";
    ps += L"        Get-ChildItem -Path $userStoreKey -ErrorAction SilentlyContinue | ForEach-Object {\n";
    ps += L"            [void]$userOwnedFullNames.Add($_.PSChildName)\n";
    ps += L"        }\n";
    ps += L"    }\n\n";

    ps += L"    $isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)\n";
    ps += L"    $hasResetCmd = [bool](Get-Command Reset-AppxPackage -ErrorAction SilentlyContinue)\n\n";

    // Elevated Admin path: scope strictly to SystemApps + packages belonging to this user's old/new SID,
    // skipping IsFramework & empty InstallLocation, and deferring shell packages until last.
    ps += L"    if ($isAdmin) {\n";
    ps += L"        $pkgs = Get-AppxPackage -AllUsers -ErrorAction SilentlyContinue\n";
    ps += L"        $deferredShell = New-Object 'System.Collections.Generic.List[object]'\n";
    ps += L"        foreach ($pkg in $pkgs) {\n";
    ps += L"            if ($pkg.IsFramework -or $pkg.IsResourcePackage) { continue }\n";
    ps += L"            if ([string]::IsNullOrWhiteSpace($pkg.InstallLocation)) { continue }\n";
    ps += L"            if (-not (Test-AppSelected $pkg.PackageFamilyName $pkg.Name)) { continue }\n";
    ps += L"            $loc = $pkg.InstallLocation.ToLowerInvariant()\n";
    ps += L"            $isSysApp = $loc.StartsWith($sysAppsRoot)\n";
    ps += L"            $belongsToUser = $isSysApp -or $userOwnedFullNames.Contains($pkg.PackageFullName)\n";
    ps += L"            if (-not $belongsToUser -and $pkg.PackageUserInformation) {\n";
    ps += L"                foreach ($uinfo in $pkg.PackageUserInformation) {\n";
    ps += L"                    $rawUid = $uinfo.UserSecurityId\n";
    ps += L"                    $usid = if ($rawUid -is [string]) { $rawUid } elseif ($rawUid -and $rawUid.Sid) { $rawUid.Sid } elseif ($rawUid) { \"$rawUid\" } else { $null }\n";
    ps += L"                    if (($oldUserSid -and $usid -eq $oldUserSid) -or ($usid -eq $curSid)) {\n";
    ps += L"                        $belongsToUser = $true; break\n";
    ps += L"                    }\n";
    ps += L"                }\n";
    ps += L"            }\n";
    ps += L"            if (-not $belongsToUser) { continue }\n";
    ps += L"            if (Test-IsShellPackage $pkg.PackageFamilyName $pkg.Name) {\n";
    ps += L"                [void]$deferredShell.Add($pkg)\n";
    ps += L"                continue\n";
    ps += L"            }\n";
    ps += L"            $manifest = Join-Path $pkg.InstallLocation 'AppxManifest.xml'\n";
    ps += L"            if (Test-Path $manifest) {\n";
    ps += L"                Invoke-RegisterManifest $manifest $pkg.PackageFamilyName\n";
    ps += L"                if ($doReset -and $hasResetCmd) {\n";
    ps += L"                    try { Reset-AppxPackage -Package $pkg.PackageFullName -ErrorAction Stop } catch {}\n";
    ps += L"                }\n";
    ps += L"            }\n";
    ps += L"        }\n";
    ps += L"        if (-not $explorerSeen) { $explorerSeen = Test-HasExplorer }\n";
    ps += L"        foreach ($pkg in $deferredShell) {\n";
    ps += L"            $manifest = Join-Path $pkg.InstallLocation 'AppxManifest.xml'\n";
    ps += L"            if (Test-Path $manifest) {\n";
    ps += L"                Write-Log \"Registering shell package: $($pkg.PackageFamilyName)\"\n";
    ps += L"                Invoke-RegisterManifest $manifest $pkg.PackageFamilyName\n";
    ps += L"                if ($doReset -and $hasResetCmd) {\n";
    ps += L"                    try { Reset-AppxPackage -Package $pkg.PackageFullName -ErrorAction Stop } catch {}\n";
    ps += L"                }\n";
    ps += L"            }\n";
    ps += L"        }\n";
    ps += L"    } else {\n";
    // Standard-user path: SystemApps + InboxApplications + THIS user's own AppxAllUserStore\<curSid>,
    // also deferring shell packages until last for parity with the admin path.
    ps += L"        $deferredStdShell = New-Object 'System.Collections.Generic.List[object]'\n";
    ps += L"        $sysApps = Join-Path $env:SystemRoot 'SystemApps'\n";
    ps += L"        Get-ChildItem -Path $sysApps -Directory -ErrorAction SilentlyContinue | ForEach-Object {\n";
    ps += L"            if (-not (Test-AppSelected $_.Name $_.Name)) { return }\n";
    ps += L"            $manifest = Join-Path $_.FullName 'AppxManifest.xml'\n";
    ps += L"            if (-not (Test-Path $manifest)) { return }\n";
    ps += L"            if (Test-IsShellPackage $_.Name $_.Name) {\n";
    ps += L"                [void]$deferredStdShell.Add(@{ Manifest = $manifest; Label = $_.Name })\n";
    ps += L"            } else {\n";
    ps += L"                Invoke-RegisterManifest $manifest $_.Name\n";
    ps += L"            }\n";
    ps += L"        }\n";
    ps += L"        $inboxKey = 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Appx\\AppxAllUserStore\\InboxApplications'\n";
    ps += L"        Get-ChildItem -Path $inboxKey -ErrorAction SilentlyContinue | ForEach-Object {\n";
    ps += L"            if (-not (Test-AppSelected $_.PSChildName $_.PSChildName)) { return }\n";
    ps += L"            $m = (Get-ItemProperty -Path $_.PSPath -ErrorAction SilentlyContinue).Path\n";
    ps += L"            if (-not ($m -and (Test-Path $m))) { return }\n";
    ps += L"            if (Test-IsShellPackage $_.PSChildName $_.PSChildName) {\n";
    ps += L"                [void]$deferredStdShell.Add(@{ Manifest = $m; Label = $_.PSChildName })\n";
    ps += L"            } else {\n";
    ps += L"                Invoke-RegisterManifest $m $_.PSChildName\n";
    ps += L"            }\n";
    ps += L"        }\n";
    ps += L"        foreach ($fullName in $userOwnedFullNames) {\n";
    ps += L"            $parts = $fullName -split '_'\n";
    ps += L"            if ($parts.Count -ge 2) {\n";
    ps += L"                $pfn = \"$($parts[0])_$($parts[-1])\"\n";
    ps += L"                if (-not (Test-AppSelected $pfn $parts[0])) { continue }\n";
    ps += L"                if (Test-IsShellPackage $pfn $parts[0]) {\n";
    ps += L"                    [void]$deferredStdShell.Add(@{ Family = $pfn; Label = $pfn })\n";
    ps += L"                } else {\n";
    ps += L"                    Invoke-RegisterFamily $pfn\n";
    ps += L"                }\n";
    ps += L"            }\n";
    ps += L"        }\n";
    ps += L"        if (-not $explorerSeen) { $explorerSeen = Test-HasExplorer }\n";
    ps += L"        foreach ($item in $deferredStdShell) {\n";
    ps += L"            Write-Log \"Registering shell package: $($item.Label)\"\n";
    ps += L"            if ($item.Manifest) { Invoke-RegisterManifest $item.Manifest $item.Label }\n";
    ps += L"            elseif ($item.Family) { Invoke-RegisterFamily $item.Family }\n";
    ps += L"        }\n";
    ps += L"    }\n";
    ps += L"} catch {\n";
    ps += L"    $failed++\n";
    ps += L"    Write-Log \"UNEXPECTED ERROR during post-logon repair: $($_.Exception.Message)\"\n";
    ps += L"} finally {\n";
    // Always updates version-scoped attempt counter or completion marker, even on unexpected exceptions
    ps += L"    try {\n";
    ps += L"        if (-not (Test-Path $regPath)) { New-Item -Path $regPath -Force | Out-Null }\n";
    ps += L"        $prevVer = (Get-ItemProperty -Path $regPath -Name 'PostLogonAttemptVer' -ErrorAction SilentlyContinue).PostLogonAttemptVer\n";
    ps += L"        $attempts = 0\n";
    ps += L"        if ($prevVer -eq $targetVer) {\n";
    ps += L"            $rawAtt = (Get-ItemProperty -Path $regPath -Name 'PostLogonAttempts' -ErrorAction SilentlyContinue).PostLogonAttempts\n";
    ps += L"            if ($rawAtt) { $attempts = [int]$rawAtt }\n";
    ps += L"        }\n";
    ps += L"        $attempts++\n";
    ps += L"        if ($failed -eq 0 -or $attempts -ge 3) {\n";
    ps += L"            Set-ItemProperty -Path $regPath -Name 'PostLogonVersion' -Value $targetVer -Type String\n";
    ps += L"            Remove-ItemProperty -Path $regPath -Name 'PostLogonAttempts' -ErrorAction SilentlyContinue\n";
    ps += L"            Remove-ItemProperty -Path $regPath -Name 'PostLogonAttemptVer' -ErrorAction SilentlyContinue\n";
    ps += L"            Write-Log \"Finished post-logon UWP app repair (attempt=$attempts, registered=$registered, inUse=$skippedInUse, failed=$failed).\"\n";
    ps += L"        } else {\n";
    ps += L"            Set-ItemProperty -Path $regPath -Name 'PostLogonAttemptVer' -Value $targetVer -Type String\n";
    ps += L"            Set-ItemProperty -Path $regPath -Name 'PostLogonAttempts' -Value $attempts -Type DWord\n";
    ps += L"            Write-Log \"Post-logon UWP repair had $failed failure(s) (attempt=$attempts/3, registered=$registered, inUse=$skippedInUse); will retry at next logon.\"\n";
    ps += L"        }\n";
    ps += L"    } catch {\n";
    ps += L"        Write-Log \"FAIL updating post-logon state: $($_.Exception.Message)\"\n";
    ps += L"    }\n";
    // Relaunch explorer.exe ONLY if:
    //  - Standard Winlogon\Shell is explorer.exe and session is not RemoteApp
    //  - Explorer WAS observed running during this script (excludes kiosks / Assigned Access /
    //    Shell Launcher / sessions where Windows hasn't started the first Explorer yet)
    //  - Explorer remains absent after polling 12s (giving Windows AutoRestartShell time first)
    // For elevated admins, launches strictly via an ephemeral LUA (RunLevel=0) task with
    // Priority=4 (Normal) and ExecutionTimeLimit='PT0S' (no 72h limit) — zero elevated fallback.
    ps += L"    try {\n";
    ps += L"        $hklmShell = (Get-ItemProperty -Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon' -Name 'Shell' -ErrorAction SilentlyContinue).Shell\n";
    ps += L"        $hkcuShell = (Get-ItemProperty -Path 'HKCU:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon' -Name 'Shell' -ErrorAction SilentlyContinue).Shell\n";
    ps += L"        $isStandardShell = ($hklmShell -and $hklmShell.Trim().Equals('explorer.exe', [StringComparison]::OrdinalIgnoreCase)) -and ([string]::IsNullOrWhiteSpace($hkcuShell) -or $hkcuShell.Trim().Equals('explorer.exe', [StringComparison]::OrdinalIgnoreCase))\n";
    ps += L"        $isRemoteApp = [bool](Get-Process -Name rdpinit -ErrorAction SilentlyContinue | Where-Object { $_.SessionId -eq $mySessionId })\n";
    ps += L"        if ($isStandardShell -and (-not $isRemoteApp) -and $explorerSeen) {\n";
    ps += L"            $hasExplorer = Test-HasExplorer\n";
    ps += L"            if (-not $hasExplorer) {\n";
    ps += L"                for ($w = 0; $w -lt 12; $w++) {\n";
    ps += L"                    Start-Sleep -Seconds 1\n";
    ps += L"                    if (Test-HasExplorer) { $hasExplorer = $true; break }\n";
    ps += L"                }\n";
    ps += L"            }\n";
    ps += L"            if (-not $hasExplorer) {\n";
    ps += L"                $explorerExe = Join-Path $env:SystemRoot 'explorer.exe'\n";
    ps += L"                if ($isAdmin) {\n";
    ps += L"                    $ts = New-Object -ComObject Schedule.Service\n";
    ps += L"                    $ts.Connect()\n";
    ps += L"                    $rootFolder = $ts.GetFolder('\\')\n";
    ps += L"                    $td = $ts.NewTask(0)\n";
    ps += L"                    $td.Principal.UserId = $curSid\n";
    ps += L"                    $td.Principal.LogonType = 3\n";
    ps += L"                    $td.Principal.RunLevel = 0\n";
    ps += L"                    $td.Settings.Hidden = $true\n";
    ps += L"                    $td.Settings.Priority = 4\n";
    ps += L"                    $td.Settings.ExecutionTimeLimit = 'PT0S'\n";
    ps += L"                    $td.Settings.DisallowStartIfOnBatteries = $false\n";
    ps += L"                    $td.Settings.StopIfGoingOnBatteries = $false\n";
    ps += L"                    $act = $td.Actions.Create(0)\n";
    ps += L"                    $act.Path = $explorerExe\n";
    ps += L"                    $tmpTaskName = \"WinSidShift_StartExplorer_$mySessionId\"\n";
    ps += L"                    $reg = $rootFolder.RegisterTaskDefinition($tmpTaskName, $td, 6, $curSid, $null, 3, $null)\n";
    ps += L"                    try {\n";
    ps += L"                        [void]$reg.Run($null)\n";
    ps += L"                        Start-Sleep -Seconds 2\n";
    ps += L"                    } finally {\n";
    ps += L"                        try { $rootFolder.DeleteTask($tmpTaskName, 0) } catch {}\n";
    ps += L"                    }\n";
    ps += L"                    Write-Log \"Triggered non-elevated (LUA, Normal priority) explorer.exe for session $mySessionId.\"\n";
    ps += L"                } else {\n";
    ps += L"                    Start-Process -FilePath $explorerExe -ErrorAction SilentlyContinue\n";
    ps += L"                    Write-Log \"Launched standard-user explorer.exe for session $mySessionId.\"\n";
    ps += L"                }\n";
    ps += L"            }\n";
    ps += L"        }\n";
    ps += L"    } catch {\n";
    ps += L"        Write-Log \"WARN could not launch non-elevated explorer.exe (not falling back to elevated shell; sign out and back in if desktop is absent): $($_.Exception.Message)\"\n";
    ps += L"    }\n";
    ps += L"}\n";
    return ps;
}

bool PostLogonAppsMutator::ShouldRun(const MutationContext& ctx) const {
    return !ctx.config.noSidChange && !ctx.config.noPostProcessing;
}

ExitCode PostLogonAppsMutator::Execute(MutationContext& ctx) {
    const std::wstring scriptPath = GetPostLogonScriptPath();
    if (ctx.config.dryRun) {
        ctx.logger.Info(L"Scheduling auto-expiring (30d) per-user post-logon UWP/Security Center repair task (\\WinSidShift_PostLogon) -> " +
                        scriptPath + L" [DRY-RUN]");
        return ExitCode::Ok;
    }

    const std::wstring versionTag = RegistryStateStore::CurrentUtcIso8601();
    const std::wstring script = BuildPostLogonScript(
        versionTag,
        ctx.oldMachineSid.ToString(),
        ctx.newMachineSid.ToString(),
        ctx.config.resetAllApps,
        ctx.config.resetAppsFilter);
    if (!WriteProtectedScriptFile(script, ctx.logger)) {
        ++ctx.stats.errorsEncountered;
        return ExitCode::Ok;
    }

    const std::wstring psExe = GetSystem32Dir() + L"WindowsPowerShell\\v1.0\\powershell.exe";
    const std::wstring psArgs =
        L"-NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File \"" + scriptPath + L"\"";
    const std::wstring expiryIso = ComputeExpiryUtcIso8601(kTaskExpiryDays);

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
                            // Automatically delete this task as soon as its 30-day trigger expires
                            pSettings->put_DeleteExpiredTaskAfter(_bstr_t(L"PT0S"));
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
                                if (SUCCEEDED(hr) && !expiryIso.empty()) {
                                    failedStep = L"ITrigger::put_EndBoundary";
                                    hr = pTrigger->put_EndBoundary(_bstr_t(expiryIso.c_str()));
                                }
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

    ctx.logger.Info(L"Registered auto-expiring (30d, expires " + expiryIso +
                    L") per-user post-logon UWP repair task (\\WinSidShift_PostLogon, version=" + versionTag + L").");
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
        ::RemoveDirectoryW(stageDir.c_str());
    }
    return ok;
}

} // namespace winsidshift
