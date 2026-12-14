# Changelog

All notable changes to **WinSidShift** are documented in this file.
The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.5.10] - 2026-12-14

### Fixed
- **Active Directory GPO `SeSecurityPrivilege` Compatibility**: Interactive `PrivilegeCheck` now strictly requires Administrator elevation and Service Control Manager (`SC_MANAGER_CREATE_SERVICE`) access, while logging missing worker-only privileges (such as `SeSecurityPrivilege`, frequently removed from `BUILTIN\Administrators` by Domain GPO *Manage auditing and security log*) as a warning instead of blocking execution.
- **Strict `LocalSystem` Worker Privilege Enforcement**: `Orchestrator::RunServiceWorker` now verifies that `NT AUTHORITY\SYSTEM` successfully enabled all five required privileges (`SeBackupPrivilege`, `SeRestorePrivilege`, `SeSecurityPrivilege`, `SeTakeOwnershipPrivilege`, `SeShutdownPrivilege`) via `IServiceHost::EnableWorkerPrivileges` **before** logging off users or running any mutators; if any privilege fails, it restores the logon banner, marks state `Failed`, uninstalls the temporary service, and aborts cleanly with `ExitCode::NotAdministrator`.
- Added unit tests (`TestPrivilegeCheckPolicy` and worker-privilege abort coverage in `TestStateStoreAndOrchestratorHandoff`).

## [0.5.9] - 2026-12-14

### Fixed
- **Normal Priority & Unlimited Lifetime on Ephemeral LUA Explorer Task**: Set `$td.Settings.Priority = 4` (Normal, base priority 8 instead of below-normal 7) and `$td.Settings.ExecutionTimeLimit = 'PT0S'` (disabling the 72-hour task kill limit) on `WinSidShift_StartExplorer_<session>`.
- **12-Second `AutoRestartShell` Poll Window**: Waits up to 12 seconds (polling every 1s) before relaunching `explorer.exe` so Windows' own `AutoRestartShell` completes first without creating stray File Explorer windows.
- **Strictly `$explorerSeen`-Gated Relaunch**: Replaced the 8-second heuristic with checking `$explorerSeen` at script start and right before shell-package registration, avoiding races on slow first logons and naturally skipping Assigned Access / Shell Launcher kiosks.
- **Standard-User Shell Package Deferral**: Deferred `MicrosoftWindows.Client.*` / `ShellExperienceHost` / `StartMenuExperienceHost` / `FileExplorer` registrations until last on the standard-user path for parity with the admin path.

## [0.5.8] - 2026-12-14

### Security
- **Eliminated Elevated Desktop Shell Fallback (Medium / CWE-250)**: Removed `runas /trustlevel:0x20000` (restricted SAFER token) and the elevated `Start-Process explorer.exe` fallback from `postlogon.ps1`. When an admin user's desktop needs relaunching, `postlogon.ps1` now registers and runs an ephemeral `TASK_RUNLEVEL_LUA` (`RunLevel = 0`, `TASK_LOGON_INTERACTIVE_TOKEN`) task to produce a genuine non-elevated Medium-IL `explorer.exe`, deleting the task immediately in a `finally` block. If that fails, it logs a warning and stops without ever launching an elevated desktop.

### Fixed
- **Kiosk / Custom Shell / RemoteApp / Fast-Run Guards (Low)**: Only relaunches `explorer.exe` when `HKLM\...\Winlogon\Shell` (and any `HKCU` override) is `explorer.exe`, the session is not RemoteApp (`rdpinit`), and either `explorer.exe` was running at script start or at least 8 seconds of UWP registrations ran without Explorer present.
- **Deferred Shell Package Registration (Nit)**: Re-registers shell packages (`MicrosoftWindows.Client.*`, `ShellExperienceHost`, `StartMenuExperienceHost`, `FileExplorer`) last and logs each one so timing is clear in `WinSidShift_PostLogon.log`.

## [0.5.7] - 2026-12-14

### Fixed
- **Automatic First-Logon Desktop Shell Recovery (`explorer.exe`)**: `postlogon.ps1` now checks in its `finally` block whether `explorer.exe` is running in the user's session after UWP/Shell app re-registration completes; if `explorer.exe` exited during first-logon shell package repair, it automatically launches `explorer.exe` at Medium Integrity Level (`runas /trustlevel:0x20000`, with direct fallback) so the desktop loads without requiring Task Manager.
- **Backup-Privilege Registry Key Rename (0-Error Windows Search)**: `RenameKeyWithBackupPrivilege` now falls back to opening the child key with `REG_OPTION_BACKUP_RESTORE` and calling `RegRenameKey(hChild, nullptr, newName)` when `RegRenameKey(parent, oldName, newName)` returns `ERROR_ACCESS_DENIED`, resolving the remaining 3 `Windows Search` (`TrustedInstaller`/`NT SERVICE\WSearch`) key rename errors.

## [0.5.6] - 2026-12-14

### Fixed
- **Correct Temporary-Profile `State` Bitmask (Medium)**: Fixed `kTempProfileBits` in `IsClearlyStaleProfileListEntry` from `0x80 | 0x8000` (`0x80` is `PROFILE_GUEST_USER`) to `0x800 | 0x8000` (`PROFILE_TEMP_ASSIGNED` | `.bak` flag).
- **Strictly Non-Destructive Collision Handling (Low)**: `RenameSubKeySafely` now **never deletes** any moved `.WinSidShift-bak` key — even stale `ProfileList` collisions are preserved at `<newName>.WinSidShift-bak` with a warning (`errorsEncountered` unchanged), while non-stale collisions log an error and increment `errorsEncountered`.
- **Treat `ERROR_ACCESS_DENIED` as Existing Key in `SubKeyExists` (Nit)**: Ensures unreadable colliding subkeys are detected as collisions for clearer diagnostics.

## [0.5.5] - 2026-12-14

### Fixed
- **Zero-Data-Loss Atomic Key Collision Handling (High)**: Replaced blind `RegDeleteTreeW` on colliding target keys with atomic backup-before-rename (`<newName>.WinSidShift-bak`) plus automatic rollback if `RegRenameKey(oldName -> newName)` fails. Only clearly stale `ProfileList` collisions (`State` temporary flag, `C:\Users\TEMP*`, or `<sourceProfile>.<suffix>` duplicate) are cleaned up automatically after rename succeeds; every other colliding key is preserved intact with its ACLs at `<newName>.WinSidShift-bak` and logged/counted as an error.
- **Removed `RegCopyTreeW` Fallback (Medium)**: Eliminated `RegCopyTreeW` fallback so custom security descriptors (e.g., `SECURITY` hive and user-specific keys) are never silently stripped to inherited defaults.
- **Counted All Cleanup Failures (Low)**: Any failure to remove a stale collision backup is now logged as an error and counted in `errorsEncountered`.
- Added regression test verifying that a non-stale colliding key's real data is preserved intact at `.WinSidShift-bak` and counted as an error.

## [0.5.4] - 2026-12-14

### Fixed
- **Collision-Safe Registry Key Renaming (`ProfileList` / `/REVERT` Profile Loss Fix)**: On Windows 11, `RegRenameKey` returns `ERROR_ACCESS_DENIED (5)` whenever the target subkey already exists (which left `ProfileList` pointing to the wrong SID after `/REVERT` and caused Windows to create new `*.000` profile folders). `RegistrySidMutator` now removes stale colliding target keys before calling `RegRenameKey`, falls back to `RegCopyTreeW` + `RegDeleteTreeW` if `RegRenameKey` still fails, and deduplicates renamed targets in the loop.
- **Wait for User Hive Unload After Logoff**: `TempServiceHost::LogoffInteractiveUsers` now polls `HKEY_USERS` for up to 20 seconds after `WTSLogoffSession` so `ProfSvc` finishes unloading `NTUSER.DAT` and `UsrClass.dat` before `ProfileList` is modified and offline user hives are mounted.
- Added colliding-key rename regression test to `TestIsolatedRegistryMutator`.

## [0.5.3] - 2026-12-14

### Fixed
- **Checked `WSearch` Start-Type Save Before Disabling (Nit)**: `SaveWSearchStartTypeIfNotSaved` now returns `bool`, and `ScopedSearchServicePause` only sets `WSearch` to `SERVICE_DISABLED` if persisting the original start type to `HKLM\SOFTWARE\WinSidShift\SavedWSearchStartType` succeeded.

## [0.5.2] - 2026-12-14

### Fixed
- **Exclude-Only `/RESETAPPS=` Data-Wipe Bug (Medium)**: `PostLogonAppsMutator` now enables `Reset-AppxPackage` (`$doReset = $true`) **only** when `/RESETALLAPPS` is passed or `/RESETAPPS=` contains at least one include pattern — an exclude-only filter like `/RESETAPPS=-*Xbox*` no longer resets all other apps' local data.
- **Post-Logon `try / catch / finally` & Empty `InstallLocation` Guard (Low)**: Wrapped the entire main body of `postlogon.ps1` in `try { ... } catch { ... } finally { ... }` so unexpected errors always advance the retry counter/marker, and skipped packages with empty/null `InstallLocation`.
- **Crash-Safe `WSearch` Restoration (Low)**: `ScopedSearchServicePause` now persists `WSearch`'s original start type in `HKLM\SOFTWARE\WinSidShift\SavedWSearchStartType` before disabling it (never overwriting a prior saved value), and `RegistrySidMutator::RestoreSearchServiceIfSaved` restores and deletes it on normal exit, resume/revert, and `/RMTNOW`.
- **Version-Scoped Post-Logon Retry Counter (Nit)**: Added `PostLogonAttemptVer` alongside `PostLogonAttempts` so failed attempts from a prior run reset cleanly when a new `/REPEAT` or `/REVERT` version starts.
- **Defensive `UserSecurityId.Sid` Extraction (Nit)**: Confirmed via Windows PowerShell 5.1 reflection that `AppxUserSecurityId.Sid` is a public field on Windows 11, and added string-type fallback in `postlogon.ps1`.

## [0.5.1] - 2026-12-14

### Fixed
- **Per-User Scoped App Repair (Medium)**: `PostLogonAppsMutator` now embeds `oldMachineSid` and `newMachineSid` into `postlogon.ps1`, derives the logged-on user's pre-change SID, skips `IsFramework` and `IsResourcePackage` packages, and re-registers **only** `SystemApps` plus packages owned by that user (`PackageUserInformation` / `AppxAllUserStore\<curSid>`) rather than installing every user's apps for everyone.
- **Auto-Expiring Post-Logon Task (Low)**: Added a 30-day `EndBoundary` and `DeleteExpiredTaskAfter("PT0S")` to `\WinSidShift_PostLogon` so the task deletes itself automatically instead of persisting indefinitely (and documented `/RMT` vs `/RMTNOW` cleanup behavior).
- **`/RESETAPPS=` Reset Behavior (Low)**: Explicit `/RESETAPPS=` / `/RESETAPPSFILE=` now invokes `Reset-AppxPackage` on matching packages (admin sessions on Win11) in addition to re-registering, matching CLI help and `README.md`.
- **Post-Logon Failure Counting & Retries (Low)**: `postlogon.ps1` now catches registration errors with `-ErrorAction Stop`, treats `0x80073D02` (resources in use) as already active, logs real failures, and retries up to 3 logons before writing `PostLogonVersion`.
- **Closed NTFS Read-to-Write Race Window (Low)**: `NtfsAclMutator` now includes `READ_CONTROL` on the write reopen and re-reads/rewrites the Security Descriptor on the write handle before calling `SetKernelObjectSecurity`.
- **`WSearch` Trigger-Restart Guard & Search Reset Logging (Nit)**: Wrapped `WSearch` stop in an RAII `ScopedSearchServicePause` guard that temporarily sets `SERVICE_DISABLED` during the registry walk and restores its original start type afterward; logged errors if `HKLM\SOFTWARE\Microsoft\Windows Search` fails to open.

## [0.5.0] - 2026-12-14

### Added
- **Automatic Post-Logon UWP / Store App & Windows Security Center Repair** (`PostLogonAppsMutator`):
  - Registers a per-user logon Scheduled Task (`\WinSidShift_PostLogon`, `BUILTIN\Users`) backed by a protected read-only script (`%SystemRoot%\WinSidShift\postlogon.ps1`, DACL `SY/BA Full`, `BU Read+Execute`) that runs once per user on first logon to re-register Windows Security (`Microsoft.SecHealthUI`) and Store/Modern apps for the user's new SID (works for both Administrator and standard user accounts with zero UAC prompts).
  - Added `/NPP` (skip post-logon repair), `/RESETALLAPPS`, `/RESETAPPS=<list>`, and `/RESETAPPSFILE=<file>` switches (with strict filter token sanitization to prevent PowerShell injection).
- **Windows Search Stop & Index Reset (`/NRS`)**: Stops `WSearch` before the registry walk to unlock `Windows Search\Gather\...\Sites\{<SID>}` and `UninstalledStoreApps\<SID>` keys, and sets `SetupCompletedSuccessfully=0` so Search rebuilds cleanly on next boot unless `/NRS` is specified.

### Fixed
- **Eliminated 153 Windows Defender NTFS Errors via Read-Before-Write**: `NtfsAclMutator` now opens files with `READ_CONTROL` first and only reopens with the exact needed write bits (`WRITE_DAC` / `WRITE_OWNER` / `ACCESS_SYSTEM_SECURITY`) on objects that actually contain the old machine SID (~2–3% of disk), gracefully skipping Defender tamper-protected paths.
- **Unblocked `/REVERT` When Security Center UI Is Unavailable**: `AntivirusCheck` now warns instead of failing during `/REVERT` so rollback always works without needing Security Center UI.
- `/RMTNOW` now also cleans up `\WinSidShift_PostLogon` and `%SystemRoot%\WinSidShift\postlogon.ps1`.

## [0.4.4] - 2026-12-14

### Fixed
- **Before-and-After MSDTC CID Verification**: `ExecuteMsdtcBootReset` now snapshots `HKLM\SOFTWARE\Classes\CID` and `HKLM\SOFTWARE\Classes\CID.Local` subkey GUIDs before `msdtc -uninstall`, and only marks the reset succeeded if `MSDTC` is present and the post-`-install` GUID lists are non-empty and share zero entries (case-insensitive) with the pre-reset lists. Added unit tests for `IdentifiersMutator::DidMsdtcCidsChange`.

## [0.4.3] - 2026-12-14

### Fixed
- **Clean `/RMT` Registry Trace Removal**: `ClearMsdtcAttemptCounter` now deletes `HKLM\SOFTWARE\WinSidShift` if it has `0` subkeys and `0` values after removing `MsdtcResetAttempts`, preventing an empty state key from remaining after `/RMT` runs (while preserving non-empty revert state on normal runs).
- **Resilient MSDTC Reinstall Verification**: `ExecuteMsdtcBootReset` now bases success on `msdtc -install` launching plus `MSDTC` service and `HKLM\SOFTWARE\Classes\CID` presence, logging a warning if `msdtc.exe` returned a non-zero exit code so quirky exit codes do not trigger 3 unnecessary uninstall/install boot loops.

## [0.4.2] - 2026-12-14

### Fixed
- **Malformed `MachineGuid` Format Regression (High)**: Replaced hand-written `swprintf` GUID formatting (which had stray hyphens in the final 12-hex group) with Win32 `StringFromGUID2`, guaranteed to produce canonical `{8-4-4-4-12}` / `8-4-4-4-12` GUIDs; added `TestGenerateGuidString` validating outputs with `UuidFromStringW`.
- **Explicit `FILE_READ_ATTRIBUTES` for Atomic Logger (Medium)**: Added `FILE_READ_ATTRIBUTES` to `CreateFileW` desired access in `ConsoleFileLogger` as required by `GetFileInformationByHandle`.
- **Bounded MSDTC Boot Retry Limit & Service Verification (Low)**: Persisted `MsdtcResetAttempts` under `HKLM\SOFTWARE\WinSidShift` with a 3-attempt cap; `ExecuteMsdtcBootReset` now verifies `msdtc -install` exit code `0`, `MSDTC` service presence, and `HKLM\SOFTWARE\Classes\CID` presence, stopping after 3 failed boots to prevent endless uninstall/install loops.

### Security
- **Admin-Only Binary Staging for Boot Task (Medium / CWE-427, CWE-732)**: `ScheduleMsdtcBootResetTask` now copies the running executable into a protected admin/SYSTEM-only directory (`%SystemRoot%\WinSidShift\sidshift64.exe`, DACL `D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)`, verified with `LogPathSecurity::IsAdminOnlyLogDestination`) so the persistent `SYSTEM` boot task cannot be hijacked from a user-writable folder or fail if a USB drive is removed; cleans up the staged copy on completion, retry exhaustion, or `/REVERT`.

## [0.4.1] - 2026-12-14

### Fixed
- **Atomic Self-Verifying MSDTC Boot Reset (`/MSDTCRESET`)**: Replaced multi-step `msdtc` + unconditional `schtasks /Delete` actions with a single `sidshift64.exe /MSDTCRESET` action that runs `msdtc -uninstall` and `msdtc -install`, checks exit codes, logs to `%SystemRoot%\Logs\WinSidShift.log`, and deletes `\WinSidShift_ResetMSDTC` **only** when `msdtc -install` succeeds (leaving the task to retry on next boot if installation fails).
- **Accurate Task Scheduler Error Logging**: Formatted COM `HRESULT` values in `0x%08lX` hex and recorded the exact failing API step so failures never print `HRESULT 0`.
- **Active Interactive `/LOG=` Warning**: Interactive mode now uses `LogPathSecurity::IsAdminOnlyLogDestination` to warn when an elevated `/LOG=` target resides in a non-admin-writable directory.

### Security
- **TOCTOU-Free Log File Opening (CWE-367 / CWE-59)**: Replaced check-then-open `std::wofstream` in `ConsoleFileLogger` with atomic Win32 `CreateFileW(..., FILE_FLAG_OPEN_REPARSE_POINT)` followed by `GetFileInformationByHandle` validation on the open handle.

## [0.4.0] - 2026-12-14

### Changed
- **Boot-Triggered `SYSTEM` MSDTC Reset (Medium)**: Replaced `HKLM\...\RunOnce` (which only ran at interactive admin logon and opened a console window) with a native Task Scheduler 2.0 (`ITaskService`) `TASK_TRIGGER_BOOT` scheduled task (`\WinSidShift_ResetMSDTC`) running invisibly as `NT AUTHORITY\SYSTEM` in Session 0 with 3 direct `IExecAction`s (`msdtc.exe -uninstall`, `msdtc.exe -install`, and self-deletion via `schtasks.exe /Delete`). `/REVERT` automatically deletes any pending `\WinSidShift_ResetMSDTC` task if it has not yet run.

### Security
- **Service-Only `%SystemRoot%\Logs` Output & Strict Principal Allowlist (Low / CWE-59)**:
  - The `LocalSystem` background service now writes exclusively to `%SystemRoot%\Logs\WinSidShift.log` and never opens user-supplied `/LOG=` paths as `SYSTEM`.
  - Hardened `LogPathSecurity::IsAdminOnlyLogDestination` from a low-privilege denylist to a strict allowlist (`SYSTEM`, `Administrators`, `TrustedInstaller`), ignoring `INHERIT_ONLY_ACE` entries and verifying permissions across every ancestor directory up to the volume root.

### Fixed
- Corrected stale `%SystemRoot%\Temp` comment in `src/main.cpp` to `%SystemRoot%\Logs`.

## [0.3.0] - 2026-12-14

### Fixed
- **Locked System Files in NTFS Stage (Medium)**: `NtfsAclMutator` now treats `ERROR_SHARING_VIOLATION` on known kernel-locked volume-root files (`pagefile.sys`, `swapfile.sys`, `hiberfil.sys`, `DumpStack.log.tmp`) as skipped rather than errors, preventing clean runs from always terminating as `CompletedWithErrors`; all real NTFS/registry errors now log the exact path and Win32 error code.
- **OneDrive & Cloud Folders (Medium)**: `NtfsAclMutator` now checks `IsReparseTagNameSurrogate(fd.dwReserved0)` so only link-type reparse points (junctions, symlinks, mount points) are skipped, while cloud-file folders (OneDrive) and deduplicated directories are traversed and updated.
- **Safe MSDTC CID Reset (Medium)**: Replaced partial `HKLM\SOFTWARE\Classes\CID` subkey renaming (which desynchronized `CID.Local` and MSDTC metadata) with scheduling a consistent `msdtc.exe -uninstall && msdtc.exe -install` via `RunOnce` using fully qualified `%SystemRoot%\System32` paths, with proper error counting.
- **Test Isolation from Real `HKLM` Banner (Medium)**: Introduced `ILogonBanner` interface injected into `Orchestrator` so unit tests use `MockLogonBanner` and never touch `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System` even when run elevated.
- **Strictly Read-Only Dry-Run & Hive Unload Checks (Low)**: Replaced `RegCreateKeyExW` backup fallback with `RegOpenKeyExW(..., REG_OPTION_BACKUP_RESTORE, ...)` so dry-run can never create a key; updated `/DRYRUN` warning wording; assigned unique per-profile mount names (`WinSidShift_TempHive_<n>`) and checked/logged `RegUnLoadKeyW` return codes.

### Security
- **Hardened `LocalSystem` Service Logging (Low / CWE-59)**: Service worker defaults to `%SystemRoot%\Logs\WinSidShift.log` (admin/SYSTEM-only ACL), canonicalizes relative `/LOG=` paths at CLI parse time, and validates custom `/LOG=` paths via `LogPathSecurity::IsAdminOnlyLogDestination` (no reparse points in path chain, admin/SYSTEM/TrustedInstaller owner, no low-privilege write ACEs) before `LocalSystem` writes to them.

## [0.2.0] - 2026-12-14

### Fixed
- **Offline User Profile Hives (High)**: `RegistrySidMutator` now collects local user profiles from `ProfileList` before renaming, mounts each offline `NTUSER.DAT` and `UsrClass.dat` via `RegLoadKeyW` (with RAII `RegUnLoadKeyW` cleanup), processes them, and unloads them after logoff.
- **Structured Service Handoff (High)**: Replaced whitespace-delimited `PendingArgs` string serialization with typed registry values (`CfgFlags`, `CfgActionMode`, `CfgFinishAction`, `CfgComputerName`, `CfgComputerDescr`, `CfgDrivesFilter`, `CfgLogFilePath`) so arguments containing spaces (`/COMPDESCR=Lab PC`, `/LOG=C:\My Logs\...`) survive handoff intact; service worker now fails immediately if structured state is missing/corrupt.
- **Error Propagation (High)**: `Orchestrator` now marks runs with `errorsEncountered > 0` as `CompletedWithErrors` (and returns `ExitCode::GeneralError`, preserving recovery traces even if `/RMT` was passed); `IdentifiersMutator`, `ComputerNameMutator`, and `NtfsAclMutator` now accurately count every API failure.
- **Non-Propagating NTFS ACL Rewriting + SACL (Medium)**: Switched `NtfsAclMutator` from `GetNamedSecurityInfoW`/`SetNamedSecurityInfoW` to `CreateFileW(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)` + `GetKernelObjectSecurity`/`SetKernelObjectSecurity` to eliminate quadratic subtree ACL propagation and support `SACL_SECURITY_INFORMATION`.
- **Full `/REVERT` Restoration & `/NS` Preservation (Medium)**: Saved original `MachineGuid` and `SQMClient\MachineId` for restoration on `/REVERT` alongside `oldComputerName`; `/NS` runs no longer overwrite existing `OldSid`/`NewSid` revert state.
- **Crash-Safe Logon Banner (Medium)**: `LogonBanner::Activate` now detects if WinSidShift's own banner is already active from a crashed run and avoids overwriting the saved original banner.
- **Read-Only Pre-Flight Checks (Medium)**: Removed `ControlService(..., SERVICE_CONTROL_STOP)` side effect from `UcpdCheck`.
- **Real MSDTC CID Reset & Safe Registry Traversal (Low)**: `IdentifiersMutator` now renames actual GUID-named subkeys under `HKLM\SOFTWARE\Classes\CID`; `RegistrySidMutator` snapshots values before writing, skips registry symlinks (`CurrentControlSet`, `SECURITY\SAM`, `REG_LINK`), and falls back to `REG_OPTION_BACKUP_RESTORE` for TrustedInstaller-owned keys.
- **Dynamic Service Log Path (Low)**: Uses `GetWindowsDirectoryW` for the default service log path and honors `/LOG=` passed from CLI.

### Added
- MIT `LICENSE` file.
- Expanded test suite (`sidshift_tests.exe`) covering Object ACEs, isolated `NtfsAclMutator` directory trees, `Orchestrator` structured handoff with spaces, `/REVERT` restoration, `CompletedWithErrors` propagation, and crash-safe `LogonBanner` idempotency.

## [0.1.0] - 2026-12-14

### Added
- Initial C++20 native Win32 implementation (`sidshift64.exe`) with static CRT (`/MT`) and zero external DLL dependencies.
- **Core Domain & RAII**: `Sid` value object with Windows CNG CSPRNG (`BCryptGenRandom`), binary/string replacement, RID-preserving prefix replacement, and RAII Win32 handle wrappers (`WinHandle.hpp`).
- **CLI Parser**: SIDCHG-compatible option parsing, computer name validation rules, `?` (random hex) and `*` (MAC hex) template expansion, `/CNMF=` map file lookup, and SIDCHG-compatible exit codes (`0`–`21`).
- **Pre-Flight Safety Checks**: Architecture (WOW64), Elevation/Privileges, Domain Controller detection, WMI BitLocker volume check, Pending Reboot check, UCPD driver check, Multi-User session check, and read-only Defender status check.
- **Core Mutation Engine**:
  - `SecurityDescriptorRewriter` (Owner, Group, DACL, SACL SID rewriting with RID and inheritance preservation).
  - `RegistrySidMutator` (`SAM`, `SECURITY`, `SYSTEM`, `SOFTWARE`, `HKU\.DEFAULT`, and loaded user hives; ACLs, binary/string values, and SID-named subkeys).
  - `NtfsAclMutator` (iterative DFS over local NTFS drives, skipping reparse points/junctions).
  - `ComputerNameMutator` and `IdentifiersMutator` (`MachineGuid`, `MachineId`, `SusClientId`, `Dhcpv6DUID`, `MSDTC`, `IdentityCRL`, `GlobalDeviceId`).
- **Service & Recovery**: Temporary `LocalSystem` service host (`WinSidShiftSvc`), logon-screen `LegalNotice` banner manager, `HKLM\SOFTWARE\WinSidShift` state store, `/DRYRUN`, `/REVERT`, `/REPEAT`, `/CLEARMSG`, `/RMT`, and `/RMTNOW`.
- **Verification**: Unit and safe isolated integration test suite (`sidshift_tests.exe`) and `build.ps1` build script.

### Security
- Enabled MSVC hardening flags: `/W4 /WX /GS /guard:cf /sdl` and linker `/DYNAMICBASE /NXCOMPAT /HIGHENTROPYVA /GUARD:CF`.
- Quoted service executable path in `CreateServiceW` to prevent unquoted service path privilege escalation (CWE-428).
- Protected `HKLM\SOFTWARE\WinSidShift` from self-mutation so `/REVERT` state remains intact.
