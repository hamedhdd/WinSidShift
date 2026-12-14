# Changelog

All notable changes to **WinSidShift** are documented in this file.
The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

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
