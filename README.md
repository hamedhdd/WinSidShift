# WinSidShift

A standalone native C++20 (Win32) Windows Machine SID and post-clone identity changer inspired by Stratesave SIDCHG. Designed with strict SOLID architecture, zero external runtime dependencies (static CRT `/MT` for WinPE/WinRE and `LocalSystem` service execution), SIDCHG-compatible CLI switches and exit codes, `/DRYRUN` simulation mode, and `/REVERT` + `/REPEAT` recovery state.

> **WARNING**: Changing a Windows machine SID modifies `SAM`, `SECURITY`, `SYSTEM`, `SOFTWARE`, user hives, and NTFS security descriptors across local volumes. **Always take a verified full-disk backup and test in an isolated, network-disconnected VM first.**

---

## Features (Phase 1 — Core SID Engine)

- **Pre-Flight Safety Checks** (modular `IPreFlightCheck` pipeline):
  - Native x64 architecture check (blocks WOW64)
  - Administrator elevation & Service Control Manager (`SC_MANAGER_CREATE_SERVICE`) verification (logs missing caller-only privileges such as GPO-restricted `SeSecurityPrivilege` as a warning interactively, then strictly enforces all five privileges `SeBackupPrivilege`, `SeRestorePrivilege`, `SeSecurityPrivilege`, `SeTakeOwnershipPrivilege`, `SeShutdownPrivilege` inside the `NT AUTHORITY\SYSTEM` service worker before logging off users or mutating anything)
  - Domain Controller detection (refuses to run on Primary/Backup DCs)
  - WMI BitLocker volume check (`Win32_EncryptableVolume` — refuses live mutation if encrypted)
  - Pending reboot detection (CBS `RebootPending`, Windows Update `RebootRequired`)
  - UCPD driver detection (read-only check; warns and signals reboot required if active)
  - Multi-user session check (`WTSEnumerateSessionsW`)
  - Read-only Windows Defender real-time protection check (never disables AV)
- **CSPRNG Machine SID Generation & Validation**:
  - Generates 96-bit machine domain SIDs (`S-1-5-21-a-b-c`) via Windows CNG (`BCryptGenRandom`)
  - Supports explicit `/SID=S-1-5-21-a-b-c`
- **Core Mutation Pipeline** (modular `ISystemMutator` pipeline):
  - **Registry & SAM/SECURITY & Offline User Hives**: Walks `SAM`, `SECURITY`, `SYSTEM`, `SOFTWARE`, `HKU\.DEFAULT`, loaded user hives, **and mounts/unloads offline local user hives (`NTUSER.DAT` & `UsrClass.dat`) via `RegLoadKeyW`** after logoff; snapshots values before writing, skips registry symbolic links (`CurrentControlSet`, `SECURITY\SAM`), uses `REG_OPTION_BACKUP_RESTORE` for TrustedInstaller-owned keys, and rewrites Owner/Group/DACL/SACL, binary/string SIDs, and SID-named subkeys.
  - **NTFS Permissions**: Iterative DFS over local fixed ACL-capable drives (filtered by `/D=`), using **read-before-write** (`READ_CONTROL` first, reopening for write only on the ~2–3% of objects containing the old SID), skipping only name-surrogate reparse points (`IsReparseTagNameSurrogate`: junctions/symlinks/mount points) while descending into OneDrive/cloud and deduplicated folders, skipping kernel-locked root files (`pagefile.sys`, `swapfile.sys`, `hiberfil.sys`, `DumpStack.log.tmp`) and Defender tamper-protected paths, and using non-propagating `GetKernelObjectSecurity`/`SetKernelObjectSecurity` (`FILE_FLAG_BACKUP_SEMANTICS`).
  - **Computer Name & Description**: Updates DNS hostname, NetBIOS name, `Tcpip\Parameters`, and `LanmanServer` comment (`/COMPNAME=`, `/COMPDESCR=`, `/CNMF=`, with `?` random hex and `*` MAC address expansion).
  - **Machine Identifiers & Search**: Resets `MachineGuid` (`/NMG`), SQM `MachineId` (`/NMID`), WSUS `SusClientId` (`/NW`), DHCPv6 `Dhcpv6DUID` (`/NDUID`), MSDTC CID via a self-verifying one-time boot-triggered `NT AUTHORITY\SYSTEM` scheduled task (`\WinSidShift_ResetMSDTC`, removed on `/REVERT`, skip `/NCID`), IdentityCRL Device ID (`/NDI`), optional Global Device ID (`/GDID` / `/NGDID`), and stops `WSearch` + resets Windows Search index (`SetupCompletedSuccessfully=0`, skip `/NRS`).
  - **Post-Logon UWP / Store App & Windows Security Center Repair**: Registers an auto-expiring (30-day) per-user logon task `\WinSidShift_PostLogon` (`BUILTIN\Users`, `DeleteExpiredTaskAfter=PT0S`) to re-register Windows Security (`Microsoft.SecHealthUI`) and **only that user's own pre-change Store/Modern apps** (skipping `IsFramework` and other users' apps, deferring shell packages until last for both admins and standard users), retrying up to 3 logons on failure (supports `/NPP`, `/RESETALLAPPS`, `/RESETAPPS=`, `/RESETAPPSFILE=`). If `explorer.exe` was active during repair and remains absent after a 12-second `AutoRestartShell` poll, it safely relaunches a non-elevated Medium-IL, Normal-priority (`Priority=4`, `ExecutionTimeLimit=PT0S`) `explorer.exe` via an ephemeral `TASK_RUNLEVEL_LUA` task (zero elevated fallback).
- **Temporary `LocalSystem` Service & Logon Banner**:
  - Installs a quoted temporary service (`WinSidShiftSvc`), activates the logon-screen warning banner (`LegalNoticeCaption` / `LegalNoticeText`), logs off interactive sessions, runs mutations as `NT AUTHORITY\SYSTEM`, restores the banner, removes the service, and triggers `/R` (reboot) or `/S` (shutdown).
- **Recovery & Audit**:
  - Persists state under `HKLM\SOFTWARE\WinSidShift` enabling `/REVERT`, `/REPEAT`, `/CLEARMSG`, `/RMT`, and `/RMTNOW`.
  - **Collision Backups (`.WinSidShift-bak`)**: When a SID-named registry key collides with an existing target key during rename, WinSidShift moves the pre-existing key aside to `<name>.WinSidShift-bak` rather than deleting it. Any `.WinSidShift-bak` keys left under `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList` may appear as *"Account Unknown"* in *System Properties → User Profiles* and can be safely deleted once you confirm your user profiles are working properly.
  - `/DRYRUN` executes a strictly read-only simulation in-process without modifying system state (unloaded offline user hives `NTUSER.DAT`/`UsrClass.dat` are listed rather than mounted, and any SYSTEM-only hives/files are reported as unreadable).

---

## Prerequisites & Build

- **OS**: Windows 10 / 11 (x64)
- **Toolchain**: Visual Studio 2022 (MSVC v143, C++20) + CMake + Ninja (bundled with VS 2022)

Build Release binary and run unit + isolated integration tests:

```powershell
.\build.ps1 -Config Release -RunTests
```

Output binary: `build\Release\sidshift64.exe` (~415 KB, zero external DLL dependencies).

---

## Command-Line Reference

```text
sidshift64 [options]
```

| Option | Description |
|---|---|
| `/COMPNAME=<name>` | New computer name (`?` = random hex char, `*` = primary MAC hex) |
| `/COMPDESCR=<text>` | New computer description |
| `/CNMF=<file>` | Map file (`map=compname` per line) for `/COMPNAME` |
| `/SID=<S-1-5-21-a-b-c>` | Explicit new machine SID instead of random |
| `/D=<letters>` | Drives to process (e.g. `/D=CDE`; default: all local fixed drives) |
| `/F` | Skip confirmation prompt |
| `/R` | Reboot after completion |
| `/S` | Shut down after completion (default) |
| `/NS` | Do not change SID; only set computer name/description |
| `/DRYRUN` | Simulate and count all changes without modifying the system |
| `/LOG=<path>` | Write interactive / `/DRYRUN` log to file (the background `LocalSystem` service always writes exclusively to `%SystemRoot%\Logs\WinSidShift.log`) |
| `/NMG` / `/NMID` / `/NW` / `/NDUID` / `/NCID` / `/NDI` | Skip resetting MachineGuid, SQM MachineId, WSUS ID, DHCPv6 DUID, MSDTC CID, or Device ID |
| `/GDID` / `/NGDID` | Force or skip Global Device ID reset |
| `/NRS` | Do not reset Windows Search index |
| `/NPP` | Skip post-logon UWP / Store app re-registration |
| `/RESETALLAPPS` | Reset (elevated admin sessions on Windows 11) & re-register all of each user's Store/Modern apps at first logon |
| `/RESETAPPS=<list>` | Reset (admin-only on Win11) & re-register matching PackageFamilyNames (`*` wildcard, leading `-` excludes) |
| `/RESETAPPSFILE=<file>` | Same filter list as `/RESETAPPS=`, one entry per line |
| `/REVERT` | Revert to the previous SID using saved `HKLM\SOFTWARE\WinSidShift` state (warns instead of blocking on Defender) |
| `/REPEAT` | Re-run the previous SID change with the saved old/new SIDs |
| `/CLEARMSG` | Clear/restore the logon-screen warning banner |
| `/RMT` / `/RMTNOW` | Remove `HKLM\SOFTWARE\WinSidShift` traces after completion (`/RMT` keeps `\WinSidShift_PostLogon` active until its 30-day expiry unless `/NPP` is set; `/RMTNOW` immediately deletes both state and `\WinSidShift_PostLogon`) |
| `/FF` | Bypass non-BitLocker safety checks (not recommended) |

### Exit Codes

| Code | Meaning | Code | Meaning |
|---:|---|---:|---|
| `0` | OK | `12` | Wrong architecture (WOW64) |
| `1` | General error | `13` | Unsupported Windows / Domain Controller |
| `2` | Invalid arguments | `14` | Another WinSidShift service is running |
| `3` | Nothing to do | `15` | BitLocker is enabled |
| `5` | System error | `16` | Real-time antivirus is enabled |
| `6` | Invalid SID | `17` | Service not started |
| `8` | Invalid computer name | `19` | Another user is logged on |
| `9` | No previous change (`/REVERT`/`/REPEAT`) | `20` | Reboot needed (UCPD driver) |
| `10` | Interrupted / cancelled | `21` | Reboot needed (pending update) |
| `11` | Not running as administrator / missing privilege | | |

---

## Roadmap (Phase 2)

- Post-logon first-run helper for DPAPI master keys, Credential Manager vault, EFS, and Chromium Secure Preferences
- Offline WinPE / WinRE `/OS=D:\Windows` hive mounting (`RegLoadKeyW`)
- SQL Server `master` DB SID update, Search index reset, OneDrive & Modern App reset switches
