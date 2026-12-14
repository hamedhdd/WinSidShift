# WinSidShift — Project Codebase Map (`PROJECT_MAP.md`)

## 1. Directory Tree & Component Index

```text
WinSidShift/
├── CMakeLists.txt                              # C++20 CMake build config (hardened MSVC + static CRT)
├── build.ps1                                   # One-command VS2022 Ninja build & test runner
├── README.md                                   # Project overview, CLI reference, exit codes, build guide
├── CHANGELOG.md                                # Keep a Changelog release history
├── PROJECT_MAP.md                              # This living codebase map
├── include/
│   ├── core/
│   │   ├── Config.hpp                          # Parsed CLI configuration & action modes
│   │   ├── ExitCode.hpp                        # SIDCHG-compatible exit codes (0..21)
│   │   ├── Interfaces.hpp                      # SOLID interfaces (ILogger, IPreFlightCheck, ISystemMutator, IStateStore, ILogonBanner, IServiceHost)
│   │   ├── Logger.hpp                          # Thread-safe console + file logger & LogPathSecurity (CWE-59 defense)
│   │   ├── Sid.hpp                             # Immutable SID value object, CSPRNG generation, binary/string replacement
│   │   └── WinHandle.hpp                       # RAII smart handles (HANDLE, HKEY, SC_HANDLE, LSA_HANDLE, LocalFree)
│   ├── cli/
│   │   └── CliParser.hpp                       # Switch parser, computer name validator, template/map resolver
│   ├── preflight/
│   │   └── PreFlightChecks.hpp                 # Modular pre-flight safety checks + PreFlightRunner
│   ├── engine/
│   │   ├── MachineSidProvider.hpp              # LSA PolicyAccountDomainInformation reader
│   │   ├── StateStore.hpp                      # HKLM\SOFTWARE\WinSidShift persistent state store
│   │   ├── SecurityDescriptorRewriter.hpp      # Pure Win32 Self-Relative SD (Owner/Group/DACL/SACL) rewriter
│   │   ├── RegistrySidMutator.hpp              # Recursive registry/SAM/SECURITY mutator
│   │   ├── NtfsAclMutator.hpp                  # Iterative NTFS security descriptor mutator
│   │   ├── ComputerNameMutator.hpp             # Hostname/NetBIOS/srvcomment mutator
│   │   ├── IdentifiersMutator.hpp              # MachineGuid/SQM/WSUS/DUID/MSDTC/DeviceID/Search resetter
│   │   ├── PostLogonAppsMutator.hpp            # Per-user logon UWP/Security Center repair task & script generator
│   │   └── Orchestrator.hpp                    # End-to-end lifecycle & pipeline coordinator
│   └── service/
│       ├── LogonBanner.hpp                     # LegalNoticeCaption/LegalNoticeText manager
│       └── TempServiceHost.hpp                 # LocalSystem temporary service installer, session logoff, power action
├── src/                                        # Matching .cpp implementations + main.cpp entry point
└── tests/
    └── test_main.cpp                           # Unit & safe isolated integration test suite (sidshift_tests.exe)
```

---

## 2. Execution & Data Flow

1. **Interactive Launch (`wmain` → `CliParser::Parse` → `Orchestrator::Run`)**:
   - Parses switches, validates SID & computer name rules, expands `?`/`*` and `/CNMF`.
   - Handles immediate utility modes (`/CLEARMSG`, `/RMTNOW`, `/?`).
   - Runs `PreFlightRunner::RunAll` across all 8 `IPreFlightCheck` implementations.
   - Resolves `(oldMachineSid, newMachineSid)` via `MachineSidProvider` + `Sid::GenerateRandomMachineSid` (or saved state for `/REVERT`/`/REPEAT`).
   - If `/DRYRUN`: executes `Orchestrator::ExecuteMutationPipeline` in-process with zero writes.
   - Otherwise: prompts for `YES` confirmation (unless `/F`), activates `LogonBanner`, saves `OperationState` to `HKLM\SOFTWARE\WinSidShift`, and calls `TempServiceHost::InstallAndLaunchWorker("<exe>" /SERVICE)`.

2. **Background Service Phase (`wmain` `/SERVICE` → `TempServiceHost::RunServiceDispatcher` → `Orchestrator::RunServiceWorker`)**:
   - Runs as `NT AUTHORITY\SYSTEM` with `SeBackup/Restore/Security/TakeOwnership/Shutdown` privileges.
   - Loads `OperationState` from `HKLM\SOFTWARE\WinSidShift`.
   - Logs off interactive user sessions (`WTSLogoffSession`).
   - Executes registered `ISystemMutator` pipeline in order:
     1. `RegistrySidMutator` (`SAM`, `SECURITY`, `SYSTEM`, `SOFTWARE`, `HKU\.DEFAULT`, loaded user hives)
     2. `NtfsAclMutator` (all eligible local NTFS drives filtered by `/D=`)
     3. `ComputerNameMutator` (`/COMPNAME=`, `/COMPDESCR=`)
     4. `IdentifiersMutator` (secondary machine IDs respecting skip switches)
   - Updates `OperationState` (`Completed` / `Reverted` / `Failed`), restores `LogonBanner`, optionally clears traces (`/RMT`), deletes `WinSidShiftSvc`, and invokes `InitiateSystemShutdownExW` (`/R` or `/S`).

---

## 3. Persistent State Schema (`HKLM\SOFTWARE\WinSidShift`)

| Registry Value | Type | Purpose |
|---|---|---|
| `OldSid` | `REG_SZ` | Machine SID before mutation (`S-1-5-21-a-b-c`) |
| `NewSid` | `REG_SZ` | Target machine SID (`S-1-5-21-x-y-z`) |
| `Status` | `REG_SZ` | `InProgress`, `Completed`, `CompletedWithErrors`, `Reverted`, or `Failed` |
| `OldComputerName` | `REG_SZ` | Computer name prior to run |
| `NewComputerName` | `REG_SZ` | Target computer name |
| `StartedUtc` / `CompletedUtc` | `REG_SZ` | ISO-8601 UTC timestamps |
| `SavedLegalNoticeCaption` / `SavedLegalNoticeText` | `REG_SZ` | Original logon banner values restored on completion or `/CLEARMSG` |
| `SavedMachineGuid` / `SavedMachineId` | `REG_SZ` | Original identifiers restored on `/REVERT` |
| `CfgFlags` / `CfgActionMode` / `CfgFinishAction` | `REG_DWORD` | Structured config flags and action/finish modes for service worker |
| `CfgComputerName` / `CfgComputerDescr` / `CfgDrivesFilter` / `CfgLogFilePath` | `REG_SZ` | Structured string options (preserves spaces without token splitting) |

---

## 4. CLI & Exit Code Surface

- **Executable**: `sidshift64.exe` (x64, UAC manifest `requireAdministrator`)
- **Test Runner**: `sidshift_tests.exe` (runs safely without admin or live system mutations)
- **Exit Codes**: `0`–`21` aligned with SIDCHG 3.0n conventions (see `include/core/ExitCode.hpp`).
