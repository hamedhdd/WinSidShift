# Changelog

All notable changes to **WinSidShift** are documented in this file.
The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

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
