#include "cli/CliParser.hpp"
#include "core/Sid.hpp"

#include <winsock2.h>
#include <windows.h>
#include <bcrypt.h>
#include <iphlpapi.h>
#include <algorithm>
#include <cwctype>
#include <fstream>
#include <sstream>

namespace winsidshift {

namespace {

std::wstring ToUpper(std::wstring s) {
    std::transform(s.begin(), s.end(), s.begin(), [](wchar_t c) {
        return static_cast<wchar_t>(std::towupper(c));
    });
    return s;
}

std::wstring Trim(const std::wstring& s) {
    const auto first = s.find_first_not_of(L" \t\r\n");
    if (first == std::wstring::npos) {
        return {};
    }
    const auto last = s.find_last_not_of(L" \t\r\n");
    return s.substr(first, last - first + 1);
}

std::wstring GetPrimaryMacHex() {
    ULONG bufLen = 15000;
    std::vector<std::uint8_t> buf(bufLen);
    ULONG ret = ::GetAdaptersAddresses(AF_UNSPEC, GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST, nullptr,
                                       reinterpret_cast<PIP_ADAPTER_ADDRESSES>(buf.data()), &bufLen);
    if (ret == ERROR_BUFFER_OVERFLOW) {
        buf.resize(bufLen);
        ret = ::GetAdaptersAddresses(AF_UNSPEC, GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST, nullptr,
                                     reinterpret_cast<PIP_ADAPTER_ADDRESSES>(buf.data()), &bufLen);
    }
    if (ret != NO_ERROR) {
        return L"000000000000";
    }

    auto* adapter = reinterpret_cast<PIP_ADAPTER_ADDRESSES>(buf.data());
    while (adapter != nullptr) {
        if (adapter->IfType != IF_TYPE_SOFTWARE_LOOPBACK && adapter->PhysicalAddressLength == 6) {
            bool allZero = true;
            for (UINT i = 0; i < 6; ++i) {
                if (adapter->PhysicalAddress[i] != 0) {
                    allZero = false;
                    break;
                }
            }
            if (!allZero) {
                static constexpr wchar_t kHex[] = L"0123456789ABCDEF";
                std::wstring mac;
                mac.reserve(12);
                for (UINT i = 0; i < 6; ++i) {
                    mac.push_back(kHex[(adapter->PhysicalAddress[i] >> 4) & 0x0F]);
                    mac.push_back(kHex[adapter->PhysicalAddress[i] & 0x0F]);
                }
                return mac;
            }
        }
        adapter = adapter->Next;
    }
    return L"000000000000";
}

wchar_t RandomHexChar() {
    static constexpr wchar_t kHex[] = L"0123456789ABCDEF";
    std::uint8_t byte = 0;
    if (::BCryptGenRandom(nullptr, &byte, 1, BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0) {
        return L'0';
    }
    return kHex[byte & 0x0F];
}

} // namespace

CliParseResult CliParser::Parse(int argc, wchar_t* argv[]) {
    std::vector<std::wstring> args;
    if (argc > 1 && argv != nullptr) {
        args.reserve(static_cast<std::size_t>(argc - 1));
        for (int i = 1; i < argc; ++i) {
            if (argv[i] != nullptr) {
                args.emplace_back(argv[i]);
            }
        }
    }
    return Parse(args);
}

CliParseResult CliParser::Parse(const std::vector<std::wstring>& args) {
    CliParseResult result;
    Config& cfg = result.config;

    bool hasRevert = false;
    bool hasRepeat = false;
    bool hasReboot = false;
    bool hasShutdown = false;

    for (const auto& rawArg : args) {
        if (rawArg.empty()) {
            continue;
        }
        std::wstring arg = rawArg;
        // Support both /SWITCH and -SWITCH / --SWITCH
        if (arg[0] == L'-') {
            arg[0] = L'/';
            if (arg.size() > 1 && arg[1] == L'-') {
                arg.erase(1, 1);
            }
        }
        if (arg[0] != L'/') {
            result.exitCode = ExitCode::InvalidArguments;
            result.errorMessage = L"Unexpected positional argument: " + rawArg;
            return result;
        }

        const auto eqPos = arg.find(L'=');
        const std::wstring key = ToUpper(eqPos == std::wstring::npos ? arg : arg.substr(0, eqPos));
        const std::wstring val = eqPos == std::wstring::npos ? L"" : arg.substr(eqPos + 1);

        if (key == L"/?" || key == L"/H" || key == L"/HELP") {
            cfg.mode = ActionMode::ShowHelp;
            return result;
        } else if (key == L"/F") {
            cfg.forceNoPrompt = true;
        } else if (key == L"/FF") {
            cfg.forceUnsupported = true;
        } else if (key == L"/R") {
            hasReboot = true;
            cfg.finishAction = FinishAction::Reboot;
        } else if (key == L"/S") {
            hasShutdown = true;
            cfg.finishAction = FinishAction::Shutdown;
        } else if (key == L"/DRYRUN") {
            cfg.dryRun = true;
            cfg.finishAction = FinishAction::None;
        } else if (key == L"/NS") {
            cfg.noSidChange = true;
        } else if (key == L"/NMG") {
            cfg.skipMachineGuid = true;
        } else if (key == L"/NMID") {
            cfg.skipMachineId = true;
        } else if (key == L"/NW") {
            cfg.skipWsusId = true;
        } else if (key == L"/NDUID") {
            cfg.skipDhcpv6Duid = true;
        } else if (key == L"/NCID") {
            cfg.skipMsdtcCid = true;
        } else if (key == L"/NDI") {
            cfg.skipDeviceId = true;
        } else if (key == L"/GDID") {
            cfg.forceGlobalDeviceId = true;
        } else if (key == L"/NGDID") {
            cfg.skipGlobalDeviceId = true;
        } else if (key == L"/NRS") {
            cfg.skipSearchReset = true;
        } else if (key == L"/NPP") {
            cfg.noPostProcessing = true;
        } else if (key == L"/RESETALLAPPS") {
            cfg.resetAllApps = true;
        } else if (key == L"/RESETAPPS" && eqPos != std::wstring::npos) {
            if (!cfg.resetAppsFilter.empty()) {
                cfg.resetAppsFilter.push_back(L';');
            }
            cfg.resetAppsFilter += val;
        } else if (key == L"/RESETAPPSFILE" && eqPos != std::wstring::npos) {
            std::wifstream appIn(val);
            if (!appIn.is_open()) {
                result.exitCode = ExitCode::InvalidResetAppsFile;
                result.errorMessage = L"Could not open /RESETAPPSFILE: " + val;
                return result;
            }
            std::wstring line;
            while (std::getline(appIn, line)) {
                line = Trim(line);
                if (line.empty() || line[0] == L'#' || line[0] == L';') {
                    continue;
                }
                if (!cfg.resetAppsFilter.empty()) {
                    cfg.resetAppsFilter.push_back(L';');
                }
                cfg.resetAppsFilter += line;
            }
        } else if (key == L"/REVERT") {
            hasRevert = true;
            cfg.mode = ActionMode::Revert;
        } else if (key == L"/REPEAT") {
            hasRepeat = true;
            cfg.mode = ActionMode::Repeat;
        } else if (key == L"/CLEARMSG") {
            cfg.mode = ActionMode::ClearMessage;
        } else if (key == L"/RMT") {
            cfg.removeTracesAfter = true;
        } else if (key == L"/RMTNOW") {
            cfg.mode = ActionMode::RemoveTracesNow;
        } else if (key == L"/SERVICE") {
            cfg.mode = ActionMode::ServiceWorker;
        } else if (key == L"/MSDTCRESET") {
            cfg.mode = ActionMode::MsdtcReset;
        } else if (key == L"/SID" && eqPos != std::wstring::npos) {
            cfg.explicitSid = val;
        } else if (key == L"/COMPNAME" && eqPos != std::wstring::npos) {
            cfg.computerName = val;
        } else if (key == L"/COMPDESCR" && eqPos != std::wstring::npos) {
            cfg.computerDescr = val;
        } else if (key == L"/CNMF" && eqPos != std::wstring::npos) {
            cfg.nameMapFile = val;
        } else if (key == L"/D" && eqPos != std::wstring::npos) {
            cfg.drivesFilter = ToUpper(val);
        } else if (key == L"/LOG" && eqPos != std::wstring::npos) {
            if (val.empty()) {
                result.exitCode = ExitCode::InvalidArguments;
                result.errorMessage = L"/LOG= requires a non-empty file path.";
                return result;
            }
            // Resolve relative paths against the caller's working directory so a service
            // handoff never accidentally writes into System32.
            wchar_t fullBuf[MAX_PATH * 2]{};
            const DWORD fullLen = ::GetFullPathNameW(val.c_str(), static_cast<DWORD>(std::size(fullBuf)), fullBuf, nullptr);
            cfg.logFilePath = (fullLen > 0 && fullLen < std::size(fullBuf)) ? std::wstring(fullBuf, fullLen) : val;
        } else {
            result.exitCode = ExitCode::InvalidArguments;
            result.errorMessage = L"Unknown or malformed option: " + rawArg;
            return result;
        }
    }

    // Mutually exclusive switch validation
    if (hasRevert && hasRepeat) {
        result.exitCode = ExitCode::InvalidArguments;
        result.errorMessage = L"/REVERT and /REPEAT cannot be combined.";
        return result;
    }
    if (hasReboot && hasShutdown) {
        result.exitCode = ExitCode::InvalidArguments;
        result.errorMessage = L"/R and /S cannot be combined.";
        return result;
    }
    if (cfg.forceGlobalDeviceId && cfg.skipGlobalDeviceId) {
        result.exitCode = ExitCode::InvalidArguments;
        result.errorMessage = L"/GDID and /NGDID cannot be combined.";
        return result;
    }

    // Validate explicit SID if provided
    if (cfg.explicitSid.has_value()) {
        auto parsedSid = Sid::FromString(*cfg.explicitSid);
        if (!parsedSid.has_value() || !parsedSid->IsMachineDomainSid()) {
            result.exitCode = ExitCode::InvalidSid;
            result.errorMessage = L"Invalid machine SID (expected S-1-5-21-a-b-c): " + *cfg.explicitSid;
            return result;
        }
    }

    // Validate drive filter
    if (!cfg.drivesFilter.empty()) {
        for (wchar_t ch : cfg.drivesFilter) {
            if (ch < L'A' || ch > L'Z') {
                result.exitCode = ExitCode::InvalidArguments;
                result.errorMessage = L"Invalid drive filter in /D=: " + cfg.drivesFilter;
                return result;
            }
        }
    }

    // Resolve /CNMF map file lookup and /COMPNAME expansion
    if (cfg.computerName.has_value()) {
        std::wstring resolved = *cfg.computerName;
        if (cfg.nameMapFile.has_value()) {
            auto mapped = LookupNameInMapFile(*cfg.nameMapFile, resolved);
            if (!mapped.has_value()) {
                result.exitCode = ExitCode::InvalidName;
                result.errorMessage = L"Computer name key '" + resolved + L"' not found in map file: " + *cfg.nameMapFile;
                return result;
            }
            resolved = *mapped;
        }
        resolved = ExpandComputerNameTemplate(resolved);

        std::wstring err;
        std::wstring warn;
        if (!ValidateComputerName(resolved, err, warn)) {
            result.exitCode = ExitCode::InvalidName;
            result.errorMessage = err;
            return result;
        }
        if (!warn.empty()) {
            cfg.parseWarnings.push_back(warn);
        }
        cfg.computerName = resolved;
    }

    // Check NothingToDo when /NS is set without /COMPNAME or /COMPDESCR
    if (cfg.mode == ActionMode::Normal && cfg.noSidChange &&
        !cfg.computerName.has_value() && !cfg.computerDescr.has_value()) {
        result.exitCode = ExitCode::NothingToDo;
        result.errorMessage = L"/NS specified without /COMPNAME or /COMPDESCR; nothing to do.";
        return result;
    }

    return result;
}

bool CliParser::ValidateComputerName(const std::wstring& name, std::wstring& errorOut, std::wstring& warningOut) {
    errorOut.clear();
    warningOut.clear();

    if (name.empty() || name.size() > 63) {
        errorOut = L"Computer name must be between 1 and 63 characters.";
        return false;
    }
    if (name.front() == L'-' || name.back() == L'-') {
        errorOut = L"Computer name must not start or end with '-'.";
        return false;
    }

    bool hasUnderscore = false;
    bool first15AllDigits = true;
    const std::size_t checkLen = std::min<std::size_t>(name.size(), 15);

    for (std::size_t i = 0; i < name.size(); ++i) {
        const wchar_t c = name[i];
        const bool isAlpha = (c >= L'A' && c <= L'Z') || (c >= L'a' && c <= L'z');
        const bool isDigit = (c >= L'0' && c <= L'9');
        if (!isAlpha && !isDigit && c != L'-' && c != L'_') {
            errorOut = L"Computer name contains invalid character: '" + std::wstring(1, c) + L"'.";
            return false;
        }
        if (c == L'_') {
            hasUnderscore = true;
        }
        if (i < checkLen && !isDigit) {
            first15AllDigits = false;
        }
    }

    if (first15AllDigits) {
        errorOut = L"The first 15 characters of the computer name must not be all digits.";
        return false;
    }
    if (hasUnderscore) {
        warningOut = L"Computer name contains '_' which is non-standard for DNS.";
    }
    return true;
}

std::wstring CliParser::ExpandComputerNameTemplate(const std::wstring& pattern, const std::wstring& macHexOverride) {
    std::wstring macHex;
    std::wstring out;
    out.reserve(pattern.size() + 12);
    for (wchar_t c : pattern) {
        if (c == L'?') {
            out.push_back(RandomHexChar());
        } else if (c == L'*') {
            if (macHex.empty()) {
                macHex = macHexOverride.empty() ? GetPrimaryMacHex() : macHexOverride;
            }
            out += macHex;
        } else {
            out.push_back(c);
        }
    }
    return out;
}

std::optional<std::wstring> CliParser::LookupNameInMapFile(
    const std::wstring& mapFilePath,
    const std::wstring& lookupKey) {
    std::wifstream in(mapFilePath);
    if (!in.is_open()) {
        return std::nullopt;
    }
    const std::wstring needle = ToUpper(Trim(lookupKey));
    std::wstring line;
    while (std::getline(in, line)) {
        line = Trim(line);
        if (line.empty() || line[0] == L'#' || line[0] == L';') {
            continue;
        }
        const auto eq = line.find(L'=');
        if (eq == std::wstring::npos) {
            continue;
        }
        const std::wstring k = ToUpper(Trim(line.substr(0, eq)));
        const std::wstring v = Trim(line.substr(eq + 1));
        if (k == needle && !v.empty()) {
            return v;
        }
    }
    return std::nullopt;
}

std::wstring CliParser::GetHelpText() {
    return
        L"WinSidShift 0.5.10 (x64) - Windows Machine SID & Identity Changer\n"
        L"Usage: sidshift64 [options]\n\n"
        L"Main options:\n"
        L"  /COMPNAME=<name>      New computer name ('?' = random hex, '*' = MAC hex)\n"
        L"  /COMPDESCR=<text>     New computer description\n"
        L"  /CNMF=<file>          Map file (map=compname per line) for /COMPNAME\n"
        L"  /F                    Do not ask for confirmation\n"
        L"  /R                    Reboot after the SID change\n"
        L"  /S                    Shut down after the SID change (default)\n"
        L"  /SID=<S-1-5-21-a-b-c> Explicit new machine SID instead of random\n"
        L"  /D=<letters>          Drives to process (e.g., /D=CDE; default: all local)\n"
        L"  /NS                   Do not change SID; only set computer name/description\n"
        L"  /DRYRUN               Audit/simulate all changes without modifying the system\n"
        L"  /LOG=<path>           Write interactive/dry-run log to file (service logs to %SystemRoot%\\Logs\\WinSidShift.log)\n\n"
        L"Identifier & app switches:\n"
        L"  /NMG                  Do not reset MachineGuid\n"
        L"  /NMID                 Do not reset SQM MachineId\n"
        L"  /NW                   Do not reset WSUS SusClientId\n"
        L"  /NDUID                Do not reset DHCPv6 DUID\n"
        L"  /NCID                 Do not reset MSDTC CID\n"
        L"  /NDI                  Do not reset Device ID (IdentityCRL)\n"
        L"  /GDID / /NGDID        Force or skip Global Device ID reset\n"
        L"  /NRS                  Do not reset Windows Search index\n"
        L"  /NPP                  Skip post-logon UWP/Store app re-registration\n"
        L"  /RESETALLAPPS         Reset (admin-only on Win11) & re-register all user Store/Modern apps\n"
        L"  /RESETAPPS=<list>     Reset (admin-only) & re-register matching PackageFamilyNames (* wildcard, - excludes)\n"
        L"  /RESETAPPSFILE=<file> Same list as /RESETAPPS, one entry per line\n\n"
        L"Recovery & maintenance switches:\n"
        L"  /REVERT               Restore the previous SID after a completed/interrupted run\n"
        L"  /REPEAT               Re-run the previous SID change with the saved old/new SIDs\n"
        L"  /CLEARMSG             Clear the logon-screen warning banner\n"
        L"  /RMT                  Remove WinSidShift state traces after completion\n"
        L"  /RMTNOW               Remove WinSidShift state traces immediately\n"
        L"  /FF                   Bypass safety checks (not recommended)\n";
}

} // namespace winsidshift
