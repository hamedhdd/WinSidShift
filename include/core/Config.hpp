#pragma once

#include <optional>
#include <string>
#include <vector>

namespace winsidshift {

enum class ActionMode {
    Normal,
    Revert,
    Repeat,
    ClearMessage,
    RemoveTracesNow,
    ServiceWorker,
    MsdtcReset,
    ShowHelp
};

enum class FinishAction {
    Shutdown, // /S (default, matching SIDCHG)
    Reboot,   // /R
    None      // Used in /DRYRUN
};

struct Config {
    ActionMode mode = ActionMode::Normal;
    FinishAction finishAction = FinishAction::Shutdown;

    bool forceNoPrompt = false;     // /F
    bool forceUnsupported = false;  // /FF
    bool dryRun = false;            // /DRYRUN (safe simulation / audit)
    bool noSidChange = false;       // /NS (computer name only)
    bool removeTracesAfter = false; // /RMT

    // Identifier skip switches
    bool skipMachineGuid = false;    // /NMG
    bool skipMachineId = false;      // /NMID
    bool skipWsusId = false;         // /NW
    bool skipDhcpv6Duid = false;     // /NDUID
    bool skipMsdtcCid = false;       // /NCID
    bool skipDeviceId = false;       // /NDI
    bool forceGlobalDeviceId = false; // /GDID
    bool skipGlobalDeviceId = false;  // /NGDID

    std::optional<std::wstring> explicitSid;     // /SID=S-1-5-21-...
    std::optional<std::wstring> computerName;    // /COMPNAME=...
    std::optional<std::wstring> computerDescr;   // /COMPDESCR=...
    std::optional<std::wstring> nameMapFile;     // /CNMF=...
    std::wstring drivesFilter;                   // /D=CDE (empty = all local fixed drives)
    std::wstring logFilePath;                    // /LOG=... (optional)

    // Non-fatal warnings collected during CLI parsing (e.g., underscore in computer name)
    std::vector<std::wstring> parseWarnings;
};

} // namespace winsidshift
