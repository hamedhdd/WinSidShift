#pragma once

#include "core/Interfaces.hpp"

#include <windows.h>
#include <string>

namespace winsidshift {

// Manages the Windows logon-screen warning banner (LegalNoticeCaption / LegalNoticeText)
// while the background LocalSystem service is mutating the machine SID.
class LogonBanner {
public:
    static constexpr const wchar_t* kDefaultCaption = L"WinSidShift - SID Change In Progress";
    static constexpr const wchar_t* kDefaultMessage =
        L"DO NOT LOG ON TO THIS COMPUTER AND DO NOT TURN OFF THE COMPUTER AT THIS TIME!";

    // Reads current LegalNotice values into state (skipping if WinSidShift's own banner
    // is already active from a crashed prior run), then installs the warning banner.
    static bool Activate(OperationState& state, ILogger& logger);

    // Restores saved LegalNotice values from state (or clears them if none were saved).
    static bool Restore(const std::optional<OperationState>& state, ILogger& logger);

    // Testable overloads targeting an explicit registry key.
    static bool ActivateAt(HKEY root, const wchar_t* subKeyPath, OperationState& state, ILogger& logger);
    static bool RestoreAt(HKEY root, const wchar_t* subKeyPath, const std::optional<OperationState>& state, ILogger& logger);
};

} // namespace winsidshift
