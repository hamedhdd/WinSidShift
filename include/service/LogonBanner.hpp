#pragma once

#include "core/Interfaces.hpp"

#include <windows.h>
#include <string>

namespace winsidshift {

// Manages the Windows logon-screen warning banner (LegalNoticeCaption / LegalNoticeText)
// while the background LocalSystem service is mutating the machine SID.
class LogonBanner final : public ILogonBanner {
public:
    static constexpr const wchar_t* kDefaultPolicyPath =
        L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System";
    static constexpr const wchar_t* kDefaultCaption = L"WinSidShift - SID Change In Progress";
    static constexpr const wchar_t* kDefaultMessage =
        L"DO NOT LOG ON TO THIS COMPUTER AND DO NOT TURN OFF THE COMPUTER AT THIS TIME!";

    explicit LogonBanner(
        HKEY rootKey = HKEY_LOCAL_MACHINE,
        std::wstring policySubKey = kDefaultPolicyPath);

    bool Activate(OperationState& state, ILogger& logger) override;
    bool Restore(const std::optional<OperationState>& state, ILogger& logger) override;

private:
    HKEY rootKey_;
    std::wstring policySubKey_;
};

} // namespace winsidshift
