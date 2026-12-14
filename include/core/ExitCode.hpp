#pragma once

#include <cstdint>

namespace winsidshift {

// SIDCHG-compatible process exit codes.
enum class ExitCode : int {
    Ok = 0,
    GeneralError = 1,
    InvalidArguments = 2,
    NothingToDo = 3,
    InvalidResetAppsFile = 4,
    SystemError = 5,
    InvalidSid = 6,
    InvalidWindowsDirectory = 7,
    InvalidName = 8,
    NoPreviousChange = 9,
    Interrupted = 10,
    NotAdministrator = 11,
    WrongArchitecture = 12,
    UnsupportedWindowsVersion = 13,
    AlreadyRunning = 14,
    BitLockerEnabled = 15,
    AntivirusEnabled = 16,
    NotStarted = 17,
    InvalidKey = 18,
    AnotherUserLoggedOn = 19,
    RebootNeededUcpd = 20,
    RebootNeededUpdate = 21
};

inline int ToInt(ExitCode code) noexcept {
    return static_cast<int>(code);
}

} // namespace winsidshift
