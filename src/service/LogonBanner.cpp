#include "service/LogonBanner.hpp"
#include "core/WinHandle.hpp"

#include <windows.h>
#include <vector>

namespace winsidshift {

namespace {

constexpr const wchar_t* kPoliciesSystemPath =
    L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System";

std::wstring ReadPolicySz(HKEY key, const wchar_t* valueName) {
    DWORD type = 0;
    DWORD size = 0;
    if (::RegQueryValueExW(key, valueName, nullptr, &type, nullptr, &size) != ERROR_SUCCESS ||
        type != REG_SZ || size < sizeof(wchar_t)) {
        return {};
    }
    std::vector<wchar_t> buf((size / sizeof(wchar_t)) + 1, L'\0');
    if (::RegQueryValueExW(key, valueName, nullptr, &type,
                           reinterpret_cast<LPBYTE>(buf.data()), &size) != ERROR_SUCCESS) {
        return {};
    }
    return std::wstring(buf.data());
}

bool WritePolicySz(HKEY key, const wchar_t* valueName, const std::wstring& val) {
    const DWORD bytes = static_cast<DWORD>((val.size() + 1) * sizeof(wchar_t));
    return ::RegSetValueExW(key, valueName, 0, REG_SZ,
                            reinterpret_cast<const BYTE*>(val.c_str()), bytes) == ERROR_SUCCESS;
}

} // namespace

bool LogonBanner::Activate(OperationState& state, ILogger& logger) {
    return ActivateAt(HKEY_LOCAL_MACHINE, kPoliciesSystemPath, state, logger);
}

bool LogonBanner::Restore(const std::optional<OperationState>& state, ILogger& logger) {
    return RestoreAt(HKEY_LOCAL_MACHINE, kPoliciesSystemPath, state, logger);
}

bool LogonBanner::ActivateAt(HKEY root, const wchar_t* subKeyPath, OperationState& state, ILogger& logger) {
    HKEY rawKey = nullptr;
    if (::RegCreateKeyExW(root, subKeyPath, 0, nullptr, REG_OPTION_NON_VOLATILE,
                          KEY_READ | KEY_WRITE | KEY_WOW64_64KEY, nullptr, &rawKey, nullptr) != ERROR_SUCCESS) {
        logger.Warn(L"Could not open Policies\\System key to set logon banner.");
        return false;
    }
    UniqueRegKey key(rawKey);

    const std::wstring currentCaption = ReadPolicySz(key.get(), L"legalnoticecaption");
    const std::wstring currentText = ReadPolicySz(key.get(), L"legalnoticetext");

    // Crash-recovery guard: never overwrite saved original banner with WinSidShift's own banner!
    const bool alreadyOurBanner = (currentCaption == kDefaultCaption) || (currentText == kDefaultMessage);
    if (!alreadyOurBanner) {
        state.savedLegalNoticeCaption = currentCaption;
        state.savedLegalNoticeText = currentText;
    }

    const bool ok1 = WritePolicySz(key.get(), L"legalnoticecaption", kDefaultCaption);
    const bool ok2 = WritePolicySz(key.get(), L"legalnoticetext", kDefaultMessage);
    if (ok1 && ok2) {
        logger.Info(L"Logon-screen warning banner activated.");
        return true;
    }
    logger.Warn(L"Failed to write logon-screen warning banner values.");
    return false;
}

bool LogonBanner::RestoreAt(HKEY root, const wchar_t* subKeyPath, const std::optional<OperationState>& state, ILogger& logger) {
    HKEY rawKey = nullptr;
    if (::RegOpenKeyExW(root, subKeyPath, 0,
                        KEY_WRITE | KEY_WOW64_64KEY, &rawKey) != ERROR_SUCCESS) {
        logger.Warn(L"Could not open Policies\\System key to clear logon banner.");
        return false;
    }
    UniqueRegKey key(rawKey);

    std::wstring cap = state.has_value() ? state->savedLegalNoticeCaption : L"";
    std::wstring txt = state.has_value() ? state->savedLegalNoticeText : L"";

    // Defensive check: never "restore" WinSidShift's own warning banner
    if (cap == kDefaultCaption || txt == kDefaultMessage) {
        cap.clear();
        txt.clear();
    }

    const bool ok1 = WritePolicySz(key.get(), L"legalnoticecaption", cap);
    const bool ok2 = WritePolicySz(key.get(), L"legalnoticetext", txt);
    if (ok1 && ok2) {
        logger.Info(L"Logon-screen warning banner cleared/restored.");
        return true;
    }
    return false;
}

} // namespace winsidshift
