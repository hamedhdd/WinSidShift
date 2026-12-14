#include "engine/StateStore.hpp"
#include "core/WinHandle.hpp"

#include <cstdio>
#include <vector>

namespace winsidshift {

namespace {

constexpr DWORD kFlagNoSidChange         = 1u << 0;
constexpr DWORD kFlagRemoveTracesAfter   = 1u << 1;
constexpr DWORD kFlagForceUnsupported    = 1u << 2;
constexpr DWORD kFlagSkipMachineGuid     = 1u << 3;
constexpr DWORD kFlagSkipMachineId       = 1u << 4;
constexpr DWORD kFlagSkipWsusId          = 1u << 5;
constexpr DWORD kFlagSkipDhcpv6Duid      = 1u << 6;
constexpr DWORD kFlagSkipMsdtcCid        = 1u << 7;
constexpr DWORD kFlagSkipDeviceId        = 1u << 8;
constexpr DWORD kFlagForceGlobalDeviceId = 1u << 9;
constexpr DWORD kFlagSkipGlobalDeviceId  = 1u << 10;
constexpr DWORD kFlagHasComputerName     = 1u << 11;
constexpr DWORD kFlagHasComputerDescr    = 1u << 12;
constexpr DWORD kFlagHasPendingConfig    = 1u << 13;
constexpr DWORD kFlagSkipSearchReset     = 1u << 14;
constexpr DWORD kFlagNoPostProcessing    = 1u << 15;
constexpr DWORD kFlagResetAllApps        = 1u << 16;

std::wstring ReadRegString(HKEY key, const wchar_t* valueName) {
    DWORD type = 0;
    DWORD byteSize = 0;
    if (::RegQueryValueExW(key, valueName, nullptr, &type, nullptr, &byteSize) != ERROR_SUCCESS) {
        return {};
    }
    if ((type != REG_SZ && type != REG_EXPAND_SZ) || byteSize < sizeof(wchar_t)) {
        return {};
    }
    std::vector<wchar_t> buf((byteSize / sizeof(wchar_t)) + 1, L'\0');
    DWORD readSize = byteSize;
    if (::RegQueryValueExW(key, valueName, nullptr, &type,
                           reinterpret_cast<LPBYTE>(buf.data()), &readSize) != ERROR_SUCCESS) {
        return {};
    }
    return std::wstring(buf.data());
}

bool ReadRegDword(HKEY key, const wchar_t* valueName, DWORD& outVal) {
    DWORD type = 0;
    DWORD size = sizeof(DWORD);
    if (::RegQueryValueExW(key, valueName, nullptr, &type,
                           reinterpret_cast<LPBYTE>(&outVal), &size) != ERROR_SUCCESS) {
        return false;
    }
    return type == REG_DWORD;
}

bool WriteRegString(HKEY key, const wchar_t* valueName, const std::wstring& value) {
    const DWORD byteSize = static_cast<DWORD>((value.size() + 1) * sizeof(wchar_t));
    return ::RegSetValueExW(
        key,
        valueName,
        0,
        REG_SZ,
        reinterpret_cast<const BYTE*>(value.c_str()),
        byteSize) == ERROR_SUCCESS;
}

bool WriteRegDword(HKEY key, const wchar_t* valueName, DWORD value) {
    return ::RegSetValueExW(
        key,
        valueName,
        0,
        REG_DWORD,
        reinterpret_cast<const BYTE*>(&value),
        sizeof(DWORD)) == ERROR_SUCCESS;
}

} // namespace

RegistryStateStore::RegistryStateStore(HKEY rootKey, std::wstring subKeyPath)
    : rootKey_(rootKey), subKeyPath_(std::move(subKeyPath)) {}

std::optional<OperationState> RegistryStateStore::Load() const {
    HKEY rawKey = nullptr;
    if (::RegOpenKeyExW(rootKey_, subKeyPath_.c_str(), 0, KEY_READ | KEY_WOW64_64KEY, &rawKey) != ERROR_SUCCESS) {
        return std::nullopt;
    }
    UniqueRegKey key(rawKey);

    OperationState st;
    st.oldSid = ReadRegString(key.get(), L"OldSid");
    st.newSid = ReadRegString(key.get(), L"NewSid");
    st.status = ReadRegString(key.get(), L"Status");
    st.oldComputerName = ReadRegString(key.get(), L"OldComputerName");
    st.newComputerName = ReadRegString(key.get(), L"NewComputerName");
    st.startedUtc = ReadRegString(key.get(), L"StartedUtc");
    st.completedUtc = ReadRegString(key.get(), L"CompletedUtc");
    st.savedLegalNoticeCaption = ReadRegString(key.get(), L"SavedLegalNoticeCaption");
    st.savedLegalNoticeText = ReadRegString(key.get(), L"SavedLegalNoticeText");
    st.savedMachineGuid = ReadRegString(key.get(), L"SavedMachineGuid");
    st.savedMachineId = ReadRegString(key.get(), L"SavedMachineId");

    DWORD flags = 0;
    if (ReadRegDword(key.get(), L"CfgFlags", flags) && (flags & kFlagHasPendingConfig) != 0) {
        st.hasPendingConfig = true;
        Config& cfg = st.pendingConfig;

        DWORD modeVal = 0;
        if (ReadRegDword(key.get(), L"CfgActionMode", modeVal) &&
            modeVal <= static_cast<DWORD>(ActionMode::ShowHelp)) {
            cfg.mode = static_cast<ActionMode>(modeVal);
        }
        DWORD finishVal = 0;
        if (ReadRegDword(key.get(), L"CfgFinishAction", finishVal) &&
            finishVal <= static_cast<DWORD>(FinishAction::None)) {
            cfg.finishAction = static_cast<FinishAction>(finishVal);
        }

        cfg.noSidChange         = (flags & kFlagNoSidChange) != 0;
        cfg.removeTracesAfter   = (flags & kFlagRemoveTracesAfter) != 0;
        cfg.forceUnsupported    = (flags & kFlagForceUnsupported) != 0;
        cfg.skipMachineGuid     = (flags & kFlagSkipMachineGuid) != 0;
        cfg.skipMachineId       = (flags & kFlagSkipMachineId) != 0;
        cfg.skipWsusId          = (flags & kFlagSkipWsusId) != 0;
        cfg.skipDhcpv6Duid      = (flags & kFlagSkipDhcpv6Duid) != 0;
        cfg.skipMsdtcCid        = (flags & kFlagSkipMsdtcCid) != 0;
        cfg.skipDeviceId        = (flags & kFlagSkipDeviceId) != 0;
        cfg.forceGlobalDeviceId = (flags & kFlagForceGlobalDeviceId) != 0;
        cfg.skipGlobalDeviceId  = (flags & kFlagSkipGlobalDeviceId) != 0;
        cfg.skipSearchReset     = (flags & kFlagSkipSearchReset) != 0;
        cfg.noPostProcessing    = (flags & kFlagNoPostProcessing) != 0;
        cfg.resetAllApps        = (flags & kFlagResetAllApps) != 0;

        if ((flags & kFlagHasComputerName) != 0) {
            cfg.computerName = ReadRegString(key.get(), L"CfgComputerName");
        }
        if ((flags & kFlagHasComputerDescr) != 0) {
            cfg.computerDescr = ReadRegString(key.get(), L"CfgComputerDescr");
        }
        cfg.resetAppsFilter = ReadRegString(key.get(), L"CfgResetAppsFilter");
        cfg.drivesFilter = ReadRegString(key.get(), L"CfgDrivesFilter");
        cfg.logFilePath = ReadRegString(key.get(), L"CfgLogFilePath");
    }

    if (st.oldSid.empty() && st.newSid.empty() && st.status.empty() && !st.hasPendingConfig) {
        return std::nullopt;
    }
    return st;
}

bool RegistryStateStore::Save(const OperationState& state) {
    HKEY rawKey = nullptr;
    if (::RegCreateKeyExW(rootKey_, subKeyPath_.c_str(), 0, nullptr, REG_OPTION_NON_VOLATILE,
                          KEY_WRITE | KEY_WOW64_64KEY, nullptr, &rawKey, nullptr) != ERROR_SUCCESS) {
        return false;
    }
    UniqueRegKey key(rawKey);

    bool ok = true;
    ok &= WriteRegString(key.get(), L"OldSid", state.oldSid);
    ok &= WriteRegString(key.get(), L"NewSid", state.newSid);
    ok &= WriteRegString(key.get(), L"Status", state.status);
    ok &= WriteRegString(key.get(), L"OldComputerName", state.oldComputerName);
    ok &= WriteRegString(key.get(), L"NewComputerName", state.newComputerName);
    ok &= WriteRegString(key.get(), L"StartedUtc", state.startedUtc);
    ok &= WriteRegString(key.get(), L"CompletedUtc", state.completedUtc);
    ok &= WriteRegString(key.get(), L"SavedLegalNoticeCaption", state.savedLegalNoticeCaption);
    ok &= WriteRegString(key.get(), L"SavedLegalNoticeText", state.savedLegalNoticeText);
    ok &= WriteRegString(key.get(), L"SavedMachineGuid", state.savedMachineGuid);
    ok &= WriteRegString(key.get(), L"SavedMachineId", state.savedMachineId);

    DWORD flags = 0;
    if (state.hasPendingConfig) {
        const Config& cfg = state.pendingConfig;
        flags |= kFlagHasPendingConfig;
        if (cfg.noSidChange)         flags |= kFlagNoSidChange;
        if (cfg.removeTracesAfter)   flags |= kFlagRemoveTracesAfter;
        if (cfg.forceUnsupported)    flags |= kFlagForceUnsupported;
        if (cfg.skipMachineGuid)     flags |= kFlagSkipMachineGuid;
        if (cfg.skipMachineId)       flags |= kFlagSkipMachineId;
        if (cfg.skipWsusId)          flags |= kFlagSkipWsusId;
        if (cfg.skipDhcpv6Duid)      flags |= kFlagSkipDhcpv6Duid;
        if (cfg.skipMsdtcCid)        flags |= kFlagSkipMsdtcCid;
        if (cfg.skipDeviceId)        flags |= kFlagSkipDeviceId;
        if (cfg.forceGlobalDeviceId) flags |= kFlagForceGlobalDeviceId;
        if (cfg.skipGlobalDeviceId)  flags |= kFlagSkipGlobalDeviceId;
        if (cfg.skipSearchReset)     flags |= kFlagSkipSearchReset;
        if (cfg.noPostProcessing)    flags |= kFlagNoPostProcessing;
        if (cfg.resetAllApps)        flags |= kFlagResetAllApps;
        if (cfg.computerName.has_value())  flags |= kFlagHasComputerName;
        if (cfg.computerDescr.has_value()) flags |= kFlagHasComputerDescr;

        ok &= WriteRegDword(key.get(), L"CfgActionMode", static_cast<DWORD>(cfg.mode));
        ok &= WriteRegDword(key.get(), L"CfgFinishAction", static_cast<DWORD>(cfg.finishAction));
        ok &= WriteRegString(key.get(), L"CfgComputerName", cfg.computerName.value_or(L""));
        ok &= WriteRegString(key.get(), L"CfgComputerDescr", cfg.computerDescr.value_or(L""));
        ok &= WriteRegString(key.get(), L"CfgResetAppsFilter", cfg.resetAppsFilter);
        ok &= WriteRegString(key.get(), L"CfgDrivesFilter", cfg.drivesFilter);
        ok &= WriteRegString(key.get(), L"CfgLogFilePath", cfg.logFilePath);
    }
    ok &= WriteRegDword(key.get(), L"CfgFlags", flags);
    return ok;
}

bool RegistryStateStore::Clear() {
    const LONG status = ::RegDeleteTreeW(rootKey_, subKeyPath_.c_str());
    return status == ERROR_SUCCESS || status == ERROR_FILE_NOT_FOUND;
}

bool RegistryStateStore::Exists() const {
    HKEY rawKey = nullptr;
    if (::RegOpenKeyExW(rootKey_, subKeyPath_.c_str(), 0, KEY_READ | KEY_WOW64_64KEY, &rawKey) == ERROR_SUCCESS) {
        ::RegCloseKey(rawKey);
        return true;
    }
    return false;
}

std::wstring RegistryStateStore::CurrentUtcIso8601() {
    SYSTEMTIME st{};
    ::GetSystemTime(&st);
    wchar_t buf[32]{};
    std::swprintf(buf, sizeof(buf) / sizeof(buf[0]),
                  L"%04u-%02u-%02uT%02u:%02u:%02uZ",
                  st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);
    return std::wstring(buf);
}

} // namespace winsidshift
