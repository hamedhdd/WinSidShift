#include "engine/StateStore.hpp"
#include "core/WinHandle.hpp"

#include <cstdio>
#include <vector>

namespace winsidshift {

namespace {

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
    st.pendingArgs = ReadRegString(key.get(), L"PendingArgs");

    if (st.oldSid.empty() && st.newSid.empty() && st.status.empty()) {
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
    ok &= WriteRegString(key.get(), L"PendingArgs", state.pendingArgs);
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
