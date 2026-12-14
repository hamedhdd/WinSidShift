#pragma once

#include "core/Interfaces.hpp"

#include <windows.h>
#include <string>

namespace winsidshift {

class RegistryStateStore final : public IStateStore {
public:
    explicit RegistryStateStore(
        HKEY rootKey = HKEY_LOCAL_MACHINE,
        std::wstring subKeyPath = L"SOFTWARE\\WinSidShift");

    std::optional<OperationState> Load() const override;
    bool Save(const OperationState& state) override;
    bool Clear() override;
    bool Exists() const override;

    static std::wstring CurrentUtcIso8601();

private:
    HKEY rootKey_;
    std::wstring subKeyPath_;
};

} // namespace winsidshift
