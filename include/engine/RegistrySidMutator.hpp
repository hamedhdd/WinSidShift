#pragma once

#include "core/Interfaces.hpp"

#include <windows.h>
#include <string>

namespace winsidshift {

// Walks target registry hives (SAM, SECURITY, SYSTEM, SOFTWARE, HKU\.DEFAULT, and user hives),
// rewriting:
// 1. Key Security Descriptors (Owner/Group/DACL/SACL)
// 2. Binary values containing the old machine SID (including SAM V / SECURITY PolAcDmS)
// 3. String values (REG_SZ, REG_EXPAND_SZ, REG_MULTI_SZ) containing the old SID string
// 4. Subkey names matching the old machine SID prefix (e.g., ProfileList\<SID>)
class RegistrySidMutator final : public ISystemMutator {
public:
    std::wstring Name() const override { return L"Registry & SAM/SECURITY SID Mutator"; }
    bool ShouldRun(const MutationContext& ctx) const override;
    ExitCode Execute(MutationContext& ctx) override;

    // Reusable entry point for unit testing on isolated subtrees (e.g., HKCU\Software\WinSidShift_Test).
    static void ProcessKeyTree(
        HKEY root,
        const std::wstring& subPath,
        MutationContext& ctx,
        bool isProtectedStateSubtreeCheck = true);

    // Restores WSearch's original start type from HKLM\SOFTWARE\WinSidShift\SavedWSearchStartType
    // if a previous run crashed while WSearch was temporarily disabled, then deletes the value.
    static void RestoreSearchServiceIfSaved(ILogger& logger);

private:
    static void ProcessKeyHandle(
        HKEY key,
        const std::wstring& displayPath,
        MutationContext& ctx);
};

} // namespace winsidshift
