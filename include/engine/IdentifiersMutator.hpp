#pragma once

#include "core/Interfaces.hpp"

namespace winsidshift {

// Resets secondary Windows machine identifiers respecting SIDCHG skip switches:
// - MachineGuid (/NMG)
// - SQM MachineId (/NMID)
// - WSUS SusClientId & SusClientIdValidation (/NW)
// - DHCPv6 DUID (/NDUID)
// - MSDTC CID via one-time boot-triggered SYSTEM task calling /MSDTCRESET (/NCID)
// - IdentityCRL Device ID (/NDI)
// - Global Device ID (/GDID / /NGDID)
class IdentifiersMutator final : public ISystemMutator {
public:
    std::wstring Name() const override { return L"Machine Identifiers Mutator"; }
    bool ShouldRun(const MutationContext& ctx) const override;
    ExitCode Execute(MutationContext& ctx) override;

    static std::wstring GenerateGuidString(bool withBraces);

    // Invoked by the boot-triggered SYSTEM task (`sidshift64.exe /MSDTCRESET`).
    // Runs msdtc -uninstall and msdtc -install, checks exit codes, logs results,
    // and deletes \WinSidShift_ResetMSDTC ONLY if msdtc -install succeeds.
    static ExitCode ExecuteMsdtcBootReset(ILogger& logger);
};

} // namespace winsidshift
