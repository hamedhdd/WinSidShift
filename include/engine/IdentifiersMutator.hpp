#pragma once

#include "core/Interfaces.hpp"

namespace winsidshift {

// Resets secondary Windows machine identifiers respecting SIDCHG skip switches:
// - MachineGuid (/NMG)
// - SQM MachineId (/NMID)
// - WSUS SusClientId & SusClientIdValidation (/NW)
// - DHCPv6 DUID (/NDUID)
// - MSDTC CID (/NCID)
// - IdentityCRL Device ID (/NDI)
// - Global Device ID (/GDID / /NGDID)
class IdentifiersMutator final : public ISystemMutator {
public:
    std::wstring Name() const override { return L"Machine Identifiers Mutator"; }
    bool ShouldRun(const MutationContext& ctx) const override;
    ExitCode Execute(MutationContext& ctx) override;

    static std::wstring GenerateGuidString(bool withBraces);
};

} // namespace winsidshift
