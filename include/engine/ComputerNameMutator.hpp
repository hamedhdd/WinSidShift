#pragma once

#include "core/Interfaces.hpp"

namespace winsidshift {

class ComputerNameMutator final : public ISystemMutator {
public:
    std::wstring Name() const override { return L"Computer Name & Description Mutator"; }
    bool ShouldRun(const MutationContext& ctx) const override;
    ExitCode Execute(MutationContext& ctx) override;
};

} // namespace winsidshift
