#pragma once

#include "core/Interfaces.hpp"

#include <string>
#include <vector>

namespace winsidshift {

// Walks local NTFS drives (filtered by /D= or all local fixed drives) and rewrites
// Owner, Group, DACL, and SACL SIDs matching the old machine SID.
// Skips reparse points/junctions to avoid infinite directory cycles.
class NtfsAclMutator final : public ISystemMutator {
public:
    std::wstring Name() const override { return L"NTFS Security Descriptor Mutator"; }
    bool ShouldRun(const MutationContext& ctx) const override;
    ExitCode Execute(MutationContext& ctx) override;

    // Reusable entry point for safe unit testing on an isolated temporary directory.
    static void ProcessDirectoryTree(const std::wstring& rootPath, MutationContext& ctx);
    static void ProcessSinglePath(const std::wstring& fullPath, MutationContext& ctx);

private:
    static std::vector<std::wstring> EnumerateTargetDrives(const Config& config);
};

} // namespace winsidshift
