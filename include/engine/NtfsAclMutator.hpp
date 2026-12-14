#pragma once

#include "core/Interfaces.hpp"

#include <windows.h>
#include <string>
#include <vector>

namespace winsidshift {

// Walks local NTFS drives (filtered by /D= or all local fixed drives) and rewrites
// Owner, Group, DACL, and SACL SIDs matching the old machine SID using non-propagating
// GetKernelObjectSecurity / SetKernelObjectSecurity.
// Skips only name-surrogate reparse points (junctions, symlinks, mount points) while
// descending into cloud-file folders (OneDrive) and deduplicated directories.
class NtfsAclMutator final : public ISystemMutator {
public:
    std::wstring Name() const override { return L"NTFS Security Descriptor Mutator"; }
    bool ShouldRun(const MutationContext& ctx) const override;
    ExitCode Execute(MutationContext& ctx) override;

    // Reusable entry points for safe unit testing on isolated directories.
    static void ProcessDirectoryTree(const std::wstring& rootPath, MutationContext& ctx);
    static void ProcessSinglePath(const std::wstring& fullPath, MutationContext& ctx);

    // Pure helpers (unit-testable)
    static bool ShouldSkipReparseDirectory(DWORD fileAttributes, DWORD reparseTag) noexcept;
    static bool IsKnownLockedSystemFile(const std::wstring& fullPath);
    static bool IsDefenderProtectedPath(const std::wstring& fullPath);

private:
    static std::vector<std::wstring> EnumerateTargetDrives(const Config& config);
};

} // namespace winsidshift
