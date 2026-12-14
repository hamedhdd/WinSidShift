#pragma once

#include "core/Sid.hpp"

#include <windows.h>
#include <cstdint>
#include <vector>

namespace winsidshift {

struct RewriteSdResult {
    bool modified = false;
    bool ok = false;
    std::vector<std::uint8_t> selfRelativeSd;
    SECURITY_INFORMATION changedInfo = 0;
};

// Pure, memory-safe Win32 Security Descriptor rewriter.
// Replaces any SID (Owner, Group, DACL ACEs, SACL ACEs) whose domain prefix
// matches oldMachineSid with newMachineSid while preserving RIDs and ACE flags.
class SecurityDescriptorRewriter {
public:
    static RewriteSdResult Rewrite(
        PSECURITY_DESCRIPTOR inputSd,
        const Sid& oldMachineSid,
        const Sid& newMachineSid);

private:
    static bool RewriteAcl(
        PACL inputAcl,
        const Sid& oldMachineSid,
        const Sid& newMachineSid,
        std::vector<std::uint8_t>& outAclBytes,
        bool& modifiedOut);
};

} // namespace winsidshift
