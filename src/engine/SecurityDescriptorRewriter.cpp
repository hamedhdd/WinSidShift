#include "engine/SecurityDescriptorRewriter.hpp"

#include <cstring>
#include <optional>

namespace winsidshift {

namespace {

// Extracts pointer to the SID inside a standard or object ACE and returns the offset
// from the start of the ACE header. Returns std::nullopt for unsupported ACE types.
std::optional<std::size_t> GetAceSidOffset(const ACE_HEADER* header) {
    if (header == nullptr) {
        return std::nullopt;
    }
    switch (header->AceType) {
        case ACCESS_ALLOWED_ACE_TYPE:
        case ACCESS_DENIED_ACE_TYPE:
        case SYSTEM_AUDIT_ACE_TYPE:
        case SYSTEM_ALARM_ACE_TYPE:
        case SYSTEM_MANDATORY_LABEL_ACE_TYPE:
            return offsetof(ACCESS_ALLOWED_ACE, SidStart);

        case ACCESS_ALLOWED_OBJECT_ACE_TYPE:
        case ACCESS_DENIED_OBJECT_ACE_TYPE:
        case SYSTEM_AUDIT_OBJECT_ACE_TYPE:
        case SYSTEM_ALARM_OBJECT_ACE_TYPE: {
            if (header->AceSize < offsetof(ACCESS_ALLOWED_OBJECT_ACE, ObjectType)) {
                return std::nullopt;
            }
            const auto* objAce = reinterpret_cast<const ACCESS_ALLOWED_OBJECT_ACE*>(header);
            std::size_t offset = offsetof(ACCESS_ALLOWED_OBJECT_ACE, ObjectType);
            if ((objAce->Flags & ACE_OBJECT_TYPE_PRESENT) != 0) {
                offset += sizeof(GUID);
            }
            if ((objAce->Flags & ACE_INHERITED_OBJECT_TYPE_PRESENT) != 0) {
                offset += sizeof(GUID);
            }
            return offset;
        }
        default:
            return std::nullopt;
    }
}

} // namespace

bool SecurityDescriptorRewriter::RewriteAcl(
    PACL inputAcl,
    const Sid& oldMachineSid,
    const Sid& newMachineSid,
    std::vector<std::uint8_t>& outAclBytes,
    bool& modifiedOut) {
    modifiedOut = false;
    outAclBytes.clear();

    if (inputAcl == nullptr || !::IsValidAcl(inputAcl)) {
        return true;
    }

    ACL_SIZE_INFORMATION aclInfo{};
    if (!::GetAclInformation(inputAcl, &aclInfo, sizeof(aclInfo), AclSizeInformation)) {
        return false;
    }

    // Allocate new ACL buffer with generous headroom for SID sizes (machine SIDs are same length,
    // so byte length is identical, +64 bytes safety margin).
    const DWORD newAclSize = aclInfo.AclBytesInUse + 64;
    outAclBytes.assign(newAclSize, 0);
    PACL newAcl = reinterpret_cast<PACL>(outAclBytes.data());
    if (!::InitializeAcl(newAcl, newAclSize, ACL_REVISION_DS)) {
        // Fallback to standard ACL_REVISION if DS not needed
        if (!::InitializeAcl(newAcl, newAclSize, ACL_REVISION)) {
            return false;
        }
    }

    for (DWORD i = 0; i < aclInfo.AceCount; ++i) {
        LPVOID rawAce = nullptr;
        if (!::GetAce(inputAcl, i, &rawAce) || rawAce == nullptr) {
            return false;
        }
        const auto* header = static_cast<const ACE_HEADER*>(rawAce);
        if (header->AceSize < sizeof(ACE_HEADER)) {
            return false;
        }

        std::vector<std::uint8_t> aceCopy(header->AceSize);
        std::memcpy(aceCopy.data(), header, header->AceSize);

        const auto sidOffsetOpt = GetAceSidOffset(header);
        if (sidOffsetOpt.has_value() && *sidOffsetOpt < header->AceSize) {
            const std::size_t sidOffset = *sidOffsetOpt;
            PSID aceSid = static_cast<PSID>(aceCopy.data() + sidOffset);
            if (::IsValidSid(aceSid)) {
                const DWORD sidLen = ::GetLengthSid(aceSid);
                if (sidOffset + sidLen <= aceCopy.size()) {
                    auto parsed = Sid::FromRaw(aceSid);
                    if (parsed.has_value() && parsed->HasDomainPrefix(oldMachineSid)) {
                        auto replaced = parsed->ReplaceDomainPrefix(oldMachineSid, newMachineSid);
                        if (replaced.has_value() && replaced->Bytes().size() == sidLen) {
                            std::memcpy(aceCopy.data() + sidOffset, replaced->Bytes().data(), sidLen);
                            modifiedOut = true;
                        }
                    }
                }
            }
        }

        if (!::AddAce(newAcl, ACL_REVISION_DS, MAXDWORD, aceCopy.data(),
                      static_cast<DWORD>(aceCopy.size()))) {
            if (!::AddAce(newAcl, ACL_REVISION, MAXDWORD, aceCopy.data(),
                          static_cast<DWORD>(aceCopy.size()))) {
                return false;
            }
        }
    }

    return true;
}

RewriteSdResult SecurityDescriptorRewriter::Rewrite(
    PSECURITY_DESCRIPTOR inputSd,
    const Sid& oldMachineSid,
    const Sid& newMachineSid) {
    RewriteSdResult result;

    if (inputSd == nullptr || !::IsValidSecurityDescriptor(inputSd)) {
        return result;
    }
    if (!oldMachineSid.IsMachineDomainSid() || !newMachineSid.IsMachineDomainSid()) {
        return result;
    }

    SECURITY_DESCRIPTOR_CONTROL control = 0;
    DWORD revision = 0;
    if (!::GetSecurityDescriptorControl(inputSd, &control, &revision)) {
        return result;
    }

    // Owner
    PSID ownerSid = nullptr;
    BOOL ownerDefaulted = FALSE;
    std::optional<Sid> newOwner;
    if (::GetSecurityDescriptorOwner(inputSd, &ownerSid, &ownerDefaulted) && ownerSid != nullptr) {
        auto parsed = Sid::FromRaw(ownerSid);
        if (parsed.has_value() && parsed->HasDomainPrefix(oldMachineSid)) {
            newOwner = parsed->ReplaceDomainPrefix(oldMachineSid, newMachineSid);
            if (newOwner.has_value()) {
                result.modified = true;
                result.changedInfo |= OWNER_SECURITY_INFORMATION;
            }
        }
    }

    // Primary Group
    PSID groupSid = nullptr;
    BOOL groupDefaulted = FALSE;
    std::optional<Sid> newGroup;
    if (::GetSecurityDescriptorGroup(inputSd, &groupSid, &groupDefaulted) && groupSid != nullptr) {
        auto parsed = Sid::FromRaw(groupSid);
        if (parsed.has_value() && parsed->HasDomainPrefix(oldMachineSid)) {
            newGroup = parsed->ReplaceDomainPrefix(oldMachineSid, newMachineSid);
            if (newGroup.has_value()) {
                result.modified = true;
                result.changedInfo |= GROUP_SECURITY_INFORMATION;
            }
        }
    }

    // DACL
    BOOL daclPresent = FALSE;
    BOOL daclDefaulted = FALSE;
    PACL dacl = nullptr;
    std::vector<std::uint8_t> newDaclBytes;
    bool daclModified = false;
    if (::GetSecurityDescriptorDacl(inputSd, &daclPresent, &dacl, &daclDefaulted) && daclPresent && dacl != nullptr) {
        if (!RewriteAcl(dacl, oldMachineSid, newMachineSid, newDaclBytes, daclModified)) {
            return result;
        }
        if (daclModified) {
            result.modified = true;
            result.changedInfo |= DACL_SECURITY_INFORMATION;
        }
    }

    // SACL
    BOOL saclPresent = FALSE;
    BOOL saclDefaulted = FALSE;
    PACL sacl = nullptr;
    std::vector<std::uint8_t> newSaclBytes;
    bool saclModified = false;
    if (::GetSecurityDescriptorSacl(inputSd, &saclPresent, &sacl, &saclDefaulted) && saclPresent && sacl != nullptr) {
        if (!RewriteAcl(sacl, oldMachineSid, newMachineSid, newSaclBytes, saclModified)) {
            return result;
        }
        if (saclModified) {
            result.modified = true;
            result.changedInfo |= SACL_SECURITY_INFORMATION;
        }
    }

    if (!result.modified) {
        result.ok = true;
        return result;
    }

    // Build absolute SD and convert to self-relative SD
    SECURITY_DESCRIPTOR absSd{};
    if (!::InitializeSecurityDescriptor(&absSd, SECURITY_DESCRIPTOR_REVISION)) {
        return result;
    }

    if (ownerSid != nullptr) {
        PSID finalOwner = newOwner.has_value() ? newOwner->Raw() : ownerSid;
        if (!::SetSecurityDescriptorOwner(&absSd, finalOwner, ownerDefaulted)) {
            return result;
        }
    }
    if (groupSid != nullptr) {
        PSID finalGroup = newGroup.has_value() ? newGroup->Raw() : groupSid;
        if (!::SetSecurityDescriptorGroup(&absSd, finalGroup, groupDefaulted)) {
            return result;
        }
    }
    if (daclPresent) {
        PACL finalDacl = daclModified ? reinterpret_cast<PACL>(newDaclBytes.data()) : dacl;
        if (!::SetSecurityDescriptorDacl(&absSd, TRUE, finalDacl, daclDefaulted)) {
            return result;
        }
    }
    if (saclPresent) {
        PACL finalSacl = saclModified ? reinterpret_cast<PACL>(newSaclBytes.data()) : sacl;
        if (!::SetSecurityDescriptorSacl(&absSd, TRUE, finalSacl, saclDefaulted)) {
            return result;
        }
    }

    // Preserve DACL/SACL protected flags
    const SECURITY_DESCRIPTOR_CONTROL mask =
        SE_DACL_PROTECTED | SE_SACL_PROTECTED | SE_DACL_AUTO_INHERITED | SE_SACL_AUTO_INHERITED;
    ::SetSecurityDescriptorControl(&absSd, mask, control & mask);

    DWORD selfRelSize = 0;
    ::MakeSelfRelativeSD(&absSd, nullptr, &selfRelSize);
    if (selfRelSize == 0) {
        return result;
    }
    result.selfRelativeSd.resize(selfRelSize);
    if (!::MakeSelfRelativeSD(&absSd, result.selfRelativeSd.data(), &selfRelSize)) {
        result.selfRelativeSd.clear();
        return result;
    }

    result.ok = true;
    return result;
}

} // namespace winsidshift
