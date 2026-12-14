#include "engine/MachineSidProvider.hpp"
#include "core/WinHandle.hpp"

#include <windows.h>
#include <ntsecapi.h>

namespace winsidshift {

std::optional<Sid> MachineSidProvider::GetCurrentMachineSid() {
    LSA_OBJECT_ATTRIBUTES attrs{};
    attrs.Length = sizeof(attrs);

    LSA_HANDLE rawPolicy = nullptr;
    NTSTATUS status = ::LsaOpenPolicy(nullptr, &attrs, POLICY_VIEW_LOCAL_INFORMATION, &rawPolicy);
    if (status != 0 || rawPolicy == nullptr) {
        return std::nullopt;
    }
    UniqueLsaHandle policy(rawPolicy);

    PVOID rawInfo = nullptr;
    status = ::LsaQueryInformationPolicy(policy.get(), PolicyAccountDomainInformation, &rawInfo);
    if (status != 0 || rawInfo == nullptr) {
        return std::nullopt;
    }
    UniqueLsaMemory mem(rawInfo);

    const auto* domInfo = static_cast<const POLICY_ACCOUNT_DOMAIN_INFO*>(rawInfo);
    if (domInfo->DomainSid == nullptr) {
        return std::nullopt;
    }
    return Sid::FromRaw(domInfo->DomainSid);
}

std::wstring MachineSidProvider::GetCurrentComputerName() {
    wchar_t buf[MAX_COMPUTERNAME_LENGTH + 1]{};
    DWORD len = MAX_COMPUTERNAME_LENGTH + 1;
    if (::GetComputerNameExW(ComputerNamePhysicalDnsHostname, buf, &len)) {
        return std::wstring(buf, len);
    }
    len = MAX_COMPUTERNAME_LENGTH + 1;
    if (::GetComputerNameW(buf, &len)) {
        return std::wstring(buf, len);
    }
    return {};
}

} // namespace winsidshift
