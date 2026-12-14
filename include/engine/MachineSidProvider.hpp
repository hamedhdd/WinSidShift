#pragma once

#include "core/Sid.hpp"

#include <optional>
#include <string>

namespace winsidshift {

class MachineSidProvider {
public:
    // Retrieves the local machine's Account Domain SID (S-1-5-21-a-b-c)
    // via LSA PolicyAccountDomainInformation.
    static std::optional<Sid> GetCurrentMachineSid();

    // Retrieves the current NetBIOS/DNS computer name.
    static std::wstring GetCurrentComputerName();
};

} // namespace winsidshift
