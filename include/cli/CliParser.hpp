#pragma once

#include "core/Config.hpp"
#include "core/ExitCode.hpp"

#include <string>
#include <vector>

namespace winsidshift {

struct CliParseResult {
    ExitCode exitCode = ExitCode::Ok;
    Config config;
    std::wstring errorMessage;
};

class CliParser {
public:
    static CliParseResult Parse(int argc, wchar_t* argv[]);
    static CliParseResult Parse(const std::vector<std::wstring>& args);

    // Validates Windows computer name rules (NetBIOS/DNS compatibility):
    // - 1..15 characters (or up to 63 for DNS, with first 15 not all digits)
    // - Must not start or end with '-'
    // - Only ASCII letters, digits, '-', and '_' (warning on '_')
    static bool ValidateComputerName(const std::wstring& name, std::wstring& errorOut, std::wstring& warningOut);

    // Expands '?' to random hex digit (CSPRNG) and '*' to primary adapter MAC hex.
    static std::wstring ExpandComputerNameTemplate(const std::wstring& pattern, const std::wstring& macHexOverride = L"");

    // Looks up key in a map file with one `map=compname` entry per line.
    static std::optional<std::wstring> LookupNameInMapFile(const std::wstring& mapFilePath, const std::wstring& lookupKey);

    static std::wstring GetHelpText();
};

} // namespace winsidshift
