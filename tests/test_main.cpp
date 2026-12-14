#include "cli/CliParser.hpp"
#include "core/Logger.hpp"
#include "core/Sid.hpp"
#include "core/WinHandle.hpp"
#include "engine/MachineSidProvider.hpp"
#include "engine/RegistrySidMutator.hpp"
#include "engine/SecurityDescriptorRewriter.hpp"
#include "engine/StateStore.hpp"

#include <windows.h>
#include <sddl.h>
#include <cstring>
#include <fstream>
#include <iostream>
#include <string>
#include <vector>

namespace {

int g_failures = 0;

void Check(bool cond, const wchar_t* expr, int line) {
    if (!cond) {
        std::wcerr << L"[FAIL] Line " << line << L": " << expr << L"\n";
        ++g_failures;
    }
}

#define EXPECT_TRUE(x) Check((x), L#x, __LINE__)

void TestSidCore() {
    using namespace winsidshift;

    auto s1 = Sid::FromString(L"S-1-5-21-111111111-222222222-333333333");
    auto s2 = Sid::FromString(L"S-1-5-21-444444444-555555555-666666666");
    EXPECT_TRUE(s1.has_value() && s1->IsMachineDomainSid());
    EXPECT_TRUE(s2.has_value() && s2->IsMachineDomainSid());
    EXPECT_TRUE(s1->ToString() == L"S-1-5-21-111111111-222222222-333333333");

    auto systemSid = Sid::FromString(L"S-1-5-18");
    EXPECT_TRUE(systemSid.has_value() && !systemSid->IsMachineDomainSid());

    auto acctSid = Sid::FromString(L"S-1-5-21-111111111-222222222-333333333-503");
    EXPECT_TRUE(acctSid.has_value() && !acctSid->IsMachineDomainSid());
    EXPECT_TRUE(acctSid->HasDomainPrefix(*s1));
    EXPECT_TRUE(!acctSid->HasDomainPrefix(*s2));

    auto replacedAcct = acctSid->ReplaceDomainPrefix(*s1, *s2);
    EXPECT_TRUE(replacedAcct.has_value());
    EXPECT_TRUE(replacedAcct->ToString() == L"S-1-5-21-444444444-555555555-666666666-503");

    // CSPRNG machine SID generation
    auto rand1 = Sid::GenerateRandomMachineSid();
    auto rand2 = Sid::GenerateRandomMachineSid();
    EXPECT_TRUE(rand1.has_value() && rand1->IsMachineDomainSid());
    EXPECT_TRUE(rand2.has_value() && rand2->IsMachineDomainSid());
    EXPECT_TRUE(*rand1 != *rand2);

    // Binary replacement test (both 24-byte domain SID and 28-byte account SID inside blob)
    std::vector<std::uint8_t> blob = { 0xDE, 0xAD, 0xBE, 0xEF };
    blob.insert(blob.end(), s1->Bytes().begin(), s1->Bytes().end());
    blob.push_back(0xAA);
    blob.insert(blob.end(), acctSid->Bytes().begin(), acctSid->Bytes().end());

    const auto dryHits = Sid::ReplaceBinaryOccurrences(blob, *s1, *s2, true);
    EXPECT_TRUE(dryHits == 2);
    // Dry run must not alter bytes
    EXPECT_TRUE(std::memcmp(blob.data() + 4, s1->Bytes().data(), s1->Bytes().size()) == 0);

    const auto liveHits = Sid::ReplaceBinaryOccurrences(blob, *s1, *s2, false);
    EXPECT_TRUE(liveHits == 2);
    EXPECT_TRUE(std::memcmp(blob.data() + 4, s2->Bytes().data(), s2->Bytes().size()) == 0);
    EXPECT_TRUE(std::memcmp(blob.data() + 4 + 24 + 1, replacedAcct->Bytes().data(), replacedAcct->Bytes().size()) == 0);

    // String replacement boundary test
    std::wstring text = L"Profile=S-1-5-21-111111111-222222222-333333333-1001;Other=S-1-5-21-111111111-222222222-3333333339";
    const auto strHits = Sid::ReplaceStringOccurrences(text, *s1, *s2, false);
    EXPECT_TRUE(strHits == 1);
    EXPECT_TRUE(text == L"Profile=S-1-5-21-444444444-555555555-666666666-1001;Other=S-1-5-21-111111111-222222222-3333333339");
}

void TestCliParser() {
    using namespace winsidshift;

    // Valid arguments
    auto r1 = CliParser::Parse({ L"/COMPNAME=PC-TEST-??", L"/R", L"/F", L"/D=CD", L"/NMG", L"/DRYRUN" });
    EXPECT_TRUE(r1.exitCode == ExitCode::Ok);
    EXPECT_TRUE(r1.config.dryRun);
    EXPECT_TRUE(r1.config.forceNoPrompt);
    EXPECT_TRUE(r1.config.skipMachineGuid);
    EXPECT_TRUE(r1.config.drivesFilter == L"CD");
    EXPECT_TRUE(r1.config.computerName.has_value() && r1.config.computerName->size() == 10);

    // MAC expansion test
    EXPECT_TRUE(CliParser::ExpandComputerNameTemplate(L"PC-*", L"AABBCCDDEEFF") == L"PC-AABBCCDDEEFF");

    // Conflicts
    auto r2 = CliParser::Parse({ L"/REVERT", L"/REPEAT" });
    EXPECT_TRUE(r2.exitCode == ExitCode::InvalidArguments);

    auto r3 = CliParser::Parse({ L"/R", L"/S" });
    EXPECT_TRUE(r3.exitCode == ExitCode::InvalidArguments);

    // Invalid SID
    auto r4 = CliParser::Parse({ L"/SID=S-1-5-18" });
    EXPECT_TRUE(r4.exitCode == ExitCode::InvalidSid);

    // Computer name validation rules
    std::wstring err, warn;
    EXPECT_TRUE(!CliParser::ValidateComputerName(L"123456789012345", err, warn)); // First 15 all digits
    EXPECT_TRUE(!CliParser::ValidateComputerName(L"-BADNAME", err, warn));        // Leading '-'
    EXPECT_TRUE(!CliParser::ValidateComputerName(L"BADNAME-", err, warn));        // Trailing '-'
    EXPECT_TRUE(CliParser::ValidateComputerName(L"PC_01", err, warn) && !warn.empty()); // '_' warning

    // NothingToDo when /NS without /COMPNAME or /COMPDESCR
    auto r5 = CliParser::Parse({ L"/NS" });
    EXPECT_TRUE(r5.exitCode == ExitCode::NothingToDo);
}

void TestSecurityDescriptorRewriter() {
    using namespace winsidshift;

    auto oldSid = Sid::FromString(L"S-1-5-21-100000001-200000002-300000003");
    auto newSid = Sid::FromString(L"S-1-5-21-900000009-800000008-700000007");
    EXPECT_TRUE(oldSid.has_value() && newSid.has_value());

    const std::wstring sddl =
        L"O:S-1-5-21-100000001-200000002-300000003-500"
        L"G:S-1-5-21-100000001-200000002-300000003-513"
        L"D:(A;;GA;;;SY)(A;;GA;;;S-1-5-21-100000001-200000002-300000003-1001)";

    PSECURITY_DESCRIPTOR rawSd = nullptr;
    ULONG sdLen = 0;
    EXPECT_TRUE(::ConvertStringSecurityDescriptorToSecurityDescriptorW(
        sddl.c_str(), SDDL_REVISION_1, &rawSd, &sdLen) != FALSE);
    UniqueLocalMem<void> sdGuard(rawSd);

    auto rewritten = SecurityDescriptorRewriter::Rewrite(rawSd, *oldSid, *newSid);
    EXPECT_TRUE(rewritten.ok && rewritten.modified);
    EXPECT_TRUE((rewritten.changedInfo & OWNER_SECURITY_INFORMATION) != 0);
    EXPECT_TRUE((rewritten.changedInfo & GROUP_SECURITY_INFORMATION) != 0);
    EXPECT_TRUE((rewritten.changedInfo & DACL_SECURITY_INFORMATION) != 0);

    LPWSTR outSddl = nullptr;
    EXPECT_TRUE(::ConvertSecurityDescriptorToStringSecurityDescriptorW(
        rewritten.selfRelativeSd.data(),
        SDDL_REVISION_1,
        OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
        &outSddl,
        nullptr) != FALSE);
    UniqueLocalMem<wchar_t> sddlGuard(outSddl);
    const std::wstring resultSddl(outSddl);

    EXPECT_TRUE(resultSddl.find(L"S-1-5-21-900000009-800000008-700000007-500") != std::wstring::npos);
    EXPECT_TRUE(resultSddl.find(L"S-1-5-21-900000009-800000008-700000007-513") != std::wstring::npos);
    EXPECT_TRUE(resultSddl.find(L"S-1-5-21-900000009-800000008-700000007-1001") != std::wstring::npos);
    EXPECT_TRUE(resultSddl.find(L";SY)") != std::wstring::npos);
    EXPECT_TRUE(resultSddl.find(L"100000001") == std::wstring::npos);
}

void TestIsolatedRegistryMutator() {
    using namespace winsidshift;

    const std::wstring testRoot = L"Software\\WinSidShift_UnitTest_Temp";
    ::RegDeleteTreeW(HKEY_CURRENT_USER, testRoot.c_str());

    auto oldSid = Sid::FromString(L"S-1-5-21-123456789-234567890-345678901");
    auto newSid = Sid::FromString(L"S-1-5-21-987654321-876543210-765432109");
    EXPECT_TRUE(oldSid.has_value() && newSid.has_value());

    // Create test key + SID-named subkey + string & binary values
    HKEY rawRoot = nullptr;
    EXPECT_TRUE(::RegCreateKeyExW(HKEY_CURRENT_USER, testRoot.c_str(), 0, nullptr, 0,
                                  KEY_ALL_ACCESS, nullptr, &rawRoot, nullptr) == ERROR_SUCCESS);
    UniqueRegKey rootGuard(rawRoot);

    const std::wstring strVal = L"User=" + oldSid->ToString() + L"-1005";
    EXPECT_TRUE(::RegSetValueExW(rootGuard.get(), L"TestStr", 0, REG_SZ,
                                 reinterpret_cast<const BYTE*>(strVal.c_str()),
                                 static_cast<DWORD>((strVal.size() + 1) * sizeof(wchar_t))) == ERROR_SUCCESS);
    EXPECT_TRUE(::RegSetValueExW(rootGuard.get(), L"TestBin", 0, REG_BINARY,
                                 oldSid->Bytes().data(),
                                 static_cast<DWORD>(oldSid->Bytes().size())) == ERROR_SUCCESS);

    const std::wstring oldChild = oldSid->ToString() + L"-1005";
    HKEY rawChild = nullptr;
    EXPECT_TRUE(::RegCreateKeyExW(rootGuard.get(), oldChild.c_str(), 0, nullptr, 0,
                                  KEY_ALL_ACCESS, nullptr, &rawChild, nullptr) == ERROR_SUCCESS);
    ::RegCloseKey(rawChild);
    rootGuard.reset();

    ConsoleFileLogger logger(L"", false);

    // 1. Dry-run pass
    Config dryCfg;
    dryCfg.dryRun = true;
    MutationContext dryCtx{ dryCfg, *oldSid, *newSid, logger, {} };
    RegistrySidMutator::ProcessKeyTree(HKEY_CURRENT_USER, testRoot, dryCtx);
    EXPECT_TRUE(dryCtx.stats.registryValuesUpdated == 2);
    EXPECT_TRUE(dryCtx.stats.registryKeysRenamed == 1);

    // 2. Live pass on isolated HKCU test key
    Config liveCfg;
    liveCfg.dryRun = false;
    MutationContext liveCtx{ liveCfg, *oldSid, *newSid, logger, {} };
    RegistrySidMutator::ProcessKeyTree(HKEY_CURRENT_USER, testRoot, liveCtx);
    EXPECT_TRUE(liveCtx.stats.registryValuesUpdated == 2);
    EXPECT_TRUE(liveCtx.stats.registryKeysRenamed == 1);

    // Verify renamed subkey exists
    HKEY verifyChild = nullptr;
    const std::wstring expectedChild = testRoot + L"\\" + newSid->ToString() + L"-1005";
    EXPECT_TRUE(::RegOpenKeyExW(HKEY_CURRENT_USER, expectedChild.c_str(), 0, KEY_READ, &verifyChild) == ERROR_SUCCESS);
    if (verifyChild != nullptr) {
        ::RegCloseKey(verifyChild);
    }

    // Cleanup isolated test subtree
    ::RegDeleteTreeW(HKEY_CURRENT_USER, testRoot.c_str());
}

void TestMachineSidReadOnly() {
    using namespace winsidshift;
    auto current = MachineSidProvider::GetCurrentMachineSid();
    EXPECT_TRUE(current.has_value() && current->IsMachineDomainSid());
    std::wcout << L"[INFO] Host Machine SID (read-only check): " << current->ToString() << L"\n";
}

} // namespace

int wmain() {
    TestSidCore();
    TestCliParser();
    TestSecurityDescriptorRewriter();
    TestIsolatedRegistryMutator();
    TestMachineSidReadOnly();

    if (g_failures == 0) {
        std::wcout << L"\nALL TESTS PASSED.\n";
        return 0;
    }
    std::wcerr << L"\nTESTS FAILED: " << g_failures << L" failure(s).\n";
    return 1;
}
