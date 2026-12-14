#include "cli/CliParser.hpp"
#include "core/Logger.hpp"
#include "core/Sid.hpp"
#include "core/WinHandle.hpp"
#include "engine/IdentifiersMutator.hpp"
#include "engine/NtfsAclMutator.hpp"
#include "engine/Orchestrator.hpp"
#include "engine/PostLogonAppsMutator.hpp"
#include "engine/RegistrySidMutator.hpp"
#include "engine/SecurityDescriptorRewriter.hpp"
#include "engine/StateStore.hpp"
#include "preflight/PreFlightChecks.hpp"
#include "service/LogonBanner.hpp"

#include <windows.h>
#include <aclapi.h>
#include <rpc.h>
#include <sddl.h>
#include <cstring>
#include <filesystem>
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

class MockServiceHost final : public winsidshift::IServiceHost {
public:
    bool IsRunningAsSystem() const override { return true; }
    bool EnableWorkerPrivileges(std::vector<std::wstring>& missingPrivs) const override {
        if (!allowWorkerPrivileges) {
            missingPrivs = simulatedMissingPrivs;
            return false;
        }
        missingPrivs.clear();
        return true;
    }
    winsidshift::ExitCode InstallAndLaunchWorker(
        const std::wstring& exePath,
        const std::wstring& workerArgs,
        winsidshift::ILogger& /*logger*/) override {
        launchedExe = exePath;
        launchedArgs = workerArgs;
        installCalled = true;
        return winsidshift::ExitCode::Ok;
    }
    bool UninstallService(winsidshift::ILogger& /*logger*/) override {
        uninstallCalled = true;
        return true;
    }
    void LogoffInteractiveUsers(winsidshift::ILogger& /*logger*/) override {
        logoffCalled = true;
    }
    bool TriggerPowerAction(winsidshift::FinishAction action, winsidshift::ILogger& /*logger*/) override {
        powerAction = action;
        powerCalled = true;
        return true;
    }

    bool allowWorkerPrivileges = true;
    std::vector<std::wstring> simulatedMissingPrivs;
    bool installCalled = false;
    bool uninstallCalled = false;
    bool logoffCalled = false;
    bool powerCalled = false;
    winsidshift::FinishAction powerAction = winsidshift::FinishAction::None;
    std::wstring launchedExe;
    std::wstring launchedArgs;
};

class MockLogonBanner final : public winsidshift::ILogonBanner {
public:
    bool Activate(winsidshift::OperationState& /*state*/, winsidshift::ILogger& /*logger*/) override {
        ++activateCalls;
        return true;
    }
    bool Restore(const std::optional<winsidshift::OperationState>& /*state*/, winsidshift::ILogger& /*logger*/) override {
        ++restoreCalls;
        return true;
    }

    int activateCalls = 0;
    int restoreCalls = 0;
};

class SpyMutator final : public winsidshift::ISystemMutator {
public:
    explicit SpyMutator(std::uint64_t injectErrors = 0) : injectErrors_(injectErrors) {}

    std::wstring Name() const override { return L"SpyMutator"; }
    bool ShouldRun(const winsidshift::MutationContext& /*ctx*/) const override { return true; }
    winsidshift::ExitCode Execute(winsidshift::MutationContext& ctx) override {
        ran = true;
        capturedConfig = ctx.config;
        capturedOldSid = ctx.oldMachineSid.ToString();
        capturedNewSid = ctx.newMachineSid.ToString();
        capturedRestoreGuid = ctx.restoreMachineGuid;
        capturedRestoreId = ctx.restoreMachineId;
        ctx.stats.errorsEncountered += injectErrors_;
        return winsidshift::ExitCode::Ok;
    }

    bool ran = false;
    winsidshift::Config capturedConfig;
    std::wstring capturedOldSid;
    std::wstring capturedNewSid;
    std::optional<std::wstring> capturedRestoreGuid;
    std::optional<std::wstring> capturedRestoreId;

private:
    std::uint64_t injectErrors_ = 0;
};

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

    auto rand1 = Sid::GenerateRandomMachineSid();
    auto rand2 = Sid::GenerateRandomMachineSid();
    EXPECT_TRUE(rand1.has_value() && rand1->IsMachineDomainSid());
    EXPECT_TRUE(rand2.has_value() && rand2->IsMachineDomainSid());
    EXPECT_TRUE(*rand1 != *rand2);

    std::vector<std::uint8_t> blob = { 0xDE, 0xAD, 0xBE, 0xEF };
    blob.insert(blob.end(), s1->Bytes().begin(), s1->Bytes().end());
    blob.push_back(0xAA);
    blob.insert(blob.end(), acctSid->Bytes().begin(), acctSid->Bytes().end());

    const auto dryHits = Sid::ReplaceBinaryOccurrences(blob, *s1, *s2, true);
    EXPECT_TRUE(dryHits == 2);
    EXPECT_TRUE(std::memcmp(blob.data() + 4, s1->Bytes().data(), s1->Bytes().size()) == 0);

    const auto liveHits = Sid::ReplaceBinaryOccurrences(blob, *s1, *s2, false);
    EXPECT_TRUE(liveHits == 2);
    EXPECT_TRUE(std::memcmp(blob.data() + 4, s2->Bytes().data(), s2->Bytes().size()) == 0);
    EXPECT_TRUE(std::memcmp(blob.data() + 4 + 24 + 1, replacedAcct->Bytes().data(), replacedAcct->Bytes().size()) == 0);

    std::wstring text = L"Profile=S-1-5-21-111111111-222222222-333333333-1001;Other=S-1-5-21-111111111-222222222-3333333339";
    const auto strHits = Sid::ReplaceStringOccurrences(text, *s1, *s2, false);
    EXPECT_TRUE(strHits == 1);
    EXPECT_TRUE(text == L"Profile=S-1-5-21-444444444-555555555-666666666-1001;Other=S-1-5-21-111111111-222222222-3333333339");
}

void TestCliParser() {
    using namespace winsidshift;

    auto r1 = CliParser::Parse({ L"/COMPNAME=PC-TEST-??", L"/COMPDESCR=Lab PC 01", L"/LOG=relative.log", L"/R", L"/F", L"/D=CD", L"/NMG", L"/DRYRUN" });
    EXPECT_TRUE(r1.exitCode == ExitCode::Ok);
    EXPECT_TRUE(r1.config.dryRun);
    EXPECT_TRUE(r1.config.forceNoPrompt);
    EXPECT_TRUE(r1.config.skipMachineGuid);
    EXPECT_TRUE(r1.config.drivesFilter == L"CD");
    EXPECT_TRUE(r1.config.computerDescr.has_value() && *r1.config.computerDescr == L"Lab PC 01");
    EXPECT_TRUE(r1.config.computerName.has_value() && r1.config.computerName->size() == 10);
    // Relative /LOG= must be canonicalized to an absolute path
    EXPECT_TRUE(LogPathSecurity::IsAbsoluteLocalPath(r1.config.logFilePath));

    EXPECT_TRUE(CliParser::ExpandComputerNameTemplate(L"PC-*", L"AABBCCDDEEFF") == L"PC-AABBCCDDEEFF");

    EXPECT_TRUE(CliParser::Parse({ L"/REVERT", L"/REPEAT" }).exitCode == ExitCode::InvalidArguments);
    EXPECT_TRUE(CliParser::Parse({ L"/R", L"/S" }).exitCode == ExitCode::InvalidArguments);
    EXPECT_TRUE(CliParser::Parse({ L"/SID=S-1-5-18" }).exitCode == ExitCode::InvalidSid);
    EXPECT_TRUE(CliParser::Parse({ L"/LOG=" }).exitCode == ExitCode::InvalidArguments);
    auto rMsdtc = CliParser::Parse({ L"/MSDTCRESET" });
    EXPECT_TRUE(rMsdtc.exitCode == ExitCode::Ok && rMsdtc.config.mode == ActionMode::MsdtcReset);

    auto rApps = CliParser::Parse({ L"/NRS", L"/NPP", L"/RESETALLAPPS", L"/RESETAPPS=*SecHealth*;-*Xbox*" });
    EXPECT_TRUE(rApps.exitCode == ExitCode::Ok);
    EXPECT_TRUE(rApps.config.skipSearchReset);
    EXPECT_TRUE(rApps.config.noPostProcessing);
    EXPECT_TRUE(rApps.config.resetAllApps);
    EXPECT_TRUE(rApps.config.resetAppsFilter == L"*SecHealth*;-*Xbox*");

    EXPECT_TRUE(CliParser::Parse({ L"/RESETAPPSFILE=C:\\NonExistent_WinSidShift_Apps.txt" }).exitCode ==
                ExitCode::InvalidResetAppsFile);

    std::wstring err, warn;
    EXPECT_TRUE(!CliParser::ValidateComputerName(L"123456789012345", err, warn));
    EXPECT_TRUE(!CliParser::ValidateComputerName(L"-BADNAME", err, warn));
    EXPECT_TRUE(!CliParser::ValidateComputerName(L"BADNAME-", err, warn));
    EXPECT_TRUE(CliParser::ValidateComputerName(L"PC_01", err, warn) && !warn.empty());
    EXPECT_TRUE(CliParser::Parse({ L"/NS" }).exitCode == ExitCode::NothingToDo);
}

void TestSecurityDescriptorAndObjectAceRewriter() {
    using namespace winsidshift;

    auto oldSid = Sid::FromString(L"S-1-5-21-100000001-200000002-300000003");
    auto newSid = Sid::FromString(L"S-1-5-21-900000009-800000008-700000007");
    EXPECT_TRUE(oldSid.has_value() && newSid.has_value());

    const std::wstring sddl =
        L"O:S-1-5-21-100000001-200000002-300000003-500"
        L"G:S-1-5-21-100000001-200000002-300000003-513"
        L"D:(A;;GA;;;SY)"
        L"(A;;GA;;;S-1-5-21-100000001-200000002-300000003-1001)"
        L"(OA;;RPWP;bf967a86-0de6-11d0-a285-00aa003049e2;;S-1-5-21-100000001-200000002-300000003-1002)";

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
    EXPECT_TRUE(resultSddl.find(L"S-1-5-21-900000009-800000008-700000007-1002") != std::wstring::npos);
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
    const std::wstring newChild = newSid->ToString() + L"-1005";

    // Case 1: Clearly stale ProfileList collision (colliding target is C:\Users\TEMP) -> cleaned up with 0 errors
    HKEY rawProfList = nullptr;
    EXPECT_TRUE(::RegCreateKeyExW(rootGuard.get(), L"ProfileList", 0, nullptr, 0,
                                  KEY_ALL_ACCESS, nullptr, &rawProfList, nullptr) == ERROR_SUCCESS);
    UniqueRegKey profListGuard(rawProfList);

    HKEY rawChild = nullptr;
    EXPECT_TRUE(::RegCreateKeyExW(profListGuard.get(), oldChild.c_str(), 0, nullptr, 0,
                                  KEY_ALL_ACCESS, nullptr, &rawChild, nullptr) == ERROR_SUCCESS);
    const std::wstring realPath = L"C:\\Users\\RealUser";
    EXPECT_TRUE(::RegSetValueExW(rawChild, L"ProfileImagePath", 0, REG_SZ,
                                 reinterpret_cast<const BYTE*>(realPath.c_str()),
                                 static_cast<DWORD>((realPath.size() + 1) * sizeof(wchar_t))) == ERROR_SUCCESS);
    ::RegCloseKey(rawChild);

    HKEY rawCollide = nullptr;
    EXPECT_TRUE(::RegCreateKeyExW(profListGuard.get(), newChild.c_str(), 0, nullptr, 0,
                                  KEY_ALL_ACCESS, nullptr, &rawCollide, nullptr) == ERROR_SUCCESS);
    const std::wstring stalePath = L"C:\\Users\\TEMP";
    EXPECT_TRUE(::RegSetValueExW(rawCollide, L"ProfileImagePath", 0, REG_SZ,
                                 reinterpret_cast<const BYTE*>(stalePath.c_str()),
                                 static_cast<DWORD>((stalePath.size() + 1) * sizeof(wchar_t))) == ERROR_SUCCESS);
    ::RegCloseKey(rawCollide);
    profListGuard.reset();
    rootGuard.reset();

    ConsoleFileLogger logger(L"", false);

    Config dryCfg;
    dryCfg.dryRun = true;
    MutationContext dryCtx{ dryCfg, *oldSid, *newSid, logger, {}, std::nullopt, std::nullopt };
    RegistrySidMutator::ProcessKeyTree(HKEY_CURRENT_USER, testRoot, dryCtx);
    EXPECT_TRUE(dryCtx.stats.registryValuesUpdated == 2);
    EXPECT_TRUE(dryCtx.stats.registryKeysRenamed == 1);

    Config liveCfg;
    liveCfg.dryRun = false;
    MutationContext liveCtx{ liveCfg, *oldSid, *newSid, logger, {}, std::nullopt, std::nullopt };
    RegistrySidMutator::ProcessKeyTree(HKEY_CURRENT_USER, testRoot, liveCtx);
    EXPECT_TRUE(liveCtx.stats.registryValuesUpdated == 2);
    EXPECT_TRUE(liveCtx.stats.registryKeysRenamed == 1);
    EXPECT_TRUE(liveCtx.stats.errorsEncountered == 0);

    // Verify stale TEMP ProfileList collision was moved aside with 0 errors AND preserved at .WinSidShift-bak
    HKEY verifyChild = nullptr;
    const std::wstring expectedChild = testRoot + L"\\ProfileList\\" + newChild;
    EXPECT_TRUE(::RegOpenKeyExW(HKEY_CURRENT_USER, expectedChild.c_str(), 0, KEY_READ, &verifyChild) == ERROR_SUCCESS);
    if (verifyChild != nullptr) {
        wchar_t valBuf[128]{};
        DWORD valSize = sizeof(valBuf);
        EXPECT_TRUE(::RegQueryValueExW(verifyChild, L"ProfileImagePath", nullptr, nullptr,
                                       reinterpret_cast<LPBYTE>(valBuf), &valSize) == ERROR_SUCCESS);
        EXPECT_TRUE(std::wstring(valBuf) == realPath);
        ::RegCloseKey(verifyChild);
    }
    HKEY verifyStaleBak = nullptr;
    EXPECT_TRUE(::RegOpenKeyExW(HKEY_CURRENT_USER, (expectedChild + L".WinSidShift-bak").c_str(), 0, KEY_READ, &verifyStaleBak) == ERROR_SUCCESS);
    if (verifyStaleBak != nullptr) {
        wchar_t valBuf[128]{};
        DWORD valSize = sizeof(valBuf);
        EXPECT_TRUE(::RegQueryValueExW(verifyStaleBak, L"ProfileImagePath", nullptr, nullptr,
                                       reinterpret_cast<LPBYTE>(valBuf), &valSize) == ERROR_SUCCESS);
        EXPECT_TRUE(std::wstring(valBuf) == stalePath);
        ::RegCloseKey(verifyStaleBak);
    }

    // Case 2: Non-stale real-data collision MUST NEVER delete the colliding key — must preserve at .WinSidShift-bak & count error
    const std::wstring realCollideRoot = testRoot + L"\\AppStore";
    const std::wstring oldAppKey = oldSid->ToString() + L"-1006";
    const std::wstring newAppKey = newSid->ToString() + L"-1006";
    HKEY rawAppRoot = nullptr;
    EXPECT_TRUE(::RegCreateKeyExW(HKEY_CURRENT_USER, realCollideRoot.c_str(), 0, nullptr, 0,
                                  KEY_ALL_ACCESS, nullptr, &rawAppRoot, nullptr) == ERROR_SUCCESS);
    UniqueRegKey appRootGuard(rawAppRoot);

    HKEY rawOldApp = nullptr;
    EXPECT_TRUE(::RegCreateKeyExW(appRootGuard.get(), oldAppKey.c_str(), 0, nullptr, 0,
                                  KEY_ALL_ACCESS, nullptr, &rawOldApp, nullptr) == ERROR_SUCCESS);
    const std::wstring fromOld = L"MigratedData";
    ::RegSetValueExW(rawOldApp, L"Setting", 0, REG_SZ,
                     reinterpret_cast<const BYTE*>(fromOld.c_str()),
                     static_cast<DWORD>((fromOld.size() + 1) * sizeof(wchar_t)));
    ::RegCloseKey(rawOldApp);

    HKEY rawNewApp = nullptr;
    EXPECT_TRUE(::RegCreateKeyExW(appRootGuard.get(), newAppKey.c_str(), 0, nullptr, 0,
                                  KEY_ALL_ACCESS, nullptr, &rawNewApp, nullptr) == ERROR_SUCCESS);
    const std::wstring keepData = L"ImportantExistingData";
    ::RegSetValueExW(rawNewApp, L"Setting", 0, REG_SZ,
                     reinterpret_cast<const BYTE*>(keepData.c_str()),
                     static_cast<DWORD>((keepData.size() + 1) * sizeof(wchar_t)));
    ::RegCloseKey(rawNewApp);
    appRootGuard.reset();

    MutationContext collideCtx{ liveCfg, *oldSid, *newSid, logger, {}, std::nullopt, std::nullopt };
    RegistrySidMutator::ProcessKeyTree(HKEY_CURRENT_USER, realCollideRoot, collideCtx);
    EXPECT_TRUE(collideCtx.stats.registryKeysRenamed == 1);
    EXPECT_TRUE(collideCtx.stats.errorsEncountered == 1); // Non-stale collision counted as error

    // Verify colliding key's real data is preserved intact at <newAppKey>.WinSidShift-bak
    HKEY verifyPreserved = nullptr;
    const std::wstring preservedPath = realCollideRoot + L"\\" + newAppKey + L".WinSidShift-bak";
    EXPECT_TRUE(::RegOpenKeyExW(HKEY_CURRENT_USER, preservedPath.c_str(), 0, KEY_READ, &verifyPreserved) == ERROR_SUCCESS);
    if (verifyPreserved != nullptr) {
        wchar_t valBuf[128]{};
        DWORD valSize = sizeof(valBuf);
        EXPECT_TRUE(::RegQueryValueExW(verifyPreserved, L"Setting", nullptr, nullptr,
                                       reinterpret_cast<LPBYTE>(valBuf), &valSize) == ERROR_SUCCESS);
        EXPECT_TRUE(std::wstring(valBuf) == keepData);
        ::RegCloseKey(verifyPreserved);
    }

    ::RegDeleteTreeW(HKEY_CURRENT_USER, testRoot.c_str());
}

void TestNtfsHelpersAndIsolatedTree() {
    using namespace winsidshift;
    namespace fs = std::filesystem;

    // 1. Reparse-point tag filtering: skip junctions/symlinks, descend into OneDrive/cloud/dedup
    EXPECT_TRUE(NtfsAclMutator::ShouldSkipReparseDirectory(FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT, IO_REPARSE_TAG_MOUNT_POINT));
    EXPECT_TRUE(NtfsAclMutator::ShouldSkipReparseDirectory(FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT, IO_REPARSE_TAG_SYMLINK));
    EXPECT_TRUE(!NtfsAclMutator::ShouldSkipReparseDirectory(FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT, IO_REPARSE_TAG_CLOUD));
    EXPECT_TRUE(!NtfsAclMutator::ShouldSkipReparseDirectory(FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT, IO_REPARSE_TAG_CLOUD_1));
    EXPECT_TRUE(!NtfsAclMutator::ShouldSkipReparseDirectory(FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT, IO_REPARSE_TAG_DEDUP));
    EXPECT_TRUE(!NtfsAclMutator::ShouldSkipReparseDirectory(FILE_ATTRIBUTE_DIRECTORY, 0));

    // 2. Known kernel-locked root system files
    EXPECT_TRUE(NtfsAclMutator::IsKnownLockedSystemFile(L"C:\\pagefile.sys"));
    EXPECT_TRUE(NtfsAclMutator::IsKnownLockedSystemFile(L"\\\\?\\C:\\HIBERFIL.SYS"));
    EXPECT_TRUE(NtfsAclMutator::IsKnownLockedSystemFile(L"\\\\?\\D:\\swapfile.sys"));
    EXPECT_TRUE(NtfsAclMutator::IsKnownLockedSystemFile(L"C:\\DumpStack.log.tmp"));
    EXPECT_TRUE(!NtfsAclMutator::IsKnownLockedSystemFile(L"C:\\Users\\Alice\\pagefile.sys"));
    EXPECT_TRUE(!NtfsAclMutator::IsKnownLockedSystemFile(L"C:\\normal.txt"));

    // 2b. Defender protected paths
    EXPECT_TRUE(NtfsAclMutator::IsDefenderProtectedPath(L"\\\\?\\C:\\ProgramData\\Microsoft\\Windows Defender\\Scans\\mpcache.bin"));
    EXPECT_TRUE(NtfsAclMutator::IsDefenderProtectedPath(L"C:\\Program Files\\Windows Defender\\MsMpEng.exe"));
    EXPECT_TRUE(NtfsAclMutator::IsDefenderProtectedPath(L"C:\\Program Files (x86)\\Windows Defender"));
    EXPECT_TRUE(!NtfsAclMutator::IsDefenderProtectedPath(L"C:\\Program Files\\Windows DefenderFake\\app.exe"));
    EXPECT_TRUE(!NtfsAclMutator::IsDefenderProtectedPath(L"C:\\Users\\hamed\\Documents\\file.txt"));

    // 3. Isolated NTFS ACL rewrite
    const fs::path tempDir = fs::temp_directory_path() / L"WinSidShift_NtfsTest_Temp";
    std::error_code ec;
    fs::remove_all(tempDir, ec);
    EXPECT_TRUE(fs::create_directories(tempDir, ec));

    const fs::path testFile = tempDir / L"sample.txt";
    {
        std::ofstream out(testFile);
        out << "test";
    }

    auto oldSid = Sid::FromString(L"S-1-5-21-101010101-202020202-303030303");
    auto newSid = Sid::FromString(L"S-1-5-21-404040404-505050505-606060606");
    auto oldUserSid = Sid::FromString(L"S-1-5-21-101010101-202020202-303030303-1001");
    EXPECT_TRUE(oldSid.has_value() && newSid.has_value() && oldUserSid.has_value());

    PSECURITY_DESCRIPTOR origSd = nullptr;
    PACL origDacl = nullptr;
    EXPECT_TRUE(::GetNamedSecurityInfoW(testFile.c_str(), SE_FILE_OBJECT, DACL_SECURITY_INFORMATION,
                                        nullptr, nullptr, &origDacl, nullptr, &origSd) == ERROR_SUCCESS);
    UniqueLocalMem<void> origSdGuard(origSd);

    EXPLICIT_ACCESSW ea{};
    ea.grfAccessPermissions = GENERIC_READ;
    ea.grfAccessMode = GRANT_ACCESS;
    ea.grfInheritance = NO_INHERITANCE;
    ea.Trustee.TrusteeForm = TRUSTEE_IS_SID;
    ea.Trustee.TrusteeType = TRUSTEE_IS_USER;
    ea.Trustee.ptstrName = reinterpret_cast<LPWSTR>(oldUserSid->Raw());

    PACL newDacl = nullptr;
    EXPECT_TRUE(::SetEntriesInAclW(1, &ea, origDacl, &newDacl) == ERROR_SUCCESS);
    UniqueLocalMem<ACL> newDaclGuard(newDacl);
    EXPECT_TRUE(::SetNamedSecurityInfoW(const_cast<LPWSTR>(testFile.c_str()), SE_FILE_OBJECT,
                                        DACL_SECURITY_INFORMATION, nullptr, nullptr, newDacl, nullptr) == ERROR_SUCCESS);

    ConsoleFileLogger logger(L"", false);

    Config dryCfg;
    dryCfg.dryRun = true;
    MutationContext dryCtx{ dryCfg, *oldSid, *newSid, logger, {}, std::nullopt, std::nullopt };
    NtfsAclMutator::ProcessDirectoryTree(tempDir.wstring(), dryCtx);
    EXPECT_TRUE(dryCtx.stats.ntfsObjectsScanned == 2);
    EXPECT_TRUE(dryCtx.stats.ntfsAclsUpdated == 1);
    EXPECT_TRUE(dryCtx.stats.errorsEncountered == 0);

    Config liveCfg;
    liveCfg.dryRun = false;
    MutationContext liveCtx{ liveCfg, *oldSid, *newSid, logger, {}, std::nullopt, std::nullopt };
    NtfsAclMutator::ProcessDirectoryTree(tempDir.wstring(), liveCtx);
    EXPECT_TRUE(liveCtx.stats.ntfsObjectsScanned == 2);
    EXPECT_TRUE(liveCtx.stats.ntfsAclsUpdated == 1);
    EXPECT_TRUE(liveCtx.stats.errorsEncountered == 0);

    PSECURITY_DESCRIPTOR afterSd = nullptr;
    EXPECT_TRUE(::GetNamedSecurityInfoW(testFile.c_str(), SE_FILE_OBJECT, DACL_SECURITY_INFORMATION,
                                        nullptr, nullptr, nullptr, nullptr, &afterSd) == ERROR_SUCCESS);
    UniqueLocalMem<void> afterGuard(afterSd);
    LPWSTR sddlStr = nullptr;
    EXPECT_TRUE(::ConvertSecurityDescriptorToStringSecurityDescriptorW(
        afterSd, SDDL_REVISION_1, DACL_SECURITY_INFORMATION, &sddlStr, nullptr) != FALSE);
    UniqueLocalMem<wchar_t> sddlGuard(sddlStr);
    const std::wstring afterSddl(sddlStr);
    EXPECT_TRUE(afterSddl.find(L"S-1-5-21-404040404-505050505-606060606-1001") != std::wstring::npos);
    EXPECT_TRUE(afterSddl.find(L"101010101") == std::wstring::npos);

    fs::remove_all(tempDir, ec);
}

void TestStateStoreAndOrchestratorHandoff() {
    using namespace winsidshift;

    const std::wstring stateKey = L"Software\\WinSidShift_StateTest_Temp";
    ::RegDeleteTreeW(HKEY_CURRENT_USER, stateKey.c_str());

    RegistryStateStore store(HKEY_CURRENT_USER, stateKey);
    ConsoleFileLogger logger(L"", false);
    MockServiceHost mockHost;
    MockLogonBanner mockBanner; // Never touches real HKLM\...\Policies\System!

    OperationState st;
    st.oldSid = L"S-1-5-21-111111111-222222222-333333333";
    st.newSid = L"S-1-5-21-444444444-555555555-666666666";
    st.status = L"InProgress";
    st.oldComputerName = L"OLD-PC";
    st.newComputerName = L"NEW-PC";
    st.savedMachineGuid = L"11111111-2222-3333-4444-555555555555";
    st.savedMachineId = L"{AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE}";
    st.hasPendingConfig = true;
    st.pendingConfig.mode = ActionMode::Normal;
    st.pendingConfig.finishAction = FinishAction::Reboot;
    st.pendingConfig.computerName = L"NEW-PC";
    st.pendingConfig.computerDescr = L"Lab PC With Spaces";
    st.pendingConfig.drivesFilter = L"C";
    st.pendingConfig.logFilePath = L"C:\\My Logs\\shift run.log";
    EXPECT_TRUE(store.Save(st));

    Orchestrator orch(logger, store, mockHost, mockBanner, false);
    auto spy = std::make_unique<SpyMutator>(0);
    SpyMutator* spyPtr = spy.get();
    orch.RegisterMutator(std::move(spy));

    const ExitCode workerRc = orch.RunServiceWorker();
    EXPECT_TRUE(workerRc == ExitCode::Ok);
    EXPECT_TRUE(spyPtr->ran);
    EXPECT_TRUE(spyPtr->capturedConfig.computerDescr.has_value() &&
                *spyPtr->capturedConfig.computerDescr == L"Lab PC With Spaces");
    EXPECT_TRUE(spyPtr->capturedConfig.drivesFilter == L"C");
    EXPECT_TRUE(spyPtr->capturedConfig.logFilePath == L"C:\\My Logs\\shift run.log");
    EXPECT_TRUE(mockHost.logoffCalled && mockHost.uninstallCalled && mockHost.powerCalled);
    EXPECT_TRUE(mockHost.powerAction == FinishAction::Reboot);
    EXPECT_TRUE(mockBanner.restoreCalls == 1);

    auto afterClean = store.Load();
    EXPECT_TRUE(afterClean.has_value() && afterClean->status == L"Completed");

    // Test /REVERT restores savedMachineGuid, savedMachineId, and swaps SIDs
    afterClean->hasPendingConfig = true;
    afterClean->pendingConfig.mode = ActionMode::Revert;
    afterClean->pendingConfig.computerName = afterClean->oldComputerName;
    EXPECT_TRUE(store.Save(*afterClean));

    Orchestrator revertOrch(logger, store, mockHost, mockBanner, false);
    auto revertSpy = std::make_unique<SpyMutator>(0);
    SpyMutator* revertPtr = revertSpy.get();
    revertOrch.RegisterMutator(std::move(revertSpy));
    EXPECT_TRUE(revertOrch.RunServiceWorker() == ExitCode::Ok);
    EXPECT_TRUE(revertPtr->capturedOldSid == L"S-1-5-21-444444444-555555555-666666666");
    EXPECT_TRUE(revertPtr->capturedNewSid == L"S-1-5-21-111111111-222222222-333333333");
    EXPECT_TRUE(revertPtr->capturedRestoreGuid.has_value() &&
                *revertPtr->capturedRestoreGuid == L"11111111-2222-3333-4444-555555555555");
    EXPECT_TRUE(revertPtr->capturedRestoreId.has_value() &&
                *revertPtr->capturedRestoreId == L"{AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE}");

    // Test error propagation: errorsEncountered > 0 marks CompletedWithErrors & returns GeneralError
    auto errState = store.Load();
    errState->hasPendingConfig = true;
    errState->pendingConfig.mode = ActionMode::Normal;
    EXPECT_TRUE(store.Save(*errState));

    Orchestrator errOrch(logger, store, mockHost, mockBanner, false);
    errOrch.RegisterMutator(std::make_unique<SpyMutator>(3));
    const ExitCode errRc = errOrch.RunServiceWorker();
    EXPECT_TRUE(errRc == ExitCode::GeneralError);
    auto afterErr = store.Load();
    EXPECT_TRUE(afterErr.has_value() && afterErr->status == L"CompletedWithErrors");

    // Test worker privilege enforcement: if LocalSystem lacks a required privilege,
    // abort cleanly BEFORE logging off users or running any mutators, and restore banner/uninstall service.
    auto privState = store.Load();
    privState->hasPendingConfig = true;
    privState->pendingConfig.mode = ActionMode::Normal;
    EXPECT_TRUE(store.Save(*privState));

    MockServiceHost blockedHost;
    blockedHost.allowWorkerPrivileges = false;
    blockedHost.simulatedMissingPrivs = { SE_SECURITY_NAME };
    MockLogonBanner blockedBanner;
    Orchestrator blockedOrch(logger, store, blockedHost, blockedBanner, false);
    auto blockedSpy = std::make_unique<SpyMutator>(0);
    SpyMutator* blockedSpyPtr = blockedSpy.get();
    blockedOrch.RegisterMutator(std::move(blockedSpy));

    const ExitCode blockedRc = blockedOrch.RunServiceWorker();
    EXPECT_TRUE(blockedRc == ExitCode::NotAdministrator);
    EXPECT_TRUE(!blockedSpyPtr->ran);
    EXPECT_TRUE(!blockedHost.logoffCalled);
    EXPECT_TRUE(!blockedHost.powerCalled);
    EXPECT_TRUE(blockedHost.uninstallCalled);
    EXPECT_TRUE(blockedBanner.restoreCalls == 1);
    auto afterBlocked = store.Load();
    EXPECT_TRUE(afterBlocked.has_value() && afterBlocked->status == L"Failed" && !afterBlocked->hasPendingConfig);

    ::RegDeleteTreeW(HKEY_CURRENT_USER, stateKey.c_str());
}

void TestPrivilegeCheckPolicy() {
    using namespace winsidshift;

    // 1. Non-elevated live run must fail with ExitCode::NotAdministrator
    {
        PrivilegeEvaluationInput in;
        in.isElevated = false;
        in.canCreateService = false;
        in.isDryRun = false;
        const auto r = PrivilegeCheck::EvaluatePolicy(in);
        EXPECT_TRUE(!r.passed && r.exitCode == ExitCode::NotAdministrator);
    }

    // 2. Non-elevated /DRYRUN passes with warning
    {
        PrivilegeEvaluationInput in;
        in.isElevated = false;
        in.canCreateService = false;
        in.isDryRun = true;
        const auto r = PrivilegeCheck::EvaluatePolicy(in);
        EXPECT_TRUE(r.passed && r.isWarningOnly);
    }

    // 3. Elevated live run without SCM access must fail
    {
        PrivilegeEvaluationInput in;
        in.isElevated = true;
        in.canCreateService = false;
        in.isDryRun = false;
        const auto r = PrivilegeCheck::EvaluatePolicy(in);
        EXPECT_TRUE(!r.passed && r.exitCode == ExitCode::NotAdministrator);
    }

    // 4. Elevated local admin with SCM access whose Domain GPO stripped SeSecurityPrivilege:
    //    must PASS with a warning (LocalSystem worker enforces all 5 privileges before mutating).
    {
        PrivilegeEvaluationInput in;
        in.isElevated = true;
        in.canCreateService = true;
        in.isDryRun = false;
        in.missingWorkerPrivs = { SE_SECURITY_NAME };
        const auto r = PrivilegeCheck::EvaluatePolicy(in);
        EXPECT_TRUE(r.passed && r.isWarningOnly);
        EXPECT_TRUE(r.message.find(L"SeSecurityPrivilege") != std::wstring::npos);
        EXPECT_TRUE(r.message.find(L"NT AUTHORITY\\SYSTEM") != std::wstring::npos);
    }

    // 5. Elevated with SCM access and all privileges passes cleanly without warning
    {
        PrivilegeEvaluationInput in;
        in.isElevated = true;
        in.canCreateService = true;
        in.isDryRun = false;
        const auto r = PrivilegeCheck::EvaluatePolicy(in);
        EXPECT_TRUE(r.passed && !r.isWarningOnly);
    }
}

void TestLogonBannerCrashSafety() {
    using namespace winsidshift;

    const std::wstring testPolicyKey = L"Software\\WinSidShift_BannerTest_Temp";
    ::RegDeleteTreeW(HKEY_CURRENT_USER, testPolicyKey.c_str());

    HKEY raw = nullptr;
    EXPECT_TRUE(::RegCreateKeyExW(HKEY_CURRENT_USER, testPolicyKey.c_str(), 0, nullptr, 0,
                                  KEY_ALL_ACCESS, nullptr, &raw, nullptr) == ERROR_SUCCESS);
    UniqueRegKey guard(raw);
    const std::wstring origCap = L"Corporate Notice";
    const std::wstring origTxt = L"Authorized personnel only.";
    ::RegSetValueExW(guard.get(), L"legalnoticecaption", 0, REG_SZ,
                     reinterpret_cast<const BYTE*>(origCap.c_str()),
                     static_cast<DWORD>((origCap.size() + 1) * sizeof(wchar_t)));
    ::RegSetValueExW(guard.get(), L"legalnoticetext", 0, REG_SZ,
                     reinterpret_cast<const BYTE*>(origTxt.c_str()),
                     static_cast<DWORD>((origTxt.size() + 1) * sizeof(wchar_t)));
    guard.reset();

    ConsoleFileLogger logger(L"", false);
    LogonBanner banner(HKEY_CURRENT_USER, testPolicyKey);
    OperationState state;

    EXPECT_TRUE(banner.Activate(state, logger));
    EXPECT_TRUE(state.savedLegalNoticeCaption == origCap);
    EXPECT_TRUE(state.savedLegalNoticeText == origTxt);

    // Second activation after simulated crash must NOT overwrite original banner
    EXPECT_TRUE(banner.Activate(state, logger));
    EXPECT_TRUE(state.savedLegalNoticeCaption == origCap);
    EXPECT_TRUE(state.savedLegalNoticeText == origTxt);

    EXPECT_TRUE(banner.Restore(state, logger));

    HKEY verify = nullptr;
    EXPECT_TRUE(::RegOpenKeyExW(HKEY_CURRENT_USER, testPolicyKey.c_str(), 0, KEY_READ, &verify) == ERROR_SUCCESS);
    UniqueRegKey vGuard(verify);
    wchar_t buf[128]{};
    DWORD sz = sizeof(buf);
    EXPECT_TRUE(::RegQueryValueExW(vGuard.get(), L"legalnoticecaption", nullptr, nullptr,
                                   reinterpret_cast<LPBYTE>(buf), &sz) == ERROR_SUCCESS);
    EXPECT_TRUE(std::wstring(buf) == origCap);

    ::RegDeleteTreeW(HKEY_CURRENT_USER, testPolicyKey.c_str());
}

void TestLogPathSecurity() {
    using namespace winsidshift;

    // Reject relative paths and parent traversal
    EXPECT_TRUE(!LogPathSecurity::IsAbsoluteLocalPath(L"relative.log"));
    EXPECT_TRUE(!LogPathSecurity::IsAbsoluteLocalPath(L"C:\\Windows\\..\\Temp\\x.log"));
    EXPECT_TRUE(!LogPathSecurity::IsAbsoluteLocalPath(L"\\\\server\\share\\x.log"));
    EXPECT_TRUE(LogPathSecurity::IsAbsoluteLocalPath(L"C:\\Windows\\Logs\\WinSidShift.log"));

    // User's own temp folder is NOT owned by SYSTEM/Administrators/TrustedInstaller -> rejected for SYSTEM
    const auto userTempLog = (std::filesystem::temp_directory_path() / L"winsidshift_untrusted.log").wstring();
    EXPECT_TRUE(!LogPathSecurity::IsAdminOnlyLogDestination(userTempLog));

    // %SystemRoot%\Logs is owned by TrustedInstaller and writable only by TrustedInstaller/SYSTEM/Admins
    wchar_t winDir[MAX_PATH]{};
    const UINT len = ::GetWindowsDirectoryW(winDir, MAX_PATH);
    if (len > 0 && len < MAX_PATH) {
        std::wstring winLogs(winDir, len);
        if (winLogs.back() != L'\\') winLogs.push_back(L'\\');
        winLogs += L"Logs\\WinSidShift_CheckOnly.log";
        EXPECT_TRUE(LogPathSecurity::IsAdminOnlyLogDestination(winLogs));
    }

    // Verify atomic CreateFileW-backed ConsoleFileLogger writes UTF-8 cleanly
    const auto tempLog = std::filesystem::temp_directory_path() / L"WinSidShift_AtomicLogger_Test.log";
    std::error_code ec;
    std::filesystem::remove(tempLog, ec);
    {
        ConsoleFileLogger fileLog(tempLog.wstring(), false);
        EXPECT_TRUE(fileLog.IsFileOpen());
        fileLog.Info(L"atomic-logger-ok");
    }
    std::ifstream in(tempLog);
    std::string content((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    in.close();
    EXPECT_TRUE(content.find("atomic-logger-ok") != std::string::npos);
    std::filesystem::remove(tempLog, ec);
}

void TestGenerateGuidString() {
    using namespace winsidshift;

    const std::wstring plain1 = IdentifiersMutator::GenerateGuidString(false);
    const std::wstring plain2 = IdentifiersMutator::GenerateGuidString(false);
    const std::wstring braced = IdentifiersMutator::GenerateGuidString(true);

    // Exact 8-4-4-4-12 lengths and distinctness
    EXPECT_TRUE(plain1.size() == 36);
    EXPECT_TRUE(plain2.size() == 36);
    EXPECT_TRUE(plain1 != plain2);
    EXPECT_TRUE(plain1[8] == L'-' && plain1[13] == L'-' && plain1[18] == L'-' && plain1[23] == L'-');

    EXPECT_TRUE(braced.size() == 38);
    EXPECT_TRUE(braced.front() == L'{' && braced.back() == L'}');

    // Parse with Win32 UuidFromStringW to guarantee valid canonical GUID format
    UUID parsedPlain{};
    EXPECT_TRUE(::UuidFromStringW(reinterpret_cast<RPC_WSTR>(const_cast<wchar_t*>(plain1.c_str())), &parsedPlain) == RPC_S_OK);

    std::wstring strippedBraced = braced.substr(1, braced.size() - 2);
    UUID parsedBraced{};
    EXPECT_TRUE(::UuidFromStringW(reinterpret_cast<RPC_WSTR>(const_cast<wchar_t*>(strippedBraced.c_str())), &parsedBraced) == RPC_S_OK);

    // Test MSDTC CID before/after comparison logic
    const std::vector<std::wstring> oldCids = { L"aaaa-1111", L"bbbb-2222" };
    const std::vector<std::wstring> sameCids = { L"AAAA-1111", L"BBBB-2222" };
    const std::vector<std::wstring> partialOverlap = { L"cccc-3333", L"BBBB-2222" };
    const std::vector<std::wstring> freshCids = { L"cccc-3333", L"dddd-4444" };
    const std::vector<std::wstring> emptyCids = {};

    EXPECT_TRUE(!IdentifiersMutator::DidMsdtcCidsChange(oldCids, sameCids));
    EXPECT_TRUE(!IdentifiersMutator::DidMsdtcCidsChange(oldCids, partialOverlap));
    EXPECT_TRUE(!IdentifiersMutator::DidMsdtcCidsChange(oldCids, emptyCids));
    EXPECT_TRUE(IdentifiersMutator::DidMsdtcCidsChange(oldCids, freshCids));
    EXPECT_TRUE(IdentifiersMutator::DidMsdtcCidsChange(emptyCids, freshCids));
}

void TestPostLogonAppsScriptBuilder() {
    using namespace winsidshift;

    // Injection payload characters (quotes, semicolons inside token, $, parens, spaces) must be stripped
    const auto tokens = PostLogonAppsMutator::ParseFilterTokens(L"Microsoft.SecHealth*;-'$(calc.exe)';-*Xbox*");
    EXPECT_TRUE(tokens.size() == 3);
    EXPECT_TRUE(tokens[0] == L"Microsoft.SecHealth*");
    EXPECT_TRUE(tokens[1] == L"-calc.exe");
    EXPECT_TRUE(tokens[2] == L"-*Xbox*");

    // 1. Default mode: re-register only ($doReset = $false), scoped to oldMachineSid -> newMachineSid, skips IsFramework
    const std::wstring defaultScript = PostLogonAppsMutator::BuildPostLogonScript(
        L"2026-12-14T09:22:14Z",
        L"S-1-5-21-111111111-222222222-333333333",
        L"S-1-5-21-444444444-555555555-666666666",
        false,
        L"");
    EXPECT_TRUE(defaultScript.find(L"$targetVer = '2026-12-14T092214Z'") != std::wstring::npos);
    EXPECT_TRUE(defaultScript.find(L"$oldMachineSid = 'S-1-5-21-111111111-222222222-333333333'") != std::wstring::npos);
    EXPECT_TRUE(defaultScript.find(L"$newMachineSid = 'S-1-5-21-444444444-555555555-666666666'") != std::wstring::npos);
    EXPECT_TRUE(defaultScript.find(L"$doReset = $false") != std::wstring::npos);
    EXPECT_TRUE(defaultScript.find(L"$pkg.IsFramework") != std::wstring::npos);
    EXPECT_TRUE(defaultScript.find(L"IsNullOrWhiteSpace($pkg.InstallLocation)") != std::wstring::npos);
    EXPECT_TRUE(defaultScript.find(L"} finally {") != std::wstring::npos);
    EXPECT_TRUE(defaultScript.find(L"PostLogonAttemptVer") != std::wstring::npos);
    EXPECT_TRUE(defaultScript.find(L"$td.Principal.RunLevel = 0") != std::wstring::npos);
    EXPECT_TRUE(defaultScript.find(L"$td.Settings.Priority = 4") != std::wstring::npos);
    EXPECT_TRUE(defaultScript.find(L"$td.Settings.ExecutionTimeLimit = 'PT0S'") != std::wstring::npos);
    EXPECT_TRUE(defaultScript.find(L"$explorerSeen") != std::wstring::npos);
    EXPECT_TRUE(defaultScript.find(L"$deferredStdShell") != std::wstring::npos);
    EXPECT_TRUE(defaultScript.find(L"Winlogon") != std::wstring::npos);
    EXPECT_TRUE(defaultScript.find(L"Test-IsShellPackage") != std::wstring::npos);
    // Must NEVER use restricted SAFER runas or fall back to elevated Start-Process explorer.exe
    EXPECT_TRUE(defaultScript.find(L"/trustlevel:0x20000") == std::wstring::npos);

    // 2. Exclude-only /RESETAPPS=-*Xbox* MUST keep $doReset = $false (never wipe every other app!)
    const std::wstring excludeOnlyScript = PostLogonAppsMutator::BuildPostLogonScript(
        L"2026-12-14T09:22:14Z",
        L"S-1-5-21-111111111-222222222-333333333",
        L"S-1-5-21-444444444-555555555-666666666",
        false,
        L"-*Xbox*;-*Teams*");
    EXPECT_TRUE(excludeOnlyScript.find(L"$doReset = $false") != std::wstring::npos);
    EXPECT_TRUE(excludeOnlyScript.find(L"'*Xbox*'") != std::wstring::npos);

    // 3. Explicit /RESETAPPS= with at least one include token enables $doReset = $true
    const std::wstring filteredScript = PostLogonAppsMutator::BuildPostLogonScript(
        L"2026-12-14T09:22:14Z",
        L"S-1-5-21-111111111-222222222-333333333",
        L"S-1-5-21-444444444-555555555-666666666",
        false,
        L"*SecHealth*;-*Xbox*");
    EXPECT_TRUE(filteredScript.find(L"$doReset = $true") != std::wstring::npos);
    EXPECT_TRUE(filteredScript.find(L"'*SecHealth*'") != std::wstring::npos);
    EXPECT_TRUE(filteredScript.find(L"'*Xbox*'") != std::wstring::npos);
}

} // namespace

int wmain() {
    TestSidCore();
    TestCliParser();
    TestSecurityDescriptorAndObjectAceRewriter();
    TestIsolatedRegistryMutator();
    TestNtfsHelpersAndIsolatedTree();
    TestStateStoreAndOrchestratorHandoff();
    TestPrivilegeCheckPolicy();
    TestLogonBannerCrashSafety();
    TestLogPathSecurity();
    TestGenerateGuidString();
    TestPostLogonAppsScriptBuilder();

    if (g_failures == 0) {
        std::wcout << L"\nALL TESTS PASSED.\n";
        return 0;
    }
    std::wcerr << L"\nTESTS FAILED: " << g_failures << L" failure(s).\n";
    return 1;
}
