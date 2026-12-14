#include "cli/CliParser.hpp"
#include "core/Logger.hpp"
#include "core/Sid.hpp"
#include "core/WinHandle.hpp"
#include "engine/NtfsAclMutator.hpp"
#include "engine/Orchestrator.hpp"
#include "engine/RegistrySidMutator.hpp"
#include "engine/SecurityDescriptorRewriter.hpp"
#include "engine/StateStore.hpp"
#include "service/LogonBanner.hpp"

#include <windows.h>
#include <aclapi.h>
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

    bool installCalled = false;
    bool uninstallCalled = false;
    bool logoffCalled = false;
    bool powerCalled = false;
    winsidshift::FinishAction powerAction = winsidshift::FinishAction::None;
    std::wstring launchedExe;
    std::wstring launchedArgs;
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

    // Binary replacement test (24-byte domain SID + 28-byte account SID)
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

    // String replacement boundary test
    std::wstring text = L"Profile=S-1-5-21-111111111-222222222-333333333-1001;Other=S-1-5-21-111111111-222222222-3333333339";
    const auto strHits = Sid::ReplaceStringOccurrences(text, *s1, *s2, false);
    EXPECT_TRUE(strHits == 1);
    EXPECT_TRUE(text == L"Profile=S-1-5-21-444444444-555555555-666666666-1001;Other=S-1-5-21-111111111-222222222-3333333339");
}

void TestCliParser() {
    using namespace winsidshift;

    auto r1 = CliParser::Parse({ L"/COMPNAME=PC-TEST-??", L"/COMPDESCR=Lab PC 01", L"/R", L"/F", L"/D=CD", L"/NMG", L"/DRYRUN" });
    EXPECT_TRUE(r1.exitCode == ExitCode::Ok);
    EXPECT_TRUE(r1.config.dryRun);
    EXPECT_TRUE(r1.config.forceNoPrompt);
    EXPECT_TRUE(r1.config.skipMachineGuid);
    EXPECT_TRUE(r1.config.drivesFilter == L"CD");
    EXPECT_TRUE(r1.config.computerDescr.has_value() && *r1.config.computerDescr == L"Lab PC 01");
    EXPECT_TRUE(r1.config.computerName.has_value() && r1.config.computerName->size() == 10);

    EXPECT_TRUE(CliParser::ExpandComputerNameTemplate(L"PC-*", L"AABBCCDDEEFF") == L"PC-AABBCCDDEEFF");

    EXPECT_TRUE(CliParser::Parse({ L"/REVERT", L"/REPEAT" }).exitCode == ExitCode::InvalidArguments);
    EXPECT_TRUE(CliParser::Parse({ L"/R", L"/S" }).exitCode == ExitCode::InvalidArguments);
    EXPECT_TRUE(CliParser::Parse({ L"/SID=S-1-5-18" }).exitCode == ExitCode::InvalidSid);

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

    // Includes standard ACEs AND an Object ACE (OA) with ObjectType GUID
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
    HKEY rawChild = nullptr;
    EXPECT_TRUE(::RegCreateKeyExW(rootGuard.get(), oldChild.c_str(), 0, nullptr, 0,
                                  KEY_ALL_ACCESS, nullptr, &rawChild, nullptr) == ERROR_SUCCESS);
    ::RegCloseKey(rawChild);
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

    HKEY verifyChild = nullptr;
    const std::wstring expectedChild = testRoot + L"\\" + newSid->ToString() + L"-1005";
    EXPECT_TRUE(::RegOpenKeyExW(HKEY_CURRENT_USER, expectedChild.c_str(), 0, KEY_READ, &verifyChild) == ERROR_SUCCESS);
    if (verifyChild != nullptr) {
        ::RegCloseKey(verifyChild);
    }

    ::RegDeleteTreeW(HKEY_CURRENT_USER, testRoot.c_str());
}

void TestIsolatedNtfsMutator() {
    using namespace winsidshift;
    namespace fs = std::filesystem;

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

    // Add an explicit ACE for oldUserSid to testFile's DACL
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

    // 1. Dry-run scan
    Config dryCfg;
    dryCfg.dryRun = true;
    MutationContext dryCtx{ dryCfg, *oldSid, *newSid, logger, {}, std::nullopt, std::nullopt };
    NtfsAclMutator::ProcessDirectoryTree(tempDir.wstring(), dryCtx);
    EXPECT_TRUE(dryCtx.stats.ntfsObjectsScanned == 2);
    EXPECT_TRUE(dryCtx.stats.ntfsAclsUpdated == 1);
    EXPECT_TRUE(dryCtx.stats.errorsEncountered == 0);

    // 2. Live rewrite using non-propagating SetKernelObjectSecurity
    Config liveCfg;
    liveCfg.dryRun = false;
    MutationContext liveCtx{ liveCfg, *oldSid, *newSid, logger, {}, std::nullopt, std::nullopt };
    NtfsAclMutator::ProcessDirectoryTree(tempDir.wstring(), liveCtx);
    EXPECT_TRUE(liveCtx.stats.ntfsObjectsScanned == 2);
    EXPECT_TRUE(liveCtx.stats.ntfsAclsUpdated == 1);
    EXPECT_TRUE(liveCtx.stats.errorsEncountered == 0);

    // Verify newSid-1001 is now in testFile's DACL and oldSid is gone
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

    // 1. Test structured handoff with spaces in /COMPDESCR and /LOG + /D=C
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

    Orchestrator orch(logger, store, mockHost, false);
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

    auto afterClean = store.Load();
    EXPECT_TRUE(afterClean.has_value() && afterClean->status == L"Completed");

    // 2. Test /REVERT restores savedMachineGuid, savedMachineId, and swaps SIDs
    afterClean->hasPendingConfig = true;
    afterClean->pendingConfig.mode = ActionMode::Revert;
    afterClean->pendingConfig.computerName = afterClean->oldComputerName;
    EXPECT_TRUE(store.Save(*afterClean));

    Orchestrator revertOrch(logger, store, mockHost, false);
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

    // 3. Test error propagation: errorsEncountered > 0 marks CompletedWithErrors & returns GeneralError
    auto errState = store.Load();
    errState->hasPendingConfig = true;
    errState->pendingConfig.mode = ActionMode::Normal;
    EXPECT_TRUE(store.Save(*errState));

    Orchestrator errOrch(logger, store, mockHost, false);
    errOrch.RegisterMutator(std::make_unique<SpyMutator>(3));
    const ExitCode errRc = errOrch.RunServiceWorker();
    EXPECT_TRUE(errRc == ExitCode::GeneralError);
    auto afterErr = store.Load();
    EXPECT_TRUE(afterErr.has_value() && afterErr->status == L"CompletedWithErrors");

    ::RegDeleteTreeW(HKEY_CURRENT_USER, stateKey.c_str());
}

void TestLogonBannerCrashSafety() {
    using namespace winsidshift;

    const wchar_t* testPolicyKey = L"Software\\WinSidShift_BannerTest_Temp";
    ::RegDeleteTreeW(HKEY_CURRENT_USER, testPolicyKey);

    // Pre-populate a simulated corporate logon banner
    HKEY raw = nullptr;
    EXPECT_TRUE(::RegCreateKeyExW(HKEY_CURRENT_USER, testPolicyKey, 0, nullptr, 0,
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
    OperationState state;

    // First activation captures original banner
    EXPECT_TRUE(LogonBanner::ActivateAt(HKEY_CURRENT_USER, testPolicyKey, state, logger));
    EXPECT_TRUE(state.savedLegalNoticeCaption == origCap);
    EXPECT_TRUE(state.savedLegalNoticeText == origTxt);

    // Simulated crash & second activation while WinSidShift's own banner is still active:
    // MUST NOT overwrite savedLegalNoticeCaption/Text with WinSidShift's warning!
    EXPECT_TRUE(LogonBanner::ActivateAt(HKEY_CURRENT_USER, testPolicyKey, state, logger));
    EXPECT_TRUE(state.savedLegalNoticeCaption == origCap);
    EXPECT_TRUE(state.savedLegalNoticeText == origTxt);

    // Restore brings back the original corporate banner
    EXPECT_TRUE(LogonBanner::RestoreAt(HKEY_CURRENT_USER, testPolicyKey, state, logger));

    HKEY verify = nullptr;
    EXPECT_TRUE(::RegOpenKeyExW(HKEY_CURRENT_USER, testPolicyKey, 0, KEY_READ, &verify) == ERROR_SUCCESS);
    UniqueRegKey vGuard(verify);
    wchar_t buf[128]{};
    DWORD sz = sizeof(buf);
    EXPECT_TRUE(::RegQueryValueExW(vGuard.get(), L"legalnoticecaption", nullptr, nullptr,
                                   reinterpret_cast<LPBYTE>(buf), &sz) == ERROR_SUCCESS);
    EXPECT_TRUE(std::wstring(buf) == origCap);

    ::RegDeleteTreeW(HKEY_CURRENT_USER, testPolicyKey);
}

} // namespace

int wmain() {
    TestSidCore();
    TestCliParser();
    TestSecurityDescriptorAndObjectAceRewriter();
    TestIsolatedRegistryMutator();
    TestIsolatedNtfsMutator();
    TestStateStoreAndOrchestratorHandoff();
    TestLogonBannerCrashSafety();

    if (g_failures == 0) {
        std::wcout << L"\nALL TESTS PASSED.\n";
        return 0;
    }
    std::wcerr << L"\nTESTS FAILED: " << g_failures << L" failure(s).\n";
    return 1;
}
