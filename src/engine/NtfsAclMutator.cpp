#include "engine/NtfsAclMutator.hpp"
#include "engine/SecurityDescriptorRewriter.hpp"
#include "core/WinHandle.hpp"

#include <windows.h>
#include <aclapi.h>
#include <cwctype>

namespace winsidshift {

bool NtfsAclMutator::ShouldRun(const MutationContext& ctx) const {
    return !ctx.config.noSidChange;
}

std::vector<std::wstring> NtfsAclMutator::EnumerateTargetDrives(const Config& config) {
    std::vector<std::wstring> drives;
    const DWORD mask = ::GetLogicalDrives();

    for (int i = 0; i < 26; ++i) {
        if ((mask & (1u << i)) == 0) {
            continue;
        }
        const wchar_t letter = static_cast<wchar_t>(L'A' + i);
        if (!config.drivesFilter.empty() && config.drivesFilter.find(letter) == std::wstring::npos) {
            continue;
        }

        std::wstring rootPath;
        rootPath.push_back(letter);
        rootPath += L":\\";

        const UINT driveType = ::GetDriveTypeW(rootPath.c_str());
        const bool allowedType = (driveType == DRIVE_FIXED) ||
                                 (config.forceUnsupported && driveType == DRIVE_REMOVABLE);
        if (!allowedType) {
            continue;
        }

        // Verify filesystem supports persistent ACLs (e.g., NTFS / ReFS)
        DWORD fsFlags = 0;
        if (::GetVolumeInformationW(rootPath.c_str(), nullptr, 0, nullptr, nullptr, &fsFlags, nullptr, 0)) {
            if ((fsFlags & FILE_PERSISTENT_ACLS) != 0) {
                drives.push_back(rootPath);
            }
        }
    }
    return drives;
}

void NtfsAclMutator::ProcessSinglePath(const std::wstring& fullPath, MutationContext& ctx) {
    ++ctx.stats.ntfsObjectsScanned;

    PSECURITY_DESCRIPTOR rawSd = nullptr;
    const SECURITY_INFORMATION reqInfo =
        OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;

    DWORD status = ::GetNamedSecurityInfoW(
        fullPath.c_str(),
        SE_FILE_OBJECT,
        reqInfo,
        nullptr,
        nullptr,
        nullptr,
        nullptr,
        &rawSd);
    if (status != ERROR_SUCCESS || rawSd == nullptr) {
        return;
    }
    UniqueLocalMem<void> sdGuard(rawSd);

    auto rewritten = SecurityDescriptorRewriter::Rewrite(rawSd, ctx.oldMachineSid, ctx.newMachineSid);
    if (!rewritten.ok || !rewritten.modified) {
        return;
    }

    if (!ctx.config.dryRun) {
        PSID owner = nullptr;
        PSID group = nullptr;
        PACL dacl = nullptr;
        PACL sacl = nullptr;
        BOOL defaulted = FALSE;
        BOOL present = FALSE;

        PSECURITY_DESCRIPTOR newSd = rewritten.selfRelativeSd.data();
        if ((rewritten.changedInfo & OWNER_SECURITY_INFORMATION) != 0) {
            ::GetSecurityDescriptorOwner(newSd, &owner, &defaulted);
        }
        if ((rewritten.changedInfo & GROUP_SECURITY_INFORMATION) != 0) {
            ::GetSecurityDescriptorGroup(newSd, &group, &defaulted);
        }
        if ((rewritten.changedInfo & DACL_SECURITY_INFORMATION) != 0) {
            ::GetSecurityDescriptorDacl(newSd, &present, &dacl, &defaulted);
        }
        if ((rewritten.changedInfo & SACL_SECURITY_INFORMATION) != 0) {
            ::GetSecurityDescriptorSacl(newSd, &present, &sacl, &defaulted);
        }

        // Preserve protected/unprotected DACL inheritance flags
        SECURITY_INFORMATION applyInfo = rewritten.changedInfo;
        SECURITY_DESCRIPTOR_CONTROL ctrl = 0;
        DWORD rev = 0;
        if (::GetSecurityDescriptorControl(newSd, &ctrl, &rev) &&
            (applyInfo & DACL_SECURITY_INFORMATION) != 0) {
            if ((ctrl & SE_DACL_PROTECTED) != 0) {
                applyInfo |= PROTECTED_DACL_SECURITY_INFORMATION;
            } else {
                applyInfo |= UNPROTECTED_DACL_SECURITY_INFORMATION;
            }
        }

        status = ::SetNamedSecurityInfoW(
            const_cast<LPWSTR>(fullPath.c_str()),
            SE_FILE_OBJECT,
            applyInfo,
            owner,
            group,
            dacl,
            sacl);
        if (status != ERROR_SUCCESS) {
            ++ctx.stats.errorsEncountered;
            return;
        }
    }
    ++ctx.stats.ntfsAclsUpdated;
}

void NtfsAclMutator::ProcessDirectoryTree(const std::wstring& rootPath, MutationContext& ctx) {
    // Use extended-length prefix \\?\ for paths > MAX_PATH safely
    std::wstring base = rootPath;
    if (base.size() >= 2 && base[1] == L':' && base.rfind(L"\\\\?\\", 0) != 0) {
        base = L"\\\\?\\" + base;
    }
    while (base.size() > 7 && base.back() == L'\\') {
        base.pop_back();
    }

    // Iterative DFS stack to avoid stack overflow on deeply nested directories
    std::vector<std::wstring> stack;
    stack.push_back(base);

    while (!stack.empty()) {
        const std::wstring currentDir = std::move(stack.back());
        stack.pop_back();

        ProcessSinglePath(currentDir, ctx);

        std::wstring pattern = currentDir;
        if (!pattern.empty() && pattern.back() != L'\\') {
            pattern.push_back(L'\\');
        }
        pattern += L"*";

        WIN32_FIND_DATAW fd{};
        HANDLE hFind = ::FindFirstFileExW(
            pattern.c_str(),
            FindExInfoBasic,
            &fd,
            FindExSearchNameMatch,
            nullptr,
            FIND_FIRST_EX_LARGE_FETCH);
        if (hFind == INVALID_HANDLE_VALUE) {
            continue;
        }
        UniqueFindHandle findGuard(hFind);

        do {
            if (std::wcscmp(fd.cFileName, L".") == 0 || std::wcscmp(fd.cFileName, L"..") == 0) {
                continue;
            }

            std::wstring childPath = currentDir;
            if (!childPath.empty() && childPath.back() != L'\\') {
                childPath.push_back(L'\\');
            }
            childPath += fd.cFileName;

            const bool isDir = (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
            const bool isReparse = (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0;

            if (isDir) {
                // Skip junctions/symlinks to prevent cycles and cross-volume escapes
                if (!isReparse) {
                    stack.push_back(std::move(childPath));
                }
            } else {
                ProcessSinglePath(childPath, ctx);
            }
        } while (::FindNextFileW(findGuard.get(), &fd));
    }
}

ExitCode NtfsAclMutator::Execute(MutationContext& ctx) {
    const auto drives = EnumerateTargetDrives(ctx.config);
    if (drives.empty()) {
        ctx.logger.Warn(L"No eligible NTFS/ACL-capable drives found to process.");
        return ExitCode::Ok;
    }

    for (const auto& drive : drives) {
        ctx.logger.Info(L"Processing NTFS permissions on drive " + drive +
                        std::wstring(ctx.config.dryRun ? L" [DRY-RUN]" : L""));
        ProcessDirectoryTree(drive, ctx);
    }

    ctx.logger.Info(L"NTFS phase complete. Objects scanned: " + std::to_wstring(ctx.stats.ntfsObjectsScanned) +
                    L", ACLs updated: " + std::to_wstring(ctx.stats.ntfsAclsUpdated));
    return ExitCode::Ok;
}

} // namespace winsidshift
