#include "engine/NtfsAclMutator.hpp"
#include "engine/SecurityDescriptorRewriter.hpp"
#include "core/WinHandle.hpp"

#include <windows.h>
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

    const DWORD shareFlags = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
    const DWORD openFlags = FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT;

    bool hasSaclAccess = false;
    HANDLE rawHandle = INVALID_HANDLE_VALUE;

    if (ctx.config.dryRun) {
        rawHandle = ::CreateFileW(fullPath.c_str(), READ_CONTROL | ACCESS_SYSTEM_SECURITY,
                                  shareFlags, nullptr, OPEN_EXISTING, openFlags, nullptr);
        if (rawHandle != INVALID_HANDLE_VALUE) {
            hasSaclAccess = true;
        } else {
            rawHandle = ::CreateFileW(fullPath.c_str(), READ_CONTROL,
                                      shareFlags, nullptr, OPEN_EXISTING, openFlags, nullptr);
        }
    } else {
        const DWORD fullDesired = READ_CONTROL | WRITE_DAC | WRITE_OWNER | ACCESS_SYSTEM_SECURITY;
        rawHandle = ::CreateFileW(fullPath.c_str(), fullDesired,
                                  shareFlags, nullptr, OPEN_EXISTING, openFlags, nullptr);
        if (rawHandle != INVALID_HANDLE_VALUE) {
            hasSaclAccess = true;
        } else {
            rawHandle = ::CreateFileW(fullPath.c_str(), READ_CONTROL | WRITE_DAC | WRITE_OWNER,
                                      shareFlags, nullptr, OPEN_EXISTING, openFlags, nullptr);
        }
    }

    if (rawHandle == INVALID_HANDLE_VALUE) {
        ++ctx.stats.errorsEncountered;
        return;
    }
    UniqueHandle fileGuard(rawHandle);

    SECURITY_INFORMATION reqInfo =
        OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;
    if (hasSaclAccess) {
        reqInfo |= SACL_SECURITY_INFORMATION;
    }

    DWORD sdSize = 0;
    ::GetKernelObjectSecurity(fileGuard.get(), reqInfo, nullptr, 0, &sdSize);
    if (sdSize == 0) {
        ++ctx.stats.errorsEncountered;
        return;
    }

    std::vector<std::uint8_t> sdBuf(sdSize);
    if (!::GetKernelObjectSecurity(fileGuard.get(), reqInfo, sdBuf.data(), sdSize, &sdSize)) {
        ++ctx.stats.errorsEncountered;
        return;
    }

    auto rewritten = SecurityDescriptorRewriter::Rewrite(
        sdBuf.data(), ctx.oldMachineSid, ctx.newMachineSid);
    if (!rewritten.ok) {
        ++ctx.stats.errorsEncountered;
        return;
    }
    if (!rewritten.modified) {
        return;
    }

    if (!ctx.config.dryRun) {
        // SetKernelObjectSecurity writes directly to this object's security descriptor
        // WITHOUT re-propagating inherited ACEs down the subtree (O(1) per object, no quadratic walk).
        if (!::SetKernelObjectSecurity(fileGuard.get(), rewritten.changedInfo, rewritten.selfRelativeSd.data())) {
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
                    L", ACLs updated: " + std::to_wstring(ctx.stats.ntfsAclsUpdated) +
                    L", errors: " + std::to_wstring(ctx.stats.errorsEncountered));
    return ExitCode::Ok;
}

} // namespace winsidshift
