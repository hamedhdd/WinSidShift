#include "engine/NtfsAclMutator.hpp"
#include "engine/SecurityDescriptorRewriter.hpp"
#include "core/WinHandle.hpp"

#include <algorithm>
#include <cwctype>

namespace winsidshift {

namespace {

std::wstring ToLowerCopy(std::wstring s) {
    std::transform(s.begin(), s.end(), s.begin(), [](wchar_t c) {
        return static_cast<wchar_t>(std::towlower(c));
    });
    return s;
}

} // namespace

bool NtfsAclMutator::ShouldRun(const MutationContext& ctx) const {
    return !ctx.config.noSidChange;
}

bool NtfsAclMutator::ShouldSkipReparseDirectory(DWORD fileAttributes, DWORD reparseTag) noexcept {
    if ((fileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0) {
        return false;
    }
    // Only skip link-type (name-surrogate) reparse points: junctions, symlinks, mount points.
    // Cloud folders (OneDrive IO_REPARSE_TAG_CLOUD*) and deduplicated directories are NOT
    // name surrogates and MUST be descended into so users keep access to their files.
    return IsReparseTagNameSurrogate(reparseTag) != FALSE;
}

bool NtfsAclMutator::IsKnownLockedSystemFile(const std::wstring& fullPath) {
    std::wstring p = fullPath;
    if (p.rfind(L"\\\\?\\", 0) == 0) {
        p.erase(0, 4);
    }
    // Only match kernel-locked files directly at a volume root (e.g., C:\pagefile.sys)
    if (p.size() < 4 || p[1] != L':' || p[2] != L'\\') {
        return false;
    }
    const std::wstring rel = p.substr(3);
    if (rel.find(L'\\') != std::wstring::npos) {
        return false;
    }
    const std::wstring leaf = ToLowerCopy(rel);
    return leaf == L"pagefile.sys" ||
           leaf == L"swapfile.sys" ||
           leaf == L"hiberfil.sys" ||
           leaf == L"dumpstack.log.tmp";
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
    DWORD lastErr = ERROR_SUCCESS;

    if (ctx.config.dryRun) {
        rawHandle = ::CreateFileW(fullPath.c_str(), READ_CONTROL | ACCESS_SYSTEM_SECURITY,
                                  shareFlags, nullptr, OPEN_EXISTING, openFlags, nullptr);
        if (rawHandle != INVALID_HANDLE_VALUE) {
            hasSaclAccess = true;
        } else {
            rawHandle = ::CreateFileW(fullPath.c_str(), READ_CONTROL,
                                      shareFlags, nullptr, OPEN_EXISTING, openFlags, nullptr);
            lastErr = ::GetLastError();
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
            lastErr = ::GetLastError();
        }
    }

    if (rawHandle == INVALID_HANDLE_VALUE) {
        if (lastErr == ERROR_SHARING_VIOLATION && IsKnownLockedSystemFile(fullPath)) {
            ctx.logger.Debug(L"Skipping kernel-locked system file: " + fullPath);
            return;
        }
        ctx.logger.Error(L"NTFS open failed (error " + std::to_wstring(lastErr) + L"): " + fullPath);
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
        const DWORD err = ::GetLastError();
        ctx.logger.Error(L"GetKernelObjectSecurity size query failed (error " + std::to_wstring(err) + L"): " + fullPath);
        ++ctx.stats.errorsEncountered;
        return;
    }

    std::vector<std::uint8_t> sdBuf(sdSize);
    if (!::GetKernelObjectSecurity(fileGuard.get(), reqInfo, sdBuf.data(), sdSize, &sdSize)) {
        const DWORD err = ::GetLastError();
        ctx.logger.Error(L"GetKernelObjectSecurity read failed (error " + std::to_wstring(err) + L"): " + fullPath);
        ++ctx.stats.errorsEncountered;
        return;
    }

    auto rewritten = SecurityDescriptorRewriter::Rewrite(
        sdBuf.data(), ctx.oldMachineSid, ctx.newMachineSid);
    if (!rewritten.ok) {
        ctx.logger.Error(L"SecurityDescriptorRewriter failed on: " + fullPath);
        ++ctx.stats.errorsEncountered;
        return;
    }
    if (!rewritten.modified) {
        return;
    }

    if (!ctx.config.dryRun) {
        // SetKernelObjectSecurity updates only this object's SD without quadratic subtree propagation.
        if (!::SetKernelObjectSecurity(fileGuard.get(), rewritten.changedInfo, rewritten.selfRelativeSd.data())) {
            const DWORD err = ::GetLastError();
            ctx.logger.Error(L"SetKernelObjectSecurity failed (error " + std::to_wstring(err) + L"): " + fullPath);
            ++ctx.stats.errorsEncountered;
            return;
        }
    }
    ++ctx.stats.ntfsAclsUpdated;
}

void NtfsAclMutator::ProcessDirectoryTree(const std::wstring& rootPath, MutationContext& ctx) {
    std::wstring base = rootPath;
    if (base.size() >= 2 && base[1] == L':' && base.rfind(L"\\\\?\\", 0) != 0) {
        base = L"\\\\?\\" + base;
    }
    while (base.size() > 7 && base.back() == L'\\') {
        base.pop_back();
    }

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
            const DWORD err = ::GetLastError();
            if (err != ERROR_FILE_NOT_FOUND && err != ERROR_NO_MORE_FILES) {
                ctx.logger.Error(L"Directory enumeration failed (error " + std::to_wstring(err) + L"): " + currentDir);
                ++ctx.stats.errorsEncountered;
            }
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
            if (isDir) {
                // Only skip name-surrogate reparse points (junctions, symlinks, mount points).
                // Descend into OneDrive / cloud-file and deduplicated directories.
                if (!ShouldSkipReparseDirectory(fd.dwFileAttributes, fd.dwReserved0)) {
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
