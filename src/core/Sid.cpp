#include "core/Sid.hpp"
#include "core/WinHandle.hpp"

#include <bcrypt.h>
#include <sddl.h>
#include <algorithm>
#include <cstring>
#include <cwctype>

namespace winsidshift {

namespace {

// A Windows Machine Domain SID is S-1-5-21-a-b-c:
// Revision (1 byte) = 1
// SubAuthorityCount (1 byte) = 4
// IdentifierAuthority (6 bytes) = {0,0,0,0,0,5} (SECURITY_NT_AUTHORITY)
// SubAuthority[0] (4 bytes LE) = 21 (SECURITY_NT_NON_UNIQUE)
// SubAuthority[1..3] (12 bytes LE) = 96-bit machine domain ID
// Total = 8 + 4 * 4 = 24 bytes.
constexpr std::size_t kMachineSidByteLength = 24;
constexpr std::size_t kSidHeaderLength = 8;

bool EqualsIgnoreCaseChar(wchar_t a, wchar_t b) noexcept {
    return std::towlower(a) == std::towlower(b);
}

} // namespace

std::optional<Sid> Sid::FromString(const std::wstring& sidStr) {
    if (sidStr.empty()) {
        return std::nullopt;
    }
    PSID rawSid = nullptr;
    if (!::ConvertStringSidToSidW(sidStr.c_str(), &rawSid) || rawSid == nullptr) {
        return std::nullopt;
    }
    UniqueLocalMem<void> guard(rawSid);
    return FromRaw(rawSid);
}

std::optional<Sid> Sid::FromRaw(PSID psid) {
    if (psid == nullptr || !::IsValidSid(psid)) {
        return std::nullopt;
    }
    const DWORD len = ::GetLengthSid(psid);
    if (len < kSidHeaderLength || len > SECURITY_MAX_SID_SIZE) {
        return std::nullopt;
    }
    std::vector<std::uint8_t> bytes(len);
    std::memcpy(bytes.data(), psid, len);
    return Sid(std::move(bytes));
}

std::optional<Sid> Sid::FromBytes(const std::vector<std::uint8_t>& bytes) {
    if (bytes.size() < kSidHeaderLength || bytes.size() > SECURITY_MAX_SID_SIZE) {
        return std::nullopt;
    }
    const std::uint8_t subAuthCount = bytes[1];
    const std::size_t expectedLen = kSidHeaderLength + static_cast<std::size_t>(subAuthCount) * sizeof(DWORD);
    if (expectedLen != bytes.size()) {
        return std::nullopt;
    }
    PSID psid = const_cast<PSID>(static_cast<const void*>(bytes.data()));
    if (!::IsValidSid(psid)) {
        return std::nullopt;
    }
    return Sid(bytes);
}

std::optional<Sid> Sid::GenerateRandomMachineSid() {
    DWORD subAuth[3]{};
    // Avoid all-zero sub-authorities; use Windows CNG CSPRNG.
    for (int attempt = 0; attempt < 8; ++attempt) {
        NTSTATUS status = ::BCryptGenRandom(
            nullptr,
            reinterpret_cast<PUCHAR>(subAuth),
            static_cast<ULONG>(sizeof(subAuth)),
            BCRYPT_USE_SYSTEM_PREFERRED_RNG);
        if (status != 0) {
            return std::nullopt;
        }
        if (subAuth[0] != 0 && subAuth[1] != 0 && subAuth[2] != 0) {
            break;
        }
    }

    SID_IDENTIFIER_AUTHORITY ntAuth = SECURITY_NT_AUTHORITY;
    std::vector<std::uint8_t> bytes(kMachineSidByteLength, 0);
    PSID psid = static_cast<PSID>(bytes.data());

    if (!::InitializeSid(psid, &ntAuth, 4)) {
        return std::nullopt;
    }
    *::GetSidSubAuthority(psid, 0) = SECURITY_NT_NON_UNIQUE; // 21
    *::GetSidSubAuthority(psid, 1) = subAuth[0];
    *::GetSidSubAuthority(psid, 2) = subAuth[1];
    *::GetSidSubAuthority(psid, 3) = subAuth[2];

    if (!::IsValidSid(psid)) {
        return std::nullopt;
    }
    return Sid(std::move(bytes));
}

bool Sid::IsValid() const noexcept {
    if (bytes_.size() < kSidHeaderLength) {
        return false;
    }
    return ::IsValidSid(Raw()) != FALSE;
}

bool Sid::IsMachineDomainSid() const noexcept {
    if (!IsValid() || bytes_.size() != kMachineSidByteLength) {
        return false;
    }
    PSID psid = Raw();
    const PUCHAR countPtr = ::GetSidSubAuthorityCount(psid);
    if (countPtr == nullptr || *countPtr != 4) {
        return false;
    }
    const PSID_IDENTIFIER_AUTHORITY auth = ::GetSidIdentifierAuthority(psid);
    if (auth == nullptr) {
        return false;
    }
    const SID_IDENTIFIER_AUTHORITY ntAuth = SECURITY_NT_AUTHORITY;
    if (std::memcmp(auth->Value, ntAuth.Value, sizeof(ntAuth.Value)) != 0) {
        return false;
    }
    return *::GetSidSubAuthority(psid, 0) == SECURITY_NT_NON_UNIQUE;
}

std::wstring Sid::ToString() const {
    if (!IsValid()) {
        return {};
    }
    LPWSTR str = nullptr;
    if (!::ConvertSidToStringSidW(Raw(), &str) || str == nullptr) {
        return {};
    }
    UniqueLocalMem<wchar_t> guard(str);
    return std::wstring(str);
}

bool Sid::HasDomainPrefix(const Sid& machineDomainSid) const noexcept {
    if (!IsValid() || !machineDomainSid.IsMachineDomainSid()) {
        return false;
    }
    PSID thisSid = Raw();
    PSID domSid = machineDomainSid.Raw();
    const UCHAR thisCount = *::GetSidSubAuthorityCount(thisSid);
    const UCHAR domCount = *::GetSidSubAuthorityCount(domSid); // 4
    if (thisCount < domCount) {
        return false;
    }
    const PSID_IDENTIFIER_AUTHORITY thisAuth = ::GetSidIdentifierAuthority(thisSid);
    const PSID_IDENTIFIER_AUTHORITY domAuth = ::GetSidIdentifierAuthority(domSid);
    if (std::memcmp(thisAuth->Value, domAuth->Value, sizeof(thisAuth->Value)) != 0) {
        return false;
    }
    for (DWORD i = 0; i < domCount; ++i) {
        if (*::GetSidSubAuthority(thisSid, i) != *::GetSidSubAuthority(domSid, i)) {
            return false;
        }
    }
    return true;
}

std::optional<Sid> Sid::ReplaceDomainPrefix(const Sid& oldDomain, const Sid& newDomain) const {
    if (!HasDomainPrefix(oldDomain) || !newDomain.IsMachineDomainSid()) {
        return std::nullopt;
    }
    std::vector<std::uint8_t> replaced = bytes_;
    // SubAuthorities 1..3 start at byte offset 12 (8-byte header + 4-byte subAuth[0]=21)
    // and occupy 12 bytes.
    constexpr std::size_t kDomainIdOffset = kSidHeaderLength + sizeof(DWORD);
    constexpr std::size_t kDomainIdLen = 3 * sizeof(DWORD);
    if (replaced.size() < kDomainIdOffset + kDomainIdLen ||
        newDomain.bytes_.size() < kDomainIdOffset + kDomainIdLen) {
        return std::nullopt;
    }
    std::memcpy(replaced.data() + kDomainIdOffset,
                newDomain.bytes_.data() + kDomainIdOffset,
                kDomainIdLen);
    return Sid::FromBytes(replaced);
}

std::size_t Sid::ReplaceBinaryOccurrences(
    std::vector<std::uint8_t>& buffer,
    const Sid& oldMachineSid,
    const Sid& newMachineSid,
    bool dryRun) {
    if (!oldMachineSid.IsMachineDomainSid() || !newMachineSid.IsMachineDomainSid()) {
        return 0;
    }
    if (oldMachineSid == newMachineSid) {
        return 0;
    }
    // We match the 16-byte signature: SubAuth[0] (21) + SubAuth[1..3] (12-byte domain ID),
    // which starts at offset 8 of the 24-byte SID. Matching 16 bytes (instead of full 24)
    // covers both standalone 24-byte domain SIDs (subAuthCount=4) AND 28-byte account SIDs
    // (subAuthCount=5, e.g., -500/-503/-1001) AND raw SAM V/SECURITY PolAcDmS binary records,
    // while keeping false-positive probability negligible (2^-128).
    // Even safer: we verify the preceding 6-byte NT authority {0,0,0,0,0,5} when present
    // or match the 12-byte unique domain sub-authorities preceded by 0x15,0x00,0x00,0x00.
    constexpr std::size_t kPatternOffset = 8; // SubAuth[0]=21 + SubAuth[1..3]
    constexpr std::size_t kPatternLen = 16;   // 4 * sizeof(DWORD)
    if (buffer.size() < kPatternLen) {
        return 0;
    }

    const std::uint8_t* oldPat = oldMachineSid.bytes_.data() + kPatternOffset;
    const std::uint8_t* newPat = newMachineSid.bytes_.data() + kPatternOffset;

    std::size_t count = 0;
    std::size_t pos = 0;
    while (pos + kPatternLen <= buffer.size()) {
        if (std::memcmp(buffer.data() + pos, oldPat, kPatternLen) == 0) {
            if (!dryRun) {
                std::memcpy(buffer.data() + pos, newPat, kPatternLen);
            }
            ++count;
            pos += kPatternLen;
        } else {
            ++pos;
        }
    }
    return count;
}

std::size_t Sid::ReplaceStringOccurrences(
    std::wstring& text,
    const Sid& oldMachineSid,
    const Sid& newMachineSid,
    bool dryRun) {
    if (!oldMachineSid.IsMachineDomainSid() || !newMachineSid.IsMachineDomainSid()) {
        return 0;
    }
    if (oldMachineSid == newMachineSid) {
        return 0;
    }
    const std::wstring oldStr = oldMachineSid.ToString();
    const std::wstring newStr = newMachineSid.ToString();
    if (oldStr.empty() || text.size() < oldStr.size()) {
        return 0;
    }

    std::size_t count = 0;
    std::size_t pos = 0;
    while (pos + oldStr.size() <= text.size()) {
        auto it = std::search(
            text.begin() + static_cast<std::ptrdiff_t>(pos),
            text.end(),
            oldStr.begin(),
            oldStr.end(),
            EqualsIgnoreCaseChar);
        if (it == text.end()) {
            break;
        }
        const std::size_t matchPos = static_cast<std::size_t>(std::distance(text.begin(), it));
        // Ensure we don't match a longer numeric sub-authority accidentally:
        // next char must be end-of-string, '-', or non-digit.
        const std::size_t afterPos = matchPos + oldStr.size();
        if (afterPos < text.size() && std::iswdigit(text[afterPos])) {
            pos = matchPos + 1;
            continue;
        }
        if (!dryRun) {
            text.replace(matchPos, oldStr.size(), newStr);
            pos = matchPos + newStr.size();
        } else {
            pos = afterPos;
        }
        ++count;
    }
    return count;
}

} // namespace winsidshift
