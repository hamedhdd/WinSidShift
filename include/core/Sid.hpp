#pragma once

#include <windows.h>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace winsidshift {

// Immutable value object representing a Windows Security Identifier (SID).
// Provides safe binary storage, canonical string conversion, CSPRNG machine SID
// generation, domain-prefix matching, RID-preserving replacement, and byte-level
// buffer scanning/replacement.
class Sid {
public:
    Sid() = default;

    static std::optional<Sid> FromString(const std::wstring& sidStr);
    static std::optional<Sid> FromRaw(PSID psid);
    static std::optional<Sid> FromBytes(const std::vector<std::uint8_t>& bytes);

    // Generates a cryptographically random Windows Machine SID:
    // S-1-5-21-<rand32>-<rand32>-<rand32> using Windows CNG (BCryptGenRandom).
    static std::optional<Sid> GenerateRandomMachineSid();

    bool IsValid() const noexcept;
    bool IsMachineDomainSid() const noexcept; // S-1-5-21-a-b-c (exactly 4 sub-authorities)

    const std::vector<std::uint8_t>& Bytes() const noexcept { return bytes_; }
    PSID Raw() const noexcept {
        return bytes_.empty() ? nullptr : const_cast<PSID>(static_cast<const void*>(bytes_.data()));
    }
    std::wstring ToString() const;

    // Returns true if this SID equals machineDomainSid or starts with machineDomainSid
    // followed by one or more RIDs (e.g., S-1-5-21-a-b-c-500).
    bool HasDomainPrefix(const Sid& machineDomainSid) const noexcept;

    // If this SID has prefix oldDomain, returns a new SID with newDomain + preserved trailing RIDs.
    std::optional<Sid> ReplaceDomainPrefix(const Sid& oldDomain, const Sid& newDomain) const;

    // Replaces all occurrences of the binary representation of oldMachineSid's
    // 12-byte domain sub-authorities (prefixed by S-1-5-21 authority header) inside
    // an arbitrary binary buffer (e.g., SAM V value, SECURITY PolAcDmS, embedded SIDs).
    // Returns the number of replacements performed.
    static std::size_t ReplaceBinaryOccurrences(
        std::vector<std::uint8_t>& buffer,
        const Sid& oldMachineSid,
        const Sid& newMachineSid,
        bool dryRun = false);

    // Replaces all occurrences of oldMachineSid's string form (case-insensitive) in text.
    static std::size_t ReplaceStringOccurrences(
        std::wstring& text,
        const Sid& oldMachineSid,
        const Sid& newMachineSid,
        bool dryRun = false);

    bool operator==(const Sid& other) const noexcept { return bytes_ == other.bytes_; }
    bool operator!=(const Sid& other) const noexcept { return bytes_ != other.bytes_; }

private:
    explicit Sid(std::vector<std::uint8_t> bytes) : bytes_(std::move(bytes)) {}
    std::vector<std::uint8_t> bytes_;
};

} // namespace winsidshift
