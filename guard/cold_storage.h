#pragma once

#include "guard_common.h"

#include <array>
#include <cstdint>
#include <string>

namespace guard {

struct ColdDataSnapshot {
    std::array<uint8_t, 32> sha256{};
    bool valid = false;

    bool operator==(const ColdDataSnapshot& other) const noexcept {
        return valid == other.valid && sha256 == other.sha256;
    }
    bool operator!=(const ColdDataSnapshot& other) const noexcept {
        return !(*this == other);
    }
};

struct FileSha256Digest {
    std::array<uint8_t, 32> sha256{};
    bool valid = false;

    bool operator==(const FileSha256Digest& other) const noexcept {
        return valid == other.valid && sha256 == other.sha256;
    }
    bool operator!=(const FileSha256Digest& other) const noexcept {
        return !(*this == other);
    }
};

// Computes the raw SHA-256 digest of a regular file at `file_path`
// using read-only file access and CryptoAPI SHA-256 (zero extra DLL imports).
bool ComputeFileSha256(const std::wstring& file_path, FileSha256Digest& out_digest);

// Computes an aggregate SHA-256 snapshot by recursively scanning regular non-reparse
// files under `root_dir/data/` (including data.json, recovery.json, icon/ and nested
// subdirectories, flash/, etc., while excluding *.tmp / *.tmp.* and package archives).
// Uses read-only file access and CryptoAPI SHA-256 (zero extra DLL imports).
bool ComputeColdDataSnapshot(const std::wstring& root_dir, ColdDataSnapshot& out_snapshot);

// Validates that `root_dir/data/data.json` exists, is a regular non-reparse file,
// is non-empty, contains valid UTF-8 with no embedded NULs, parses as strict RFC 8259
// JSON with no trailing garbage, and has a non-empty root object containing a non-empty
// "games" object.
bool ValidateColdCatalogJson(const std::wstring& root_dir);

} // namespace guard
