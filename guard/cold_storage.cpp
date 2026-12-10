#include "guard_common.h"
#include "cold_storage.h"

#include <wincrypt.h>
#include <algorithm>
#include <cstdint>
#include <cstring>
#include <string>
#include <unordered_set>
#include <vector>

namespace guard {

namespace {

constexpr char kPkgMagicV1[8] = {'C', '4', '9', '9', 'P', 'K', 'G', '1'};
constexpr char kPkgMagicV2[8] = {'C', '4', '9', '9', 'P', 'K', 'G', '2'};
constexpr size_t kSha256Size = 32;
constexpr wchar_t kPkgFileName[] = L"launcher.pkg";
constexpr wchar_t kTargetExeName[] = L"Clean4399Launcher.exe";
constexpr wchar_t kDataDirName[] = L"data";
constexpr uint32_t kMaxFileCount = 65536;
constexpr uint32_t kMaxRelPathBytes = 4096;
constexpr uint64_t kMaxTotalExtractedBytes = 512ULL * 1024ULL * 1024ULL; // 512 MiB cap
constexpr uint64_t kMaxEntryMetadataBytes =
    sizeof(uint32_t) + static_cast<uint64_t>(kMaxRelPathBytes) + sizeof(uint64_t);
constexpr uint64_t kMaxPkgFileBytes =
    sizeof(kPkgMagicV2) + sizeof(uint32_t) + kSha256Size +
    kMaxTotalExtractedBytes +
    static_cast<uint64_t>(kMaxFileCount) * kMaxEntryMetadataBytes;
constexpr DWORD kIoChunkSize = 1024 * 1024;
constexpr int kMaxPackRecursionDepth = 64;
constexpr size_t kMaxRelPathSegments = 64; // Matches pack (depth 1..63 -> max 64 segments) and cleanup (depth 0..63 -> max 64 segments)

struct ScopedHandle {
    HANDLE h = INVALID_HANDLE_VALUE;

    ScopedHandle() = default;
    explicit ScopedHandle(HANDLE handle) : h(handle) {}
    ~ScopedHandle() { Reset(); }

    ScopedHandle(const ScopedHandle&) = delete;
    ScopedHandle& operator=(const ScopedHandle&) = delete;

    void Reset(HANDLE new_handle = INVALID_HANDLE_VALUE) {
        if (h != INVALID_HANDLE_VALUE && h != nullptr) {
            CloseHandle(h);
        }
        h = new_handle;
    }

    bool Valid() const { return h != INVALID_HANDLE_VALUE && h != nullptr; }
};

// Marks an open file handle (opened with DELETE access) for deletion and closes it,
// avoiding path-based DeleteFileW TOCTOU on failure cleanup paths.
void DeleteByHandleAndClose(HANDLE& h) noexcept {
    if (h != INVALID_HANDLE_VALUE && h != nullptr) {
        FILE_DISPOSITION_INFO disp = {};
        disp.DeleteFile = TRUE;
        SetFileInformationByHandle(h, FileDispositionInfo, &disp, sizeof(disp));
        CloseHandle(h);
        h = INVALID_HANDLE_VALUE;
    }
}

struct ScopedDeleteOnExit {
    HANDLE& handle;
    bool armed = true;

    explicit ScopedDeleteOnExit(HANDLE& h) noexcept : handle(h) {}
    ~ScopedDeleteOnExit() noexcept {
        if (armed) {
            DeleteByHandleAndClose(handle);
        }
    }

    ScopedDeleteOnExit(const ScopedDeleteOnExit&) = delete;
    ScopedDeleteOnExit& operator=(const ScopedDeleteOnExit&) = delete;

    void Disarm() noexcept { armed = false; }
};

struct ScopedFindHandle {
    HANDLE h = INVALID_HANDLE_VALUE;

    ScopedFindHandle() = default;
    explicit ScopedFindHandle(HANDLE handle) : h(handle) {}
    ~ScopedFindHandle() {
        if (h != INVALID_HANDLE_VALUE) {
            FindClose(h);
        }
    }

    ScopedFindHandle(const ScopedFindHandle&) = delete;
    ScopedFindHandle& operator=(const ScopedFindHandle&) = delete;

    bool Valid() const { return h != INVALID_HANDLE_VALUE; }
};

// Streaming SHA-256 helper backed solely by ADVAPI32.dll CryptoAPI (zero new DLL imports).
class Sha256Hasher {
public:
    Sha256Hasher() = default;
    ~Sha256Hasher() { Reset(); }

    Sha256Hasher(const Sha256Hasher&) = delete;
    Sha256Hasher& operator=(const Sha256Hasher&) = delete;

    bool Init() {
        Reset();
        if (!CryptAcquireContextW(&prov_, nullptr, nullptr, PROV_RSA_AES, CRYPT_VERIFYCONTEXT)) {
            if (!CryptAcquireContextW(&prov_, nullptr, MS_ENH_RSA_AES_PROV_W, PROV_RSA_AES, CRYPT_VERIFYCONTEXT)) {
                prov_ = 0;
                return false;
            }
        }
        if (!CryptCreateHash(prov_, CALG_SHA_256, 0, 0, &hash_)) {
            hash_ = 0;
            Reset();
            return false;
        }
        return true;
    }

    bool Update(const void* data, size_t size) {
        if (!hash_) {
            return false;
        }
        const uint8_t* ptr = static_cast<const uint8_t*>(data);
        size_t remaining = size;
        while (remaining > 0) {
            DWORD chunk = remaining > kIoChunkSize ? kIoChunkSize : static_cast<DWORD>(remaining);
            if (!CryptHashData(hash_, ptr, chunk, 0)) {
                return false;
            }
            ptr += chunk;
            remaining -= chunk;
        }
        return true;
    }

    bool Finalize(uint8_t out_digest[kSha256Size]) {
        if (!hash_) {
            return false;
        }
        DWORD digest_len = static_cast<DWORD>(kSha256Size);
        if (!CryptGetHashParam(hash_, HP_HASHVAL, out_digest, &digest_len, 0) ||
            digest_len != kSha256Size) {
            return false;
        }
        return true;
    }

    void Reset() {
        if (hash_) {
            CryptDestroyHash(hash_);
            hash_ = 0;
        }
        if (prov_) {
            CryptReleaseContext(prov_, 0);
            prov_ = 0;
        }
    }

private:
    HCRYPTPROV prov_ = 0;
    HCRYPTHASH hash_ = 0;
};

bool ConstantTimeEquals(const uint8_t* a, const uint8_t* b, size_t len) {
    uint8_t diff = 0;
    for (size_t i = 0; i < len; ++i) {
        diff |= static_cast<uint8_t>(a[i] ^ b[i]);
    }
    return diff == 0;
}

std::wstring GetParentDir(const std::wstring& path) {
    if (path.empty()) {
        return L"";
    }
    std::wstring trimmed = TrimTrailingSeparators(path);
    if (trimmed.size() == 3 && trimmed[1] == L':' && (trimmed[2] == L'\\' || trimmed[2] == L'/')) {
        return trimmed;
    }
    size_t pos = trimmed.find_last_of(L"\\/");
    if (pos == std::wstring::npos) {
        return L"";
    }
    if (pos == 2 && trimmed.size() >= 3 && trimmed[1] == L':') {
        return trimmed.substr(0, 3);
    }
    if (pos == 0) {
        return trimmed.substr(0, 1);
    }
    return trimmed.substr(0, pos);
}

std::wstring FoldPathCaseInvariantW(const std::wstring& text) {
    if (text.empty()) {
        return L"";
    }
    if (text.size() <= static_cast<size_t>(0x7fffffff)) {
        const int src_len = static_cast<int>(text.size());
        int needed = LCMapStringEx(
            LOCALE_NAME_INVARIANT,
            LCMAP_UPPERCASE,
            text.c_str(),
            src_len,
            nullptr,
            0,
            nullptr,
            nullptr,
            0);
        if (needed > 0) {
            std::wstring out(static_cast<size_t>(needed), L'\0');
            int written = LCMapStringEx(
                LOCALE_NAME_INVARIANT,
                LCMAP_UPPERCASE,
                text.c_str(),
                src_len,
                &out[0],
                needed,
                nullptr,
                nullptr,
                0);
            if (written > 0 && written <= needed) {
                out.resize(static_cast<size_t>(written));
                return out;
            }
        }
    }
    std::wstring fallback = text;
    CharUpperBuffW(&fallback[0], static_cast<DWORD>(fallback.size()));
    return fallback;
}

bool EqualsIgnoreCase(const std::wstring& a, const std::wstring& b) {
    if (a.size() != b.size()) return false;
    return CompareStringOrdinal(
               a.c_str(), static_cast<int>(a.size()),
               b.c_str(), static_cast<int>(b.size()),
               TRUE) == CSTR_EQUAL;
}

bool EndsWithIgnoreCase(const std::wstring& str, const std::wstring& suffix) {
    if (str.size() < suffix.size()) return false;
    return CompareStringOrdinal(
               str.c_str() + (str.size() - suffix.size()), static_cast<int>(suffix.size()),
               suffix.c_str(), static_cast<int>(suffix.size()),
               TRUE) == CSTR_EQUAL;
}

// Matches transient temp files such as "*.tmp" or "*.tmp.*" (e.g. "data.json.tmp.1234").
bool IsTempFileName(const std::wstring& name) {
    if (EndsWithIgnoreCase(name, L".tmp")) {
        return true;
    }
    const std::wstring upper = FoldPathCaseInvariantW(name);
    return upper.find(L".TMP.") != std::wstring::npos;
}

bool GetNormalizedFullPath(const std::wstring& path, std::wstring& out_full) {
    if (path.empty()) return false;
    DWORD needed = GetFullPathNameW(path.c_str(), 0, nullptr, nullptr);
    if (needed == 0) return false;
    std::wstring buf(needed, L'\0');
    DWORD written = GetFullPathNameW(path.c_str(), needed, &buf[0], nullptr);
    if (written == 0 || written >= needed) return false;
    buf.resize(written);
    out_full = TrimTrailingSeparators(std::move(buf));
    return true;
}

bool CreateDirectoriesRecursive(const std::wstring& dir_path) {
    if (dir_path.empty()) return false;
    std::wstring cleaned = TrimTrailingSeparators(dir_path);
    if (cleaned.empty()) return false;

    const std::wstring ext_cleaned = ToExtendedLengthPath(cleaned);
    DWORD attrs = GetFileAttributesW(ext_cleaned.c_str());
    if (attrs != INVALID_FILE_ATTRIBUTES) {
        return (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0 &&
               (attrs & FILE_ATTRIBUTE_REPARSE_POINT) == 0;
    }

    std::wstring parent = GetParentDir(cleaned);
    if (!parent.empty() && parent != cleaned) {
        if (!CreateDirectoriesRecursive(parent)) {
            return false;
        }
    }

    if (CreateDirectoryW(ext_cleaned.c_str(), nullptr)) {
        return true;
    }
    DWORD err = GetLastError();
    if (err == ERROR_ALREADY_EXISTS) {
        attrs = GetFileAttributesW(ext_cleaned.c_str());
        return attrs != INVALID_FILE_ATTRIBUTES &&
               (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0 &&
               (attrs & FILE_ATTRIBUTE_REPARSE_POINT) == 0;
    }
    return false;
}

bool WideToUtf8(const std::wstring& wide, std::string& out_utf8) {
    out_utf8.clear();
    if (wide.empty()) return true;
    int needed = WideCharToMultiByte(
        CP_UTF8, WC_ERR_INVALID_CHARS,
        wide.data(), static_cast<int>(wide.size()),
        nullptr, 0, nullptr, nullptr);
    if (needed <= 0) return false;
    out_utf8.resize(static_cast<size_t>(needed));
    int written = WideCharToMultiByte(
        CP_UTF8, WC_ERR_INVALID_CHARS,
        wide.data(), static_cast<int>(wide.size()),
        &out_utf8[0], needed, nullptr, nullptr);
    if (written != needed) {
        out_utf8.clear();
        return false;
    }
    return true;
}

bool Utf8ToWide(const std::string& utf8, std::wstring& out_wide) {
    out_wide.clear();
    if (utf8.empty()) return true;
    int needed = MultiByteToWideChar(
        CP_UTF8, MB_ERR_INVALID_CHARS,
        utf8.data(), static_cast<int>(utf8.size()),
        nullptr, 0);
    if (needed <= 0) return false;
    out_wide.resize(static_cast<size_t>(needed));
    int written = MultiByteToWideChar(
        CP_UTF8, MB_ERR_INVALID_CHARS,
        utf8.data(), static_cast<int>(utf8.size()),
        &out_wide[0], needed);
    if (written != needed) {
        out_wide.clear();
        return false;
    }
    return true;
}

bool WriteAll(HANDLE h, const void* data, size_t size, Sha256Hasher* hasher = nullptr) {
    const uint8_t* ptr = static_cast<const uint8_t*>(data);
    size_t remaining = size;
    while (remaining > 0) {
        DWORD to_write = remaining > kIoChunkSize ? kIoChunkSize : static_cast<DWORD>(remaining);
        DWORD written = 0;
        if (!WriteFile(h, ptr, to_write, &written, nullptr) || written == 0) {
            return false;
        }
        if (hasher && !hasher->Update(ptr, written)) {
            return false;
        }
        ptr += written;
        remaining -= written;
    }
    return true;
}

bool ReadAll(HANDLE h, void* data, size_t size) {
    uint8_t* ptr = static_cast<uint8_t*>(data);
    size_t remaining = size;
    while (remaining > 0) {
        DWORD to_read = remaining > kIoChunkSize ? kIoChunkSize : static_cast<DWORD>(remaining);
        DWORD read_bytes = 0;
        if (!ReadFile(h, ptr, to_read, &read_bytes, nullptr) || read_bytes == 0) {
            return false;
        }
        ptr += read_bytes;
        remaining -= read_bytes;
    }
    return true;
}

bool WriteU32LE(HANDLE h, uint32_t value, Sha256Hasher* hasher = nullptr) {
    uint8_t buf[4] = {
        static_cast<uint8_t>(value & 0xFFu),
        static_cast<uint8_t>((value >> 8) & 0xFFu),
        static_cast<uint8_t>((value >> 16) & 0xFFu),
        static_cast<uint8_t>((value >> 24) & 0xFFu),
    };
    return WriteAll(h, buf, sizeof(buf), hasher);
}

bool ReadU32LE(HANDLE h, uint32_t& out_value) {
    uint8_t buf[4] = {};
    if (!ReadAll(h, buf, sizeof(buf))) return false;
    out_value = static_cast<uint32_t>(buf[0]) |
                (static_cast<uint32_t>(buf[1]) << 8) |
                (static_cast<uint32_t>(buf[2]) << 16) |
                (static_cast<uint32_t>(buf[3]) << 24);
    return true;
}

bool WriteU64LE(HANDLE h, uint64_t value, Sha256Hasher* hasher = nullptr) {
    uint8_t buf[8] = {
        static_cast<uint8_t>(value & 0xFFu),
        static_cast<uint8_t>((value >> 8) & 0xFFu),
        static_cast<uint8_t>((value >> 16) & 0xFFu),
        static_cast<uint8_t>((value >> 24) & 0xFFu),
        static_cast<uint8_t>((value >> 32) & 0xFFu),
        static_cast<uint8_t>((value >> 40) & 0xFFu),
        static_cast<uint8_t>((value >> 48) & 0xFFu),
        static_cast<uint8_t>((value >> 56) & 0xFFu),
    };
    return WriteAll(h, buf, sizeof(buf), hasher);
}

bool ReadU64LE(HANDLE h, uint64_t& out_value) {
    uint8_t buf[8] = {};
    if (!ReadAll(h, buf, sizeof(buf))) return false;
    out_value = static_cast<uint64_t>(buf[0]) |
                (static_cast<uint64_t>(buf[1]) << 8) |
                (static_cast<uint64_t>(buf[2]) << 16) |
                (static_cast<uint64_t>(buf[3]) << 24) |
                (static_cast<uint64_t>(buf[4]) << 32) |
                (static_cast<uint64_t>(buf[5]) << 40) |
                (static_cast<uint64_t>(buf[6]) << 48) |
                (static_cast<uint64_t>(buf[7]) << 56);
    return true;
}

bool CopyStreamBytes(HANDLE src, HANDLE dst, uint64_t total_bytes, std::vector<uint8_t>& buffer, Sha256Hasher* hasher = nullptr) {
    uint64_t remaining = total_bytes;
    while (remaining > 0) {
        size_t chunk = remaining > buffer.size() ? buffer.size() : static_cast<size_t>(remaining);
        if (!ReadAll(src, buffer.data(), chunk)) {
            return false;
        }
        if (!WriteAll(dst, buffer.data(), chunk, hasher)) {
            return false;
        }
        remaining -= chunk;
    }
    return true;
}

bool VerifyPackageV2Digest(HANDLE pkg_file, const char magic[8], uint64_t payload_size, std::vector<uint8_t>& io_buffer) {
    if (payload_size < 12) {
        return false;
    }

    Sha256Hasher hasher;
    if (!hasher.Init() || !hasher.Update(magic, 8)) {
        return false;
    }

    uint64_t remaining = payload_size - 8;
    while (remaining > 0) {
        size_t chunk = remaining > io_buffer.size() ? io_buffer.size() : static_cast<size_t>(remaining);
        if (!ReadAll(pkg_file, io_buffer.data(), chunk)) {
            return false;
        }
        if (!hasher.Update(io_buffer.data(), chunk)) {
            return false;
        }
        remaining -= chunk;
    }

    uint8_t expected_digest[kSha256Size] = {};
    if (!ReadAll(pkg_file, expected_digest, sizeof(expected_digest))) {
        return false;
    }

    uint8_t actual_digest[kSha256Size] = {};
    if (!hasher.Finalize(actual_digest)) {
        return false;
    }

    if (!ConstantTimeEquals(actual_digest, expected_digest, kSha256Size)) {
        return false;
    }

    // Rewind back to byte 8 (immediately after magic) for extraction.
    LARGE_INTEGER rewind_pos = {};
    rewind_pos.QuadPart = 8;
    return SetFilePointerEx(pkg_file, rewind_pos, nullptr, FILE_BEGIN) != FALSE;
}

// Rejects Windows reserved DOS device names (CON, PRN, AUX, NUL, COM1..COM9, LPT1..LPT9)
// with or without file extensions (e.g. "CON.txt", "nul.exe").
bool IsReservedWindowsDeviceName(const std::wstring& segment) {
    size_t dot_pos = segment.find(L'.');
    std::wstring stem = (dot_pos == std::wstring::npos) ? segment : segment.substr(0, dot_pos);
    while (!stem.empty() && stem.back() == L' ') {
        stem.pop_back();
    }
    if (stem.size() < 3 || stem.size() > 4) {
        return false;
    }

    std::wstring upper;
    upper.reserve(stem.size());
    for (wchar_t ch : stem) {
        if (ch > 0x7F) {
            return false;
        }
        if (ch >= L'a' && ch <= L'z') {
            ch = static_cast<wchar_t>(ch - (L'a' - L'A'));
        }
        upper.push_back(ch);
    }

    if (upper == L"CON" || upper == L"PRN" || upper == L"AUX" || upper == L"NUL") {
        return true;
    }
    if (upper.size() == 4) {
        wchar_t digit = upper[3];
        if (digit >= L'1' && digit <= L'9') {
            if (upper.compare(0, 3, L"COM") == 0 || upper.compare(0, 3, L"LPT") == 0) {
                return true;
            }
        }
    }
    return false;
}

// Validates that a relative UTF-8 path from the package is strictly relative,
// contains no path traversal (".."), no drive letter or ADS (':'), no leading/trailing
// slashes, no Windows reserved device names, and no illegal Windows filename characters.
// Outputs a normalized wide relative path using '\\' separators.
bool ValidateAndNormalizeRelPath(const std::string& rel_utf8, std::wstring& out_rel_wide) {
    out_rel_wide.clear();
    if (rel_utf8.empty() || rel_utf8.size() > kMaxRelPathBytes) {
        return false;
    }

    // Reject embedded NULs or absolute prefixes.
    if (rel_utf8.find('\0') != std::string::npos) {
        return false;
    }
    if (rel_utf8[0] == '/' || rel_utf8[0] == '\\') {
        return false;
    }

    std::wstring wide;
    if (!Utf8ToWide(rel_utf8, wide) || wide.empty()) {
        return false;
    }

    std::wstring normalized;
    normalized.reserve(wide.size());

    size_t start = 0;
    size_t segment_count = 0;
    while (start <= wide.size()) {
        size_t sep = wide.find_first_of(L"/\\", start);
        size_t end = (sep == std::wstring::npos) ? wide.size() : sep;
        std::wstring segment = wide.substr(start, end - start);

        // Reject empty segments (e.g., "a//b" or trailing "/"), ".", and "..".
        if (segment.empty() || segment == L"." || segment == L"..") {
            return false;
        }

        // Enforce max 64 path segments so pack, extract, and session cleanup
        // (depth 0..63 -> max 64 segments) enforce the exact same limit.
        ++segment_count;
        if (segment_count > kMaxRelPathSegments) {
            return false;
        }

        // Reject Windows invalid characters, control characters, and ':' (drive/ADS).
        for (wchar_t ch : segment) {
            if (ch < 0x20 || ch == L':' || ch == L'*' || ch == L'?' ||
                ch == L'"' || ch == L'<' || ch == L'>' || ch == L'|') {
                return false;
            }
        }

        // Reject segments ending with space or dot on Windows.
        if (segment.back() == L' ' || segment.back() == L'.') {
            return false;
        }

        // Reject Windows reserved device names in any path component.
        if (IsReservedWindowsDeviceName(segment)) {
            return false;
        }

        if (!normalized.empty()) {
            normalized.push_back(L'\\');
        }
        normalized.append(segment);

        if (sep == std::wstring::npos) {
            break;
        }
        start = sep + 1;
    }

    if (normalized.empty()) {
        return false;
    }

    out_rel_wide = std::move(normalized);
    return true;
}

// Strict extract whitelist symmetric with packing:
// ONLY allow top-level Clean4399Launcher.exe and files inside data\.
// Rejects any other top-level DLL/EXE (e.g. winhttp.dll) to block DLL sideloading.
bool IsAllowedExtractRelPath(const std::wstring& rel_wide) {
    const size_t first_sep = rel_wide.find(L'\\');
    if (first_sep == std::wstring::npos) {
        return EqualsIgnoreCase(rel_wide, kTargetExeName);
    }
    return first_sep == 4 &&
           CompareStringOrdinal(rel_wide.c_str(), 4, kDataDirName, 4, TRUE) == CSTR_EQUAL &&
           rel_wide.size() > 5;
}

bool IsPathInsideDirectory(const std::wstring& base_full, const std::wstring& target_full) {
    if (base_full.empty() || target_full.size() <= base_full.size()) {
        return false;
    }
    std::wstring prefix = base_full;
    if (prefix.back() != L'\\') {
        prefix.push_back(L'\\');
    }
    if (target_full.size() <= prefix.size()) {
        return false;
    }
    return CompareStringOrdinal(
               target_full.c_str(), static_cast<int>(prefix.size()),
               prefix.c_str(), static_cast<int>(prefix.size()),
               TRUE) == CSTR_EQUAL;
}

struct PackEntry {
    std::wstring full_path;
    std::string rel_utf8; // Always uses '/' as separator
};

bool CollectFilesRecursive(const std::wstring& root_dir,
                           const std::wstring& rel_prefix_wide,
                           const std::wstring& exclude_pkg_full,
                           const std::wstring& exclude_tmp_full,
                           std::vector<PackEntry>& out_entries,
                           std::unordered_set<std::wstring>& seen_rel_paths,
                           int depth = 0) {
    if (depth >= kMaxPackRecursionDepth) {
        return false;
    }

    std::wstring current_dir = rel_prefix_wide.empty() ? root_dir : JoinPath(root_dir, rel_prefix_wide);
    std::wstring search_pattern = JoinPath(current_dir, L"*");
    const std::wstring ext_search = ToExtendedLengthPath(search_pattern);

    WIN32_FIND_DATAW fd = {};
    ScopedFindHandle find_handle(FindFirstFileW(ext_search.c_str(), &fd));
    if (!find_handle.Valid()) {
        DWORD err = GetLastError();
        return err == ERROR_FILE_NOT_FOUND;
    }

    do {
        const wchar_t* name = fd.cFileName;
        if (wcscmp(name, L".") == 0 || wcscmp(name, L"..") == 0) {
            continue;
        }

        // Skip symlinks / junctions / reparse points to avoid cycles or escaping root_dir.
        if ((fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
            continue;
        }

        std::wstring entry_rel_wide = rel_prefix_wide.empty()
                                          ? std::wstring(name)
                                          : (rel_prefix_wide + L"\\" + name);
        std::wstring entry_full = JoinPath(root_dir, entry_rel_wide);

        if ((fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) {
            if (!CollectFilesRecursive(root_dir, entry_rel_wide, exclude_pkg_full, exclude_tmp_full,
                                       out_entries, seen_rel_paths, depth + 1)) {
                return false;
            }
        } else {
            // Never pack cold-storage archives or transient *.tmp / *.tmp.* files.
            std::wstring name_w(name);
            if (EndsWithIgnoreCase(name_w, L".c4399pkg") ||
                EqualsIgnoreCase(name_w, kPkgFileName) ||
                IsTempFileName(name_w)) {
                continue;
            }

            std::wstring norm_full;
            if (GetNormalizedFullPath(entry_full, norm_full)) {
                if ((!exclude_pkg_full.empty() && EqualsIgnoreCase(norm_full, exclude_pkg_full)) ||
                    (!exclude_tmp_full.empty() && EqualsIgnoreCase(norm_full, exclude_tmp_full))) {
                    continue;
                }
            }

            if (out_entries.size() >= kMaxFileCount) {
                return false;
            }

            // Convert relative path to UTF-8 with '/' separators.
            std::wstring rel_slash = entry_rel_wide;
            std::replace(rel_slash.begin(), rel_slash.end(), L'\\', L'/');
            std::string rel_utf8;
            if (!WideToUtf8(rel_slash, rel_utf8) || rel_utf8.empty() || rel_utf8.size() > kMaxRelPathBytes) {
                return false;
            }

            // Pre-validate with unpack rules and reject case-insensitive duplicates
            // so --pack never produces an archive that fails during extraction.
            std::wstring validated_rel_wide;
            if (!ValidateAndNormalizeRelPath(rel_utf8, validated_rel_wide) ||
                !IsAllowedExtractRelPath(validated_rel_wide) ||
                !seen_rel_paths.insert(FoldPathCaseInvariantW(validated_rel_wide)).second) {
                return false;
            }

            out_entries.push_back(PackEntry{std::move(entry_full), std::move(rel_utf8)});
        }
    } while (FindNextFileW(find_handle.h, &fd));

    DWORD err = GetLastError();
    return err == ERROR_NO_MORE_FILES;
}

constexpr char kSnapshotMagic[9] = {'C', '4', '9', '9', 'S', 'N', 'A', 'P', '1'};
constexpr uint64_t kMaxCatalogJsonBytes = 32ULL * 1024ULL * 1024ULL; // 32 MiB cap
constexpr DWORD kSnapshotIoChunkSize = 64 * 1024;

struct SnapshotEntry {
    std::wstring full_path;
    std::wstring sort_key;
    std::string rel_utf8;
};

bool HashU32LE(Sha256Hasher& hasher, uint32_t value) {
    const uint8_t buf[4] = {
        static_cast<uint8_t>(value & 0xFFu),
        static_cast<uint8_t>((value >> 8) & 0xFFu),
        static_cast<uint8_t>((value >> 16) & 0xFFu),
        static_cast<uint8_t>((value >> 24) & 0xFFu),
    };
    return hasher.Update(buf, sizeof(buf));
}

bool HashU64LE(Sha256Hasher& hasher, uint64_t value) {
    const uint8_t buf[8] = {
        static_cast<uint8_t>(value & 0xFFu),
        static_cast<uint8_t>((value >> 8) & 0xFFu),
        static_cast<uint8_t>((value >> 16) & 0xFFu),
        static_cast<uint8_t>((value >> 24) & 0xFFu),
        static_cast<uint8_t>((value >> 32) & 0xFFu),
        static_cast<uint8_t>((value >> 40) & 0xFFu),
        static_cast<uint8_t>((value >> 48) & 0xFFu),
        static_cast<uint8_t>((value >> 56) & 0xFFu),
    };
    return hasher.Update(buf, sizeof(buf));
}

bool AddSnapshotFileEntry(const std::wstring& root_full,
                          const std::wstring& rel_wide,
                          std::vector<SnapshotEntry>& out_entries,
                          std::unordered_set<std::wstring>& seen_keys) {
    std::wstring rel_slash = rel_wide;
    std::replace(rel_slash.begin(), rel_slash.end(), L'\\', L'/');
    std::string rel_utf8;
    if (!WideToUtf8(rel_slash, rel_utf8) || rel_utf8.empty()) {
        return false;
    }

    std::wstring sort_key = FoldPathCaseInvariantW(rel_slash);
    if (!seen_keys.insert(sort_key).second) {
        return true;
    }

    out_entries.push_back(
        SnapshotEntry{JoinPath(root_full, rel_wide), std::move(sort_key), std::move(rel_utf8)});
    return true;
}

bool CollectDataDirForSnapshotRecursive(const std::wstring& root_full,
                                        const std::wstring& rel_dir,
                                        std::vector<SnapshotEntry>& out_entries,
                                        std::unordered_set<std::wstring>& seen_keys,
                                        int depth) {
    if (depth >= kMaxPackRecursionDepth) {
        return false;
    }

    const std::wstring current_dir = JoinPath(root_full, rel_dir);
    const std::wstring search_pattern = ToExtendedLengthPath(JoinPath(current_dir, L"*"));
    WIN32_FIND_DATAW fd = {};
    ScopedFindHandle find_handle(FindFirstFileW(search_pattern.c_str(), &fd));
    if (!find_handle.Valid()) {
        return GetLastError() == ERROR_FILE_NOT_FOUND;
    }

    do {
        const wchar_t* name = fd.cFileName;
        if (wcscmp(name, L".") == 0 || wcscmp(name, L"..") == 0) {
            continue;
        }
        // Skip symlinks / junctions / reparse points to prevent escaping root_dir or cycles.
        if ((fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
            continue;
        }

        const std::wstring entry_rel_wide = rel_dir + L"\\" + name;
        if ((fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) {
            if (!CollectDataDirForSnapshotRecursive(
                    root_full, entry_rel_wide, out_entries, seen_keys, depth + 1)) {
                return false;
            }
            continue;
        }

        const std::wstring name_w(name);
        if (IsTempFileName(name_w) ||
            EndsWithIgnoreCase(name_w, L".c4399pkg") ||
            EqualsIgnoreCase(name_w, kPkgFileName)) {
            continue;
        }

        if (out_entries.size() >= kMaxFileCount) {
            return false;
        }
        if (!AddSnapshotFileEntry(root_full, entry_rel_wide, out_entries, seen_keys)) {
            return false;
        }
    } while (FindNextFileW(find_handle.h, &fd));

    return GetLastError() == ERROR_NO_MORE_FILES;
}

class JsonCatalogValidator {
public:
    JsonCatalogValidator(const std::string& raw, size_t start_offset)
        : raw_(raw), pos_(start_offset) {}

    bool ValidateCatalogRoot() {
        SkipWs();
        if (pos_ >= raw_.size() || raw_[pos_] != '{') {
            return false;
        }
        bool root_non_empty = false;
        bool has_non_empty_games = false;
        if (!ParseObject(1, &root_non_empty, true, &has_non_empty_games)) {
            return false;
        }
        SkipWs();
        if (pos_ != raw_.size()) {
            return false;
        }
        return root_non_empty && has_non_empty_games;
    }

private:
    static constexpr int kMaxJsonDepth = 256;

    static bool IsWs(unsigned char c) noexcept {
        return c == ' ' || c == '\t' || c == '\r' || c == '\n';
    }

    static int HexValue(unsigned char c) noexcept {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
        if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
        return -1;
    }

    bool ParseHex4(uint16_t& out_unit) noexcept {
        if (raw_.size() - pos_ < 4) {
            return false;
        }
        uint16_t value = 0;
        for (int i = 0; i < 4; ++i) {
            const int digit = HexValue(static_cast<unsigned char>(raw_[pos_++]));
            if (digit < 0) {
                return false;
            }
            value = static_cast<uint16_t>((value << 4) | static_cast<uint16_t>(digit));
        }
        out_unit = value;
        return true;
    }

    void SkipWs() noexcept {
        while (pos_ < raw_.size() && IsWs(static_cast<unsigned char>(raw_[pos_]))) {
            ++pos_;
        }
    }

    bool ParseValue(int depth) {
        if (depth > kMaxJsonDepth) {
            return false;
        }
        SkipWs();
        if (pos_ >= raw_.size()) {
            return false;
        }
        const char ch = raw_[pos_];
        if (ch == '{') {
            return ParseObject(depth + 1, nullptr, false, nullptr);
        }
        if (ch == '[') {
            return ParseArray(depth + 1);
        }
        if (ch == '"') {
            return ParseString(nullptr);
        }
        if (ch == 't') {
            return MatchLiteral("true", 4);
        }
        if (ch == 'f') {
            return MatchLiteral("false", 5);
        }
        if (ch == 'n') {
            return MatchLiteral("null", 4);
        }
        if (ch == '-' || (ch >= '0' && ch <= '9')) {
            return ParseNumber();
        }
        return false;
    }

    bool MatchLiteral(const char* lit, size_t len) noexcept {
        if (raw_.size() - pos_ < len) {
            return false;
        }
        if (std::memcmp(raw_.data() + pos_, lit, len) != 0) {
            return false;
        }
        pos_ += len;
        return true;
    }

    bool ParseString(std::string* out_key) {
        if (pos_ >= raw_.size() || raw_[pos_] != '"') {
            return false;
        }
        ++pos_;
        if (out_key) {
            out_key->clear();
        }
        bool capture_key = (out_key != nullptr);
        constexpr size_t kMaxCapturedKeyBytes = 16;
        auto append_key_byte = [&](unsigned char byte) {
            if (!capture_key) {
                return;
            }
            if (out_key->size() < kMaxCapturedKeyBytes) {
                out_key->push_back(static_cast<char>(byte));
            } else {
                capture_key = false;
                out_key->clear();
            }
        };
        auto append_key_codepoint = [&](uint32_t cp) {
            if (!capture_key) {
                return;
            }
            if (cp <= 0x7Fu) {
                append_key_byte(static_cast<unsigned char>(cp));
            } else if (cp <= 0x7FFu) {
                append_key_byte(static_cast<unsigned char>(0xC0u | (cp >> 6)));
                append_key_byte(static_cast<unsigned char>(0x80u | (cp & 0x3Fu)));
            } else if (cp <= 0xFFFFu) {
                append_key_byte(static_cast<unsigned char>(0xE0u | (cp >> 12)));
                append_key_byte(static_cast<unsigned char>(0x80u | ((cp >> 6) & 0x3Fu)));
                append_key_byte(static_cast<unsigned char>(0x80u | (cp & 0x3Fu)));
            } else if (cp <= 0x10FFFFu) {
                append_key_byte(static_cast<unsigned char>(0xF0u | (cp >> 18)));
                append_key_byte(static_cast<unsigned char>(0x80u | ((cp >> 12) & 0x3Fu)));
                append_key_byte(static_cast<unsigned char>(0x80u | ((cp >> 6) & 0x3Fu)));
                append_key_byte(static_cast<unsigned char>(0x80u | (cp & 0x3Fu)));
            } else {
                capture_key = false;
                out_key->clear();
            }
        };

        while (pos_ < raw_.size()) {
            const unsigned char ch = static_cast<unsigned char>(raw_[pos_++]);
            if (ch == '"') {
                return true;
            }
            if (ch < 0x20) {
                return false;
            }
            if (ch == '\\') {
                if (pos_ >= raw_.size()) {
                    return false;
                }
                const unsigned char esc = static_cast<unsigned char>(raw_[pos_++]);
                switch (esc) {
                    case '"':  append_key_byte('"');  continue;
                    case '\\': append_key_byte('\\'); continue;
                    case '/':  append_key_byte('/');  continue;
                    case 'b':  append_key_byte('\b'); continue;
                    case 'f':  append_key_byte('\f'); continue;
                    case 'n':  append_key_byte('\n'); continue;
                    case 'r':  append_key_byte('\r'); continue;
                    case 't':  append_key_byte('\t'); continue;
                    case 'u': {
                        uint16_t unit = 0;
                        if (!ParseHex4(unit)) {
                            return false;
                        }
                        uint32_t cp = unit;
                        if (unit >= 0xD800u && unit <= 0xDBFFu &&
                            raw_.size() - pos_ >= 6 &&
                            raw_[pos_] == '\\' && raw_[pos_ + 1] == 'u') {
                            const size_t saved_pos = pos_;
                            pos_ += 2;
                            uint16_t low = 0;
                            if (!ParseHex4(low)) {
                                return false;
                            }
                            if (low >= 0xDC00u && low <= 0xDFFFu) {
                                cp = 0x10000u +
                                     ((static_cast<uint32_t>(unit - 0xD800u) << 10) |
                                      static_cast<uint32_t>(low - 0xDC00u));
                            } else {
                                pos_ = saved_pos;
                            }
                        }
                        append_key_codepoint(cp);
                        continue;
                    }
                    default:
                        return false;
                }
            }
            append_key_byte(ch);
        }
        return false;
    }

    bool ParseNumber() noexcept {
        if (pos_ < raw_.size() && raw_[pos_] == '-') {
            ++pos_;
        }
        if (pos_ >= raw_.size()) {
            return false;
        }
        if (raw_[pos_] == '0') {
            ++pos_;
            if (pos_ < raw_.size() && raw_[pos_] >= '0' && raw_[pos_] <= '9') {
                return false;
            }
        } else if (raw_[pos_] >= '1' && raw_[pos_] <= '9') {
            ++pos_;
            while (pos_ < raw_.size() && raw_[pos_] >= '0' && raw_[pos_] <= '9') {
                ++pos_;
            }
        } else {
            return false;
        }

        if (pos_ < raw_.size() && raw_[pos_] == '.') {
            ++pos_;
            if (pos_ >= raw_.size() || raw_[pos_] < '0' || raw_[pos_] > '9') {
                return false;
            }
            while (pos_ < raw_.size() && raw_[pos_] >= '0' && raw_[pos_] <= '9') {
                ++pos_;
            }
        }

        if (pos_ < raw_.size() && (raw_[pos_] == 'e' || raw_[pos_] == 'E')) {
            ++pos_;
            if (pos_ < raw_.size() && (raw_[pos_] == '+' || raw_[pos_] == '-')) {
                ++pos_;
            }
            if (pos_ >= raw_.size() || raw_[pos_] < '0' || raw_[pos_] > '9') {
                return false;
            }
            while (pos_ < raw_.size() && raw_[pos_] >= '0' && raw_[pos_] <= '9') {
                ++pos_;
            }
        }
        return true;
    }

    bool ParseArray(int depth) {
        if (depth > kMaxJsonDepth || pos_ >= raw_.size() || raw_[pos_] != '[') {
            return false;
        }
        ++pos_;
        SkipWs();
        if (pos_ < raw_.size() && raw_[pos_] == ']') {
            ++pos_;
            return true;
        }
        for (;;) {
            if (!ParseValue(depth)) {
                return false;
            }
            SkipWs();
            if (pos_ >= raw_.size()) {
                return false;
            }
            if (raw_[pos_] == ',') {
                ++pos_;
                continue;
            }
            if (raw_[pos_] == ']') {
                ++pos_;
                return true;
            }
            return false;
        }
    }

    bool ParseObject(int depth,
                     bool* out_non_empty,
                     bool is_root,
                     bool* out_has_non_empty_games) {
        if (depth > kMaxJsonDepth || pos_ >= raw_.size() || raw_[pos_] != '{') {
            return false;
        }
        ++pos_;
        SkipWs();
        if (pos_ < raw_.size() && raw_[pos_] == '}') {
            ++pos_;
            if (out_non_empty) {
                *out_non_empty = false;
            }
            return true;
        }
        bool has_member = false;
        std::string key;
        for (;;) {
            SkipWs();
            if (!ParseString(is_root ? &key : nullptr)) {
                return false;
            }
            SkipWs();
            if (pos_ >= raw_.size() || raw_[pos_] != ':') {
                return false;
            }
            ++pos_;
            SkipWs();

            if (is_root && key == "games") {
                if (pos_ >= raw_.size() || raw_[pos_] != '{') {
                    return false;
                }
                bool games_non_empty = false;
                if (!ParseObject(depth + 1, &games_non_empty, false, nullptr)) {
                    return false;
                }
                if (out_has_non_empty_games) {
                    *out_has_non_empty_games = games_non_empty;
                }
            } else {
                if (!ParseValue(depth + 1)) {
                    return false;
                }
            }

            has_member = true;
            SkipWs();
            if (pos_ >= raw_.size()) {
                return false;
            }
            if (raw_[pos_] == ',') {
                ++pos_;
                continue;
            }
            if (raw_[pos_] == '}') {
                ++pos_;
                if (out_non_empty) {
                    *out_non_empty = has_member;
                }
                return true;
            }
            return false;
        }
    }

    const std::string& raw_;
    size_t pos_ = 0;
};

bool ValidateJsonStructure(const std::string& raw) {
    if (raw.empty()) {
        return false;
    }
    // Reject any embedded NUL bytes anywhere in the JSON payload.
    if (raw.find('\0') != std::string::npos) {
        return false;
    }
    size_t offset = 0;
    if (raw.size() >= 3 &&
        static_cast<unsigned char>(raw[0]) == 0xEF &&
        static_cast<unsigned char>(raw[1]) == 0xBB &&
        static_cast<unsigned char>(raw[2]) == 0xBF) {
        offset = 3;
    }
    const size_t payload_len = raw.size() - offset;
    if (payload_len == 0 || payload_len > static_cast<size_t>(0x7fffffff)) {
        return false;
    }
    const int wide_needed = MultiByteToWideChar(
        CP_UTF8,
        MB_ERR_INVALID_CHARS,
        raw.data() + offset,
        static_cast<int>(payload_len),
        nullptr,
        0);
    if (wide_needed > 0) {
        JsonCatalogValidator validator(raw, offset);
        return validator.ValidateCatalogRoot();
    }

    // Legacy GBK (CP936) data.json compatibility fallback matching src/config.cpp.
    constexpr UINT kCodePageGbk = 936u;
    const int gbk_wide_needed = MultiByteToWideChar(
        kCodePageGbk,
        MB_ERR_INVALID_CHARS,
        raw.data() + offset,
        static_cast<int>(payload_len),
        nullptr,
        0);
    if (gbk_wide_needed <= 0) {
        return false;
    }
    std::wstring wide_gbk(static_cast<size_t>(gbk_wide_needed), L'\0');
    const int gbk_wide_written = MultiByteToWideChar(
        kCodePageGbk,
        MB_ERR_INVALID_CHARS,
        raw.data() + offset,
        static_cast<int>(payload_len),
        &wide_gbk[0],
        gbk_wide_needed);
    if (gbk_wide_written != gbk_wide_needed) {
        return false;
    }

    std::string converted_utf8;
    if (!WideToUtf8(wide_gbk, converted_utf8) || converted_utf8.empty()) {
        return false;
    }
    if (converted_utf8.find('\0') != std::string::npos) {
        return false;
    }

    JsonCatalogValidator validator(converted_utf8, 0);
    return validator.ValidateCatalogRoot();
}

// Verifies that an existing target path (if present) is a regular disk file
// inside the anchored parent directory and not a directory or reparse point.
bool VerifyExistingPkgTargetSafe(const std::wstring& ext_path, const std::wstring& parent_final) {
    ScopedHandle target(CreateFileW(
        ext_path.c_str(),
        FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr,
        OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
        nullptr));
    if (!target.Valid()) {
        const DWORD err = GetLastError();
        return err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND;
    }
    if (GetFileType(target.h) != FILE_TYPE_DISK) {
        return false;
    }
    BY_HANDLE_FILE_INFORMATION bhfi = {};
    std::wstring target_final;
    if (!GetFileInformationByHandle(target.h, &bhfi) ||
        (bhfi.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0 ||
        (bhfi.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 ||
        !GetFinalPathForHandle(target.h, target_final) ||
        !IsPathInsideDirectory(parent_final, target_final)) {
        return false;
    }
    return true;
}

// Clears FILE_ATTRIBUTE_READONLY via handle on an existing regular non-reparse
// file located strictly inside parent_final.
bool ClearReadOnlyOnRegularTargetInDir(const std::wstring& ext_path, const std::wstring& parent_final) {
    ScopedHandle target(CreateFileW(
        ext_path.c_str(),
        FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr,
        OPEN_EXISTING,
        FILE_FLAG_OPEN_REPARSE_POINT,
        nullptr));
    if (!target.Valid()) {
        return false;
    }
    if (GetFileType(target.h) != FILE_TYPE_DISK) {
        return false;
    }
    BY_HANDLE_FILE_INFORMATION bhfi = {};
    std::wstring target_final;
    if (!GetFileInformationByHandle(target.h, &bhfi) ||
        (bhfi.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0 ||
        (bhfi.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 ||
        !GetFinalPathForHandle(target.h, target_final) ||
        !IsPathInsideDirectory(parent_final, target_final)) {
        return false;
    }
    if ((bhfi.dwFileAttributes & FILE_ATTRIBUTE_READONLY) == 0) {
        return false;
    }
    FILE_BASIC_INFO basic_info = {};
    DWORD cleared_attrs = bhfi.dwFileAttributes & ~FILE_ATTRIBUTE_READONLY;
    if (cleared_attrs == 0) {
        cleared_attrs = FILE_ATTRIBUTE_NORMAL;
    }
    basic_info.FileAttributes = cleared_attrs;
    return SetFileInformationByHandle(
               target.h, FileBasicInfo, &basic_info, sizeof(basic_info)) != FALSE;
}

} // namespace

bool HasColdPackage(const std::wstring& guard_dir) {
    if (guard_dir.empty()) {
        return false;
    }
    std::wstring pkg_path = JoinPath(TrimTrailingSeparators(guard_dir), kPkgFileName);
    std::wstring pkg_full;
    const std::wstring ext_pkg = ToExtendedLengthPath(
        GetNormalizedFullPath(pkg_path, pkg_full) ? pkg_full : pkg_path);
    DWORD attrs = GetFileAttributesW(ext_pkg.c_str());
    return attrs != INVALID_FILE_ATTRIBUTES &&
           (attrs & FILE_ATTRIBUTE_DIRECTORY) == 0 &&
           (attrs & FILE_ATTRIBUTE_REPARSE_POINT) == 0;
}

bool ExtractColdPackage(const std::wstring& pkg_path, const std::wstring& dest_dir, std::wstring& out_exe_path) {
    out_exe_path.clear();
    if (pkg_path.empty() || dest_dir.empty()) {
        return false;
    }

    std::wstring dest_full;
    if (!GetNormalizedFullPath(dest_dir, dest_full)) {
        return false;
    }

    if (!CreateDirectoriesRecursive(dest_full)) {
        return false;
    }

    // Resolve canonical final path of dest_dir without following reparse points.
    // Omit FILE_SHARE_DELETE to prevent directory rename/swap during extraction.
    const std::wstring ext_dest = ToExtendedLengthPath(dest_full);
    ScopedHandle dest_dir_handle(CreateFileW(
        ext_dest.c_str(),
        FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        nullptr,
        OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
        nullptr));
    if (!dest_dir_handle.Valid()) {
        return false;
    }
    BY_HANDLE_FILE_INFORMATION dest_bhfi = {};
    std::wstring dest_final;
    if (!GetFileInformationByHandle(dest_dir_handle.h, &dest_bhfi) ||
        (dest_bhfi.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0 ||
        (dest_bhfi.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 ||
        !GetFinalPathForHandle(dest_dir_handle.h, dest_final)) {
        return false;
    }

    std::wstring pkg_full;
    const std::wstring ext_pkg = ToExtendedLengthPath(
        GetNormalizedFullPath(pkg_path, pkg_full) ? pkg_full : pkg_path);
    ScopedHandle pkg_file(CreateFileW(
        ext_pkg.c_str(),
        GENERIC_READ,
        FILE_SHARE_READ,
        nullptr,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_SEQUENTIAL_SCAN | FILE_FLAG_OPEN_REPARSE_POINT,
        nullptr));
    if (!pkg_file.Valid()) {
        return false;
    }
    if (GetFileType(pkg_file.h) != FILE_TYPE_DISK) {
        return false;
    }
    BY_HANDLE_FILE_INFORMATION pkg_bhfi = {};
    if (!GetFileInformationByHandle(pkg_file.h, &pkg_bhfi) ||
        (pkg_bhfi.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0 ||
        (pkg_bhfi.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
        return false;
    }

    LARGE_INTEGER file_size_li = {};
    if (!GetFileSizeEx(pkg_file.h, &file_size_li) || file_size_li.QuadPart < 12) {
        return false;
    }
    const uint64_t total_pkg_size = static_cast<uint64_t>(file_size_li.QuadPart);
    if (total_pkg_size > kMaxPkgFileBytes) {
        return false;
    }

    char magic[8] = {};
    if (!ReadAll(pkg_file.h, magic, sizeof(magic))) {
        return false;
    }

    bool is_v2 = false;
    if (std::memcmp(magic, kPkgMagicV2, sizeof(kPkgMagicV2)) == 0) {
        is_v2 = true;
    } else if (std::memcmp(magic, kPkgMagicV1, sizeof(kPkgMagicV1)) != 0) {
        return false;
    }

    std::vector<uint8_t> io_buffer(kIoChunkSize);
    uint64_t payload_size = total_pkg_size;
    if (is_v2) {
        if (total_pkg_size < 12 + kSha256Size) {
            return false;
        }
        payload_size = total_pkg_size - kSha256Size;
        if (!VerifyPackageV2Digest(pkg_file.h, magic, payload_size, io_buffer)) {
            return false;
        }
    }

    uint64_t bytes_consumed = sizeof(magic);

    if (4 > payload_size - bytes_consumed) {
        return false;
    }
    uint32_t file_count = 0;
    if (!ReadU32LE(pkg_file.h, file_count)) {
        return false;
    }
    bytes_consumed += 4;
    constexpr uint64_t kMinEntryHeaderBytes = 13; // 4B path_len + >=1B path + 8B data_len
    if (file_count == 0 || file_count > kMaxFileCount ||
        static_cast<uint64_t>(file_count) > (payload_size - bytes_consumed) / kMinEntryHeaderBytes) {
        return false;
    }

    std::unordered_set<std::wstring> seen_rel_paths;
    seen_rel_paths.reserve(file_count);
    std::wstring matched_exe;
    uint64_t total_extracted_bytes = 0;

    for (uint32_t i = 0; i < file_count; ++i) {
        if (4 > payload_size - bytes_consumed) {
            return false;
        }
        uint32_t path_len = 0;
        if (!ReadU32LE(pkg_file.h, path_len)) {
            return false;
        }
        bytes_consumed += 4;
        if (path_len == 0 || path_len > kMaxRelPathBytes || path_len > payload_size - bytes_consumed) {
            return false;
        }

        std::string rel_utf8(path_len, '\0');
        if (!ReadAll(pkg_file.h, &rel_utf8[0], path_len)) {
            return false;
        }
        bytes_consumed += path_len;

        std::wstring rel_wide;
        if (!ValidateAndNormalizeRelPath(rel_utf8, rel_wide)) {
            return false;
        }

        // Enforce strict whitelist symmetric with packing: only top-level Clean4399Launcher.exe
        // and files inside data\ are allowed.
        if (!IsAllowedExtractRelPath(rel_wide)) {
            return false;
        }

        // Reject duplicate relative paths (case-insensitive on Windows).
        if (!seen_rel_paths.insert(FoldPathCaseInvariantW(rel_wide)).second) {
            return false;
        }

        if (8 > payload_size - bytes_consumed) {
            return false;
        }
        uint64_t data_len = 0;
        if (!ReadU64LE(pkg_file.h, data_len)) {
            return false;
        }
        bytes_consumed += 8;
        if (data_len > payload_size - bytes_consumed) {
            return false;
        }
        if (data_len > kMaxTotalExtractedBytes - total_extracted_bytes) {
            return false;
        }

        std::wstring out_path = JoinPath(dest_full, rel_wide);
        std::wstring out_full;
        if (!GetNormalizedFullPath(out_path, out_full) || !IsPathInsideDirectory(dest_full, out_full)) {
            return false;
        }

        std::wstring parent_dir = GetParentDir(out_full);
        if (!parent_dir.empty() && !CreateDirectoriesRecursive(parent_dir)) {
            return false;
        }

        // Use CREATE_NEW (never CREATE_ALWAYS) to block symlink/reparse overwrite TOCTOU.
        // Request DELETE access so verify/write failure branches can unlink via handle.
        const std::wstring ext_out = ToExtendedLengthPath(out_full);
        ScopedHandle out_file(CreateFileW(
            ext_out.c_str(),
            GENERIC_WRITE | FILE_READ_ATTRIBUTES | DELETE,
            0,
            nullptr,
            CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_SEQUENTIAL_SCAN,
            nullptr));
        if (!out_file.Valid()) {
            return false;
        }

        // Verify the opened handle is not a reparse point and its canonical final path
        // lies strictly inside dest_final.
        BY_HANDLE_FILE_INFORMATION out_bhfi = {};
        std::wstring out_final;
        if (!GetFileInformationByHandle(out_file.h, &out_bhfi) ||
            (out_bhfi.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 ||
            !GetFinalPathForHandle(out_file.h, out_final) ||
            !IsPathInsideDirectory(dest_final, out_final)) {
            DeleteByHandleAndClose(out_file.h);
            return false;
        }

        if (data_len > 0) {
            LARGE_INTEGER prealloc = {};
            prealloc.QuadPart = static_cast<LONGLONG>(data_len);
            if (SetFilePointerEx(out_file.h, prealloc, nullptr, FILE_BEGIN)) {
                if (!SetEndOfFile(out_file.h)) {
                    DeleteByHandleAndClose(out_file.h);
                    return false;
                }
                LARGE_INTEGER zero_pos = {};
                if (!SetFilePointerEx(out_file.h, zero_pos, nullptr, FILE_BEGIN)) {
                    DeleteByHandleAndClose(out_file.h);
                    return false;
                }
            }
        }

        if (!CopyStreamBytes(pkg_file.h, out_file.h, data_len, io_buffer)) {
            DeleteByHandleAndClose(out_file.h);
            return false;
        }
        bytes_consumed += data_len;
        total_extracted_bytes += data_len;

        // Strictly accept ONLY top-level Clean4399Launcher.exe (reject subdirectory fallback).
        if (rel_wide.find(L'\\') == std::wstring::npos &&
            EqualsIgnoreCase(rel_wide, kTargetExeName)) {
            matched_exe = out_full;
        }
    }

    // Reject trailing garbage or truncated archives.
    if (bytes_consumed != payload_size) {
        return false;
    }

    if (matched_exe.empty()) {
        return false;
    }

    out_exe_path = std::move(matched_exe);
    return true;
}

bool CreateColdPackageFromDir(const std::wstring& src_dir, const std::wstring& pkg_path) {
    if (src_dir.empty() || pkg_path.empty()) {
        return false;
    }

    std::wstring src_full;
    if (!GetNormalizedFullPath(src_dir, src_full)) {
        return false;
    }

    // Resolve canonical final path of src_dir without following reparse points.
    // Omit FILE_SHARE_DELETE to prevent directory rename/swap during packing.
    const std::wstring ext_src = ToExtendedLengthPath(src_full);
    ScopedHandle src_dir_handle(CreateFileW(
        ext_src.c_str(),
        FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        nullptr,
        OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
        nullptr));
    if (!src_dir_handle.Valid()) {
        return false;
    }
    BY_HANDLE_FILE_INFORMATION src_bhfi = {};
    std::wstring src_final;
    if (!GetFileInformationByHandle(src_dir_handle.h, &src_bhfi) ||
        (src_bhfi.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0 ||
        (src_bhfi.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 ||
        !GetFinalPathForHandle(src_dir_handle.h, src_final)) {
        return false;
    }

    std::wstring pkg_full;
    if (!GetNormalizedFullPath(pkg_path, pkg_full)) {
        return false;
    }

    std::wstring pkg_parent = GetParentDir(pkg_full);
    if (pkg_parent.empty() || !CreateDirectoriesRecursive(pkg_parent)) {
        return false;
    }

    // Resolve canonical final path of pkg_parent without following reparse points.
    // Omit FILE_SHARE_DELETE to prevent target parent directory rename/swap TOCTOU.
    const std::wstring ext_pkg_parent = ToExtendedLengthPath(pkg_parent);
    ScopedHandle pkg_parent_handle(CreateFileW(
        ext_pkg_parent.c_str(),
        FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        nullptr,
        OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
        nullptr));
    if (!pkg_parent_handle.Valid()) {
        return false;
    }
    BY_HANDLE_FILE_INFORMATION pkg_parent_bhfi = {};
    std::wstring pkg_parent_final;
    if (!GetFileInformationByHandle(pkg_parent_handle.h, &pkg_parent_bhfi) ||
        (pkg_parent_bhfi.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0 ||
        (pkg_parent_bhfi.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 ||
        !GetFinalPathForHandle(pkg_parent_handle.h, pkg_parent_final)) {
        return false;
    }

    // Create a unique PID+Random+Counter temp file with CREATE_NEW to prevent collisions and symlink attacks.
    const DWORD pid = GetCurrentProcessId();
    const std::wstring rand_hex = FormatHexU64(GenerateRandomU64());
    std::wstring tmp_pkg_full;
    ScopedHandle out_pkg;
    for (int attempt = 0; attempt < 16; ++attempt) {
        std::wstring candidate = pkg_full + L"." + std::to_wstring(pid) + L"." +
                                 rand_hex + L"_" + std::to_wstring(attempt) + L".tmp";
        const std::wstring ext_candidate = ToExtendedLengthPath(candidate);
        HANDLE h = CreateFileW(
            ext_candidate.c_str(),
            GENERIC_WRITE | FILE_READ_ATTRIBUTES | DELETE,
            0,
            nullptr,
            CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_SEQUENTIAL_SCAN | FILE_FLAG_OPEN_REPARSE_POINT,
            nullptr);
        if (h != INVALID_HANDLE_VALUE) {
            out_pkg.Reset(h);
            tmp_pkg_full = std::move(candidate);
            break;
        }
        if (GetLastError() != ERROR_FILE_EXISTS) {
            return false;
        }
    }
    if (!out_pkg.Valid()) {
        return false;
    }
    ScopedDeleteOnExit out_pkg_guard(out_pkg.h);

    // Verify the newly created temp package handle is a regular file strictly inside pkg_parent_final.
    BY_HANDLE_FILE_INFORMATION tmp_bhfi = {};
    std::wstring tmp_pkg_final;
    if (GetFileType(out_pkg.h) != FILE_TYPE_DISK ||
        !GetFileInformationByHandle(out_pkg.h, &tmp_bhfi) ||
        (tmp_bhfi.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0 ||
        (tmp_bhfi.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 ||
        !GetFinalPathForHandle(out_pkg.h, tmp_pkg_final) ||
        !IsPathInsideDirectory(pkg_parent_final, tmp_pkg_final)) {
        return false;
    }

    // Strict whitelist: ONLY pack Clean4399Launcher.exe and the data\ directory.
    // Never pack SafeLaunchGuard.exe, .c4399pkg, or unrelated user files in guard_dir.
    std::vector<PackEntry> entries;
    std::unordered_set<std::wstring> seen_rel_paths;

    std::wstring exe_full = JoinPath(src_full, kTargetExeName);
    const std::wstring ext_exe = ToExtendedLengthPath(exe_full);
    DWORD exe_attrs = GetFileAttributesW(ext_exe.c_str());
    if (exe_attrs == INVALID_FILE_ATTRIBUTES ||
        (exe_attrs & FILE_ATTRIBUTE_DIRECTORY) != 0 ||
        (exe_attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
        return false;
    }
    std::string exe_rel_utf8;
    if (!WideToUtf8(kTargetExeName, exe_rel_utf8) || exe_rel_utf8.empty()) {
        return false;
    }
    std::wstring exe_validated_rel;
    if (!ValidateAndNormalizeRelPath(exe_rel_utf8, exe_validated_rel) ||
        !IsAllowedExtractRelPath(exe_validated_rel) ||
        !seen_rel_paths.insert(FoldPathCaseInvariantW(exe_validated_rel)).second) {
        return false;
    }
    entries.push_back(PackEntry{std::move(exe_full), std::move(exe_rel_utf8)});

    std::wstring data_full = JoinPath(src_full, kDataDirName);
    const std::wstring ext_data = ToExtendedLengthPath(data_full);
    DWORD data_attrs = GetFileAttributesW(ext_data.c_str());
    if (data_attrs == INVALID_FILE_ATTRIBUTES) {
        DWORD data_err = GetLastError();
        if (data_err != ERROR_FILE_NOT_FOUND && data_err != ERROR_PATH_NOT_FOUND) {
            return false;
        }
    } else if ((data_attrs & FILE_ATTRIBUTE_DIRECTORY) == 0 ||
               (data_attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
        // Fail cleanly if data\ exists as a reparse point/symlink or non-directory
        // instead of silently skipping it and claiming success.
        return false;
    } else {
        if (!CollectFilesRecursive(src_full, kDataDirName, pkg_full, tmp_pkg_full,
                                   entries, seen_rel_paths, 1)) {
            return false;
        }
    }

    std::sort(entries.begin(), entries.end(), [](const PackEntry& a, const PackEntry& b) {
        return a.rel_utf8 < b.rel_utf8;
    });

    {
        Sha256Hasher hasher;
        bool ok = hasher.Init() &&
                  WriteAll(out_pkg.h, kPkgMagicV2, sizeof(kPkgMagicV2), &hasher) &&
                  WriteU32LE(out_pkg.h, static_cast<uint32_t>(entries.size()), &hasher);

        std::vector<uint8_t> io_buffer(kIoChunkSize);
        uint64_t total_packed_bytes = 0;

        for (size_t i = 0; ok && i < entries.size(); ++i) {
            const PackEntry& entry = entries[i];

            const std::wstring ext_in = ToExtendedLengthPath(entry.full_path);
            ScopedHandle in_file(CreateFileW(
                ext_in.c_str(),
                GENERIC_READ,
                FILE_SHARE_READ,
                nullptr,
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL | FILE_FLAG_SEQUENTIAL_SCAN | FILE_FLAG_OPEN_REPARSE_POINT,
                nullptr));
            if (!in_file.Valid()) {
                ok = false;
                break;
            }

            BY_HANDLE_FILE_INFORMATION in_bhfi = {};
            std::wstring in_final;
            if (!GetFileInformationByHandle(in_file.h, &in_bhfi) ||
                (in_bhfi.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 ||
                (in_bhfi.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0 ||
                !GetFinalPathForHandle(in_file.h, in_final) ||
                !IsPathInsideDirectory(src_final, in_final)) {
                ok = false;
                break;
            }

            LARGE_INTEGER size_li = {};
            if (!GetFileSizeEx(in_file.h, &size_li) || size_li.QuadPart < 0) {
                ok = false;
                break;
            }
            uint64_t data_len = static_cast<uint64_t>(size_li.QuadPart);
            if (data_len > kMaxTotalExtractedBytes - total_packed_bytes) {
                ok = false;
                break;
            }
            total_packed_bytes += data_len;

            uint32_t path_len = static_cast<uint32_t>(entry.rel_utf8.size());
            if (!WriteU32LE(out_pkg.h, path_len, &hasher) ||
                !WriteAll(out_pkg.h, entry.rel_utf8.data(), path_len, &hasher) ||
                !WriteU64LE(out_pkg.h, data_len, &hasher) ||
                !CopyStreamBytes(in_file.h, out_pkg.h, data_len, io_buffer, &hasher)) {
                ok = false;
                break;
            }
        }

        if (ok) {
            uint8_t digest[kSha256Size] = {};
            if (!hasher.Finalize(digest) || !WriteAll(out_pkg.h, digest, sizeof(digest))) {
                ok = false;
            }
        }

        if (ok && !FlushFileBuffers(out_pkg.h)) {
            ok = false;
        }

        if (!ok) {
            return false;
        }

        const std::wstring ext_pkg_check = ToExtendedLengthPath(pkg_full);
        if (!VerifyExistingPkgTargetSafe(ext_pkg_check, pkg_parent_final)) {
            return false;
        }

        out_pkg_guard.Disarm();
        out_pkg.Reset();
    }

    const std::wstring ext_tmp_pkg = ToExtendedLengthPath(tmp_pkg_full);
    const std::wstring ext_pkg = ToExtendedLengthPath(pkg_full);
    constexpr int kMoveMaxAttempts = 5;
    constexpr DWORD kMoveRetryDelayMs = 100;
    bool moved = false;
    for (int attempt = 0; attempt < kMoveMaxAttempts; ++attempt) {
        if (!VerifyExistingPkgTargetSafe(ext_pkg, pkg_parent_final)) {
            break;
        }
        if (MoveFileExW(ext_tmp_pkg.c_str(), ext_pkg.c_str(),
                        MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
            moved = true;
            break;
        }
        const DWORD move_err = GetLastError();
        if (move_err == ERROR_ACCESS_DENIED && attempt + 1 < kMoveMaxAttempts) {
            if (ClearReadOnlyOnRegularTargetInDir(ext_pkg, pkg_parent_final)) {
                continue;
            }
        }
        if ((move_err != ERROR_SHARING_VIOLATION && move_err != ERROR_ACCESS_DENIED) ||
            attempt + 1 >= kMoveMaxAttempts) {
            break;
        }
        Sleep(kMoveRetryDelayMs);
    }
    if (!moved) {
        ScopedHandle cleanup_tmp(CreateFileW(
            ext_tmp_pkg.c_str(),
            FILE_READ_ATTRIBUTES | DELETE,
            0,
            nullptr,
            OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT,
            nullptr));
        if (cleanup_tmp.Valid() && GetFileType(cleanup_tmp.h) == FILE_TYPE_DISK) {
            BY_HANDLE_FILE_INFORMATION cleanup_bhfi = {};
            std::wstring cleanup_final;
            if (GetFileInformationByHandle(cleanup_tmp.h, &cleanup_bhfi) &&
                (cleanup_bhfi.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0 &&
                (cleanup_bhfi.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0 &&
                GetFinalPathForHandle(cleanup_tmp.h, cleanup_final) &&
                IsPathInsideDirectory(pkg_parent_final, cleanup_final)) {
                DeleteByHandleAndClose(cleanup_tmp.h);
            }
        }
        return false;
    }

    return true;
}

bool ComputeFileSha256(const std::wstring& file_path, FileSha256Digest& out_digest) {
    out_digest = {};
    if (file_path.empty()) {
        return false;
    }

    std::wstring file_full;
    const std::wstring ext_path = ToExtendedLengthPath(
        GetNormalizedFullPath(file_path, file_full) ? file_full : file_path);

    ScopedHandle file_handle(CreateFileW(
        ext_path.c_str(),
        GENERIC_READ,
        FILE_SHARE_READ,
        nullptr,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_SEQUENTIAL_SCAN | FILE_FLAG_OPEN_REPARSE_POINT,
        nullptr));
    if (!file_handle.Valid()) {
        return false;
    }
    if (GetFileType(file_handle.h) != FILE_TYPE_DISK) {
        return false;
    }

    BY_HANDLE_FILE_INFORMATION bhfi = {};
    if (!GetFileInformationByHandle(file_handle.h, &bhfi) ||
        (bhfi.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0 ||
        (bhfi.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
        return false;
    }

    LARGE_INTEGER size_li = {};
    if (!GetFileSizeEx(file_handle.h, &size_li) || size_li.QuadPart < 0) {
        return false;
    }
    const uint64_t total_size = static_cast<uint64_t>(size_li.QuadPart);
    if (total_size > kMaxPkgFileBytes) {
        return false;
    }

    Sha256Hasher hasher;
    if (!hasher.Init()) {
        return false;
    }

    std::vector<uint8_t> io_buffer(kIoChunkSize);
    uint64_t remaining = total_size;
    while (remaining > 0) {
        const size_t chunk = remaining > io_buffer.size()
                                 ? io_buffer.size()
                                 : static_cast<size_t>(remaining);
        if (!ReadAll(file_handle.h, io_buffer.data(), chunk) ||
            !hasher.Update(io_buffer.data(), chunk)) {
            return false;
        }
        remaining -= chunk;
    }

    if (!hasher.Finalize(out_digest.sha256.data())) {
        out_digest = {};
        return false;
    }
    out_digest.valid = true;
    return true;
}

bool ComputeColdDataSnapshot(const std::wstring& root_dir, ColdDataSnapshot& out_snapshot) {
    out_snapshot = {};
    if (root_dir.empty()) {
        return false;
    }

    std::wstring root_full;
    if (!GetNormalizedFullPath(root_dir, root_full)) {
        return false;
    }

    const std::wstring ext_root = ToExtendedLengthPath(root_full);
    ScopedHandle root_dir_handle(CreateFileW(
        ext_root.c_str(),
        FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        nullptr,
        OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
        nullptr));
    if (!root_dir_handle.Valid()) {
        return false;
    }
    BY_HANDLE_FILE_INFORMATION root_bhfi = {};
    std::wstring root_final;
    if (!GetFileInformationByHandle(root_dir_handle.h, &root_bhfi) ||
        (root_bhfi.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0 ||
        (root_bhfi.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 ||
        !GetFinalPathForHandle(root_dir_handle.h, root_final)) {
        return false;
    }

    std::vector<SnapshotEntry> entries;
    std::unordered_set<std::wstring> seen_keys;
    const std::wstring data_full = JoinPath(root_full, kDataDirName);
    const std::wstring ext_data = ToExtendedLengthPath(data_full);
    const DWORD data_attrs = GetFileAttributesW(ext_data.c_str());
    if (data_attrs == INVALID_FILE_ATTRIBUTES) {
        const DWORD data_err = GetLastError();
        if (data_err != ERROR_FILE_NOT_FOUND && data_err != ERROR_PATH_NOT_FOUND) {
            return false;
        }
    } else if ((data_attrs & FILE_ATTRIBUTE_DIRECTORY) == 0 ||
               (data_attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
        return false;
    } else {
        if (!CollectDataDirForSnapshotRecursive(
                root_full, kDataDirName, entries, seen_keys, 1)) {
            return false;
        }
    }

    std::sort(entries.begin(), entries.end(), [](const SnapshotEntry& a, const SnapshotEntry& b) {
        if (a.sort_key != b.sort_key) {
            return a.sort_key < b.sort_key;
        }
        return a.rel_utf8 < b.rel_utf8;
    });

    Sha256Hasher hasher;
    if (!hasher.Init() ||
        !hasher.Update(kSnapshotMagic, sizeof(kSnapshotMagic)) ||
        !HashU32LE(hasher, static_cast<uint32_t>(entries.size()))) {
        return false;
    }

    std::vector<uint8_t> io_buffer(kSnapshotIoChunkSize);
    uint64_t total_hashed_bytes = 0;

    for (const SnapshotEntry& entry : entries) {
        const std::wstring ext_in = ToExtendedLengthPath(entry.full_path);
        ScopedHandle in_file(CreateFileW(
            ext_in.c_str(),
            GENERIC_READ,
            FILE_SHARE_READ,
            nullptr,
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_SEQUENTIAL_SCAN | FILE_FLAG_OPEN_REPARSE_POINT,
            nullptr));
        if (!in_file.Valid()) {
            return false;
        }

        BY_HANDLE_FILE_INFORMATION in_bhfi = {};
        std::wstring in_final;
        if (!GetFileInformationByHandle(in_file.h, &in_bhfi) ||
            (in_bhfi.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 ||
            (in_bhfi.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0 ||
            !GetFinalPathForHandle(in_file.h, in_final) ||
            !IsPathInsideDirectory(root_final, in_final)) {
            return false;
        }

        LARGE_INTEGER size_li = {};
        if (!GetFileSizeEx(in_file.h, &size_li) || size_li.QuadPart < 0) {
            return false;
        }
        const uint64_t data_len = static_cast<uint64_t>(size_li.QuadPart);
        if (data_len > kMaxTotalExtractedBytes - total_hashed_bytes) {
            return false;
        }
        total_hashed_bytes += data_len;

        if (!HashU32LE(hasher, static_cast<uint32_t>(entry.rel_utf8.size())) ||
            !hasher.Update(entry.rel_utf8.data(), entry.rel_utf8.size()) ||
            !HashU64LE(hasher, data_len)) {
            return false;
        }

        uint64_t remaining = data_len;
        while (remaining > 0) {
            const size_t chunk = remaining > io_buffer.size()
                                     ? io_buffer.size()
                                     : static_cast<size_t>(remaining);
            if (!ReadAll(in_file.h, io_buffer.data(), chunk) ||
                !hasher.Update(io_buffer.data(), chunk)) {
                return false;
            }
            remaining -= chunk;
        }
    }

    if (!hasher.Finalize(out_snapshot.sha256.data())) {
        out_snapshot = {};
        return false;
    }
    out_snapshot.valid = true;
    return true;
}

bool ValidateColdCatalogJson(const std::wstring& root_dir) {
    if (root_dir.empty()) {
        return false;
    }

    std::wstring root_full;
    if (!GetNormalizedFullPath(root_dir, root_full)) {
        return false;
    }

    const std::wstring ext_root = ToExtendedLengthPath(root_full);
    ScopedHandle root_dir_handle(CreateFileW(
        ext_root.c_str(),
        FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        nullptr,
        OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
        nullptr));
    if (!root_dir_handle.Valid()) {
        return false;
    }
    BY_HANDLE_FILE_INFORMATION root_bhfi = {};
    std::wstring root_final;
    if (!GetFileInformationByHandle(root_dir_handle.h, &root_bhfi) ||
        (root_bhfi.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0 ||
        (root_bhfi.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 ||
        !GetFinalPathForHandle(root_dir_handle.h, root_final)) {
        return false;
    }

    const std::wstring json_path = JoinPath(root_full, L"data\\data.json");
    const std::wstring ext_json = ToExtendedLengthPath(json_path);
    ScopedHandle json_file(CreateFileW(
        ext_json.c_str(),
        GENERIC_READ,
        FILE_SHARE_READ,
        nullptr,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_SEQUENTIAL_SCAN | FILE_FLAG_OPEN_REPARSE_POINT,
        nullptr));
    if (!json_file.Valid()) {
        return false;
    }

    BY_HANDLE_FILE_INFORMATION json_bhfi = {};
    std::wstring json_final;
    if (!GetFileInformationByHandle(json_file.h, &json_bhfi) ||
        (json_bhfi.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 ||
        (json_bhfi.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0 ||
        !GetFinalPathForHandle(json_file.h, json_final) ||
        !IsPathInsideDirectory(root_final, json_final)) {
        return false;
    }

    LARGE_INTEGER size_li = {};
    if (!GetFileSizeEx(json_file.h, &size_li) ||
        size_li.QuadPart <= 0 ||
        static_cast<uint64_t>(size_li.QuadPart) > kMaxCatalogJsonBytes) {
        return false;
    }

    std::string raw(static_cast<size_t>(size_li.QuadPart), '\0');
    if (!ReadAll(json_file.h, &raw[0], raw.size())) {
        return false;
    }

    return ValidateJsonStructure(raw);
}

} // namespace guard
