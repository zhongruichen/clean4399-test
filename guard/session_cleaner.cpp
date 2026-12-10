#include "guard_common.h"
#include "../src/cross_il_mutex.h"
#include "../src/url_4399_common.h"

#include <tlhelp32.h>
#include <wininet.h>
#include <cstdint>
#include <string>
#include <vector>

namespace guard {

namespace {

constexpr const wchar_t* kSessionDirPrefix = L"Clean4399_Session_";
constexpr const wchar_t* kLauncherExeName = L"Clean4399Launcher.exe";
constexpr const wchar_t* kGuardExeName = L"SafeLaunchGuard.exe";
constexpr const wchar_t* kOrphanSweepMutexName = L"Local\\Clean4399_OrphanSweepLock";
constexpr const wchar_t* kWinInetCleanMutexName = L"Local\\Clean4399_WinInetCleanLock";
constexpr const wchar_t* kHkcuRegMutexName = L"Local\\Clean4399_HkcuRegLock";
constexpr const wchar_t* kSessionLockFileName = L".session.lock";
HANDLE g_session_lock_handle = INVALID_HANDLE_VALUE;

struct ScopedMutexLock {
    HANDLE handle = nullptr;
    bool locked = false;

    ScopedMutexLock(const wchar_t* name, DWORD timeout_ms) noexcept {
        handle = Clean4399::CreateOrOpenCrossIlMutex(name);
        if (handle) {
            const DWORD w = WaitForSingleObject(handle, timeout_ms);
            locked = (w == WAIT_OBJECT_0 || w == WAIT_ABANDONED);
        }
    }

    ~ScopedMutexLock() noexcept {
        if (handle) {
            if (locked) {
                ReleaseMutex(handle);
            }
            CloseHandle(handle);
        }
    }

    ScopedMutexLock(const ScopedMutexLock&) = delete;
    ScopedMutexLock& operator=(const ScopedMutexLock&) = delete;
};

struct ScopedFindHandle {
    HANDLE handle = INVALID_HANDLE_VALUE;

    ScopedFindHandle() = default;
    explicit ScopedFindHandle(HANDLE h) noexcept : handle(h) {}
    ~ScopedFindHandle() noexcept { Reset(); }

    ScopedFindHandle(const ScopedFindHandle&) = delete;
    ScopedFindHandle& operator=(const ScopedFindHandle&) = delete;

    void Reset(HANDLE h = INVALID_HANDLE_VALUE) noexcept {
        if (handle == h) {
            return;
        }
        if (handle != INVALID_HANDLE_VALUE && handle != nullptr) {
            FindClose(handle);
        }
        handle = h;
    }

    HANDLE Get() const noexcept { return handle; }
    explicit operator bool() const noexcept {
        return handle != INVALID_HANDLE_VALUE && handle != nullptr;
    }
};

struct ScopedRegKey {
    HKEY key = nullptr;

    ScopedRegKey() = default;
    explicit ScopedRegKey(HKEY k) noexcept : key(k) {}
    ~ScopedRegKey() noexcept { Reset(); }

    ScopedRegKey(const ScopedRegKey&) = delete;
    ScopedRegKey& operator=(const ScopedRegKey&) = delete;

    void Reset(HKEY k = nullptr) noexcept {
        if (key == k) {
            return;
        }
        if (key != nullptr) {
            RegCloseKey(key);
        }
        key = k;
    }

    HKEY Get() const noexcept { return key; }
    HKEY* Put() noexcept {
        Reset();
        return &key;
    }
    explicit operator bool() const noexcept { return key != nullptr; }
};

void ReleaseCurrentSessionLock() noexcept {
    if (g_session_lock_handle != INVALID_HANDLE_VALUE) {
        CloseHandle(g_session_lock_handle);
        g_session_lock_handle = INVALID_HANDLE_VALUE;
    }
}

bool AcquireSessionDirLock(const std::wstring& session_dir) {
    ReleaseCurrentSessionLock();
    const std::wstring lock_path = JoinPath(session_dir, kSessionLockFileName);
    const std::wstring ext_lock_path = ToExtendedLengthPath(lock_path);
    if (ext_lock_path.empty()) {
        return false;
    }
    HANDLE hLock = CreateFileW(
        ext_lock_path.c_str(),
        GENERIC_READ | GENERIC_WRITE,
        0, // Exclusive non-shared handle while this Guard session is alive.
        nullptr,
        CREATE_ALWAYS,
        FILE_ATTRIBUTE_HIDDEN | FILE_FLAG_OPEN_REPARSE_POINT,
        nullptr);
    if (hLock == INVALID_HANDLE_VALUE) {
        return false;
    }
    g_session_lock_handle = hLock;
    return true;
}

bool IsSessionDirLockedByActiveGuard(const std::wstring& session_dir) {
    const std::wstring lock_path = JoinPath(session_dir, kSessionLockFileName);
    const std::wstring ext_lock_path = ToExtendedLengthPath(lock_path);
    if (ext_lock_path.empty()) {
        return true; // Fail safe on invalid path.
    }
    HANDLE hProbe = CreateFileW(
        ext_lock_path.c_str(),
        GENERIC_READ | GENERIC_WRITE,
        0, // Exclusive probe: returns ERROR_SHARING_VIOLATION if held by a live Guard.
        nullptr,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
        nullptr);
    if (hProbe != INVALID_HANDLE_VALUE) {
        CloseHandle(hProbe);
        return false;
    }
    const DWORD err = GetLastError();
    if (err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND) {
        return false;
    }
    return true;
}
constexpr DWORD kMaxCacheEntryBufSize = 2u * 1024u * 1024u; // 2 MiB cap
constexpr int kMaxCacheInsufficientBufRetries = 3;
constexpr int kMaxDeleteRecursionDepth = 64;

bool NormalizeCanonicalPath(const std::wstring& path, std::wstring& out_canonical) {
    out_canonical.clear();
    if (path.empty()) {
        return false;
    }

    DWORD needed = GetFullPathNameW(path.c_str(), 0, nullptr, nullptr);
    if (needed == 0) {
        return false;
    }
    std::wstring full(needed, L'\0');
    DWORD written = GetFullPathNameW(path.c_str(), needed, &full[0], nullptr);
    if (written == 0 || written >= needed) {
        return false;
    }
    full.resize(written);

    for (wchar_t& ch : full) {
        if (ch == L'/') {
            ch = L'\\';
        }
    }

    // Always convert absolute paths (drive or UNC) to extended-length form before
    // GetLongPathNameW so 8.3 short paths that expand past MAX_PATH still succeed.
    std::wstring long_input;
    if (full.compare(0, 4, L"\\\\?\\") == 0 || full.compare(0, 4, L"\\\\.\\") == 0) {
        long_input = full;
    } else if (full.size() >= 2 && full[0] == L'\\' && full[1] == L'\\') {
        long_input = L"\\\\?\\UNC\\" + full.substr(2);
    } else if (full.size() >= 3 &&
               ((full[0] >= L'A' && full[0] <= L'Z') ||
                (full[0] >= L'a' && full[0] <= L'z')) &&
               full[1] == L':' && full[2] == L'\\') {
        long_input = L"\\\\?\\" + full;
    } else {
        long_input = full;
    }

    if (!long_input.empty()) {
        DWORD long_needed = GetLongPathNameW(long_input.c_str(), nullptr, 0);
        if (long_needed > 0) {
            std::wstring long_buf(long_needed, L'\0');
            DWORD long_written = GetLongPathNameW(long_input.c_str(), &long_buf[0], long_needed);
            if (long_written > 0 && long_written < long_needed) {
                long_buf.resize(long_written);
                full = std::move(long_buf);
            }
        }
    }

    for (wchar_t& ch : full) {
        if (ch == L'/') {
            ch = L'\\';
        }
    }
    if (full.size() >= 8 &&
        (CompareStringOrdinal(full.c_str(), 8, L"\\\\?\\UNC\\", 8, TRUE) == CSTR_EQUAL ||
         CompareStringOrdinal(full.c_str(), 8, L"\\\\.\\UNC\\", 8, TRUE) == CSTR_EQUAL)) {
        full = L"\\\\" + full.substr(8);
    } else if (full.size() >= 7 &&
               (full.compare(0, 4, L"\\\\?\\") == 0 ||
                full.compare(0, 4, L"\\\\.\\") == 0) &&
               ((full[4] >= L'A' && full[4] <= L'Z') ||
                (full[4] >= L'a' && full[4] <= L'z')) &&
               full[5] == L':' && full[6] == L'\\') {
        full.erase(0, 4);
    }

    out_canonical = TrimTrailingSeparators(std::move(full));
    return !out_canonical.empty();
}

std::wstring GetBaseTempDir() {
    std::wstring raw_dir;
    DWORD buf_len = MAX_PATH + 1;
    for (int attempt = 0; attempt < 4; ++attempt) {
        std::wstring temp_buf(buf_len, L'\0');
        DWORD len = GetTempPathW(buf_len, &temp_buf[0]);
        if (len == 0) {
            break;
        }
        if (len < buf_len) {
            temp_buf.resize(len);
            raw_dir = TrimTrailingSeparators(std::move(temp_buf));
            break;
        }
        if (len > 65535u) {
            break;
        }
        buf_len = len + 1;
    }

    if (raw_dir.empty()) {
        DWORD needed = GetEnvironmentVariableW(L"LOCALAPPDATA", nullptr, 0);
        if (needed > 0) {
            std::wstring local_app_data(needed, L'\0');
            DWORD written = GetEnvironmentVariableW(L"LOCALAPPDATA", &local_app_data[0], needed);
            if (written > 0 && written < needed) {
                local_app_data.resize(written);
                raw_dir = JoinPath(TrimTrailingSeparators(local_app_data), L"Temp");
            }
        }
    }

    if (raw_dir.empty()) {
        return {};
    }

    DWORD full_needed = GetFullPathNameW(raw_dir.c_str(), 0, nullptr, nullptr);
    if (full_needed > 0) {
        std::wstring full_buf(full_needed, L'\0');
        DWORD full_written = GetFullPathNameW(raw_dir.c_str(), full_needed, &full_buf[0], nullptr);
        if (full_written > 0 && full_written < full_needed) {
            full_buf.resize(full_written);
            return TrimTrailingSeparators(std::move(full_buf));
        }
    }
    return TrimTrailingSeparators(std::move(raw_dir));
}

bool IsSafeSessionTempDirForDeletion(const std::wstring& candidate, std::wstring& out_canonical) {
    out_canonical.clear();
    if (candidate.empty()) {
        return false;
    }

    std::wstring norm_target;
    if (!NormalizeCanonicalPath(candidate, norm_target)) {
        return false;
    }

    // (a) Strictly validate canonical prefix match inside %TEMP%.
    std::wstring raw_temp = GetBaseTempDir();
    std::wstring norm_temp;
    if (raw_temp.empty() || !NormalizeCanonicalPath(raw_temp, norm_temp)) {
        return false;
    }

    std::wstring expected_prefix = norm_temp;
    if (expected_prefix.back() != L'\\') {
        expected_prefix.push_back(L'\\');
    }
    if (norm_target.size() <= expected_prefix.size()) {
        return false;
    }
    if (CompareStringOrdinal(
            norm_target.c_str(), static_cast<int>(expected_prefix.size()),
            expected_prefix.c_str(), static_cast<int>(expected_prefix.size()),
            TRUE) != CSTR_EQUAL) {
        return false;
    }

    // (b) Validate that the directory leaf name starts with "Clean4399_Session_"
    //     and sits directly under %TEMP% (no nested traversal).
    std::wstring rel_leaf = norm_target.substr(expected_prefix.size());
    if (rel_leaf.find_first_of(L"\\/") != std::wstring::npos) {
        return false;
    }
    const size_t prefix_len = wcslen(kSessionDirPrefix);
    if (rel_leaf.size() <= prefix_len ||
        CompareStringOrdinal(
            rel_leaf.c_str(), static_cast<int>(prefix_len),
            kSessionDirPrefix, static_cast<int>(prefix_len),
            TRUE) != CSTR_EQUAL) {
        return false;
    }

    // (c) Validate that the root directory exists, is a directory, and is NOT a reparse point.
    const std::wstring ext_target = ToExtendedLengthPath(norm_target);
    DWORD attrs = GetFileAttributesW(ext_target.c_str());
    if (attrs == INVALID_FILE_ATTRIBUTES) {
        return false;
    }
    if ((attrs & FILE_ATTRIBUTE_DIRECTORY) == 0 ||
        (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
        return false;
    }

    out_canonical = std::move(norm_target);
    return true;
}

bool EnsureDirectoryExists(const std::wstring& dir) {
    if (dir.empty()) {
        return false;
    }
    const std::wstring ext_dir = ToExtendedLengthPath(dir);
    if (ext_dir.empty()) {
        return false;
    }
    DWORD attrs = GetFileAttributesW(ext_dir.c_str());
    if (attrs != INVALID_FILE_ATTRIBUTES) {
        return (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0 &&
               (attrs & FILE_ATTRIBUTE_REPARSE_POINT) == 0;
    }
    if (CreateDirectoryW(ext_dir.c_str(), nullptr)) {
        return true;
    }
    if (GetLastError() == ERROR_ALREADY_EXISTS) {
        attrs = GetFileAttributesW(ext_dir.c_str());
        return attrs != INVALID_FILE_ATTRIBUTES &&
               (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0 &&
               (attrs & FILE_ATTRIBUTE_REPARSE_POINT) == 0;
    }
    return false;
}

void ClearReadOnlyAttribute(const std::wstring& path) {
    const std::wstring ext_path = ToExtendedLengthPath(path);
    if (ext_path.empty()) {
        return;
    }
    Clean4399::ScopedKernelHandle h;
    h.Reset(CreateFileW(
        ext_path.c_str(),
        FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr,
        OPEN_EXISTING,
        FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS,
        nullptr));
    if (h.Get() == INVALID_HANDLE_VALUE) {
        return;
    }

    BY_HANDLE_FILE_INFORMATION info = {};
    if (GetFileInformationByHandle(h.Get(), &info) &&
        (info.dwFileAttributes & FILE_ATTRIBUTE_READONLY) != 0) {
        DWORD new_attrs = info.dwFileAttributes & ~FILE_ATTRIBUTE_READONLY;
        if (new_attrs == 0) {
            new_attrs = FILE_ATTRIBUTE_NORMAL;
        }
        FILE_BASIC_INFO basic_info = {};
        basic_info.FileAttributes = new_attrs;
        SetFileInformationByHandle(h.Get(), FileBasicInfo, &basic_info, sizeof(basic_info));
    }
}

// Opens a directory without following reparse points and verifies via GetFileInformationByHandle
// and GetFinalPathNameByHandleW that it is a real directory inside root_final_prefix.
// Keeping the handle open (without FILE_SHARE_DELETE) prevents TOCTOU directory swap while recursing.
HANDLE OpenVerifiedDirectoryNoReparse(const std::wstring& dir_path,
                                      const std::wstring& root_final_prefix,
                                      std::wstring* out_final_path = nullptr,
                                      bool* out_security_rejected = nullptr,
                                      DWORD* out_error = nullptr) {
    if (out_security_rejected) {
        *out_security_rejected = false;
    }
    if (out_error) {
        *out_error = ERROR_SUCCESS;
    }

    const std::wstring ext_dir = ToExtendedLengthPath(dir_path);
    if (ext_dir.empty()) {
        if (out_security_rejected) {
            *out_security_rejected = true;
        }
        if (out_error) {
            *out_error = ERROR_INVALID_NAME;
        }
        return INVALID_HANDLE_VALUE;
    }

    Clean4399::ScopedKernelHandle hDir(CreateFileW(
        ext_dir.c_str(),
        FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        nullptr,
        OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
        nullptr));
    if (hDir.Get() == INVALID_HANDLE_VALUE) {
        if (out_error) {
            *out_error = GetLastError();
        }
        return INVALID_HANDLE_VALUE;
    }

    BY_HANDLE_FILE_INFORMATION bhfi = {};
    if (!GetFileInformationByHandle(hDir.Get(), &bhfi)) {
        if (out_error) {
            *out_error = GetLastError();
        }
        return INVALID_HANDLE_VALUE;
    }

    const bool is_dir = (bhfi.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
    const bool is_reparse = (bhfi.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
    if (!is_dir || is_reparse) {
        if (out_security_rejected) {
            *out_security_rejected = true;
        }
        if (out_error) {
            *out_error = ERROR_ACCESS_DENIED;
        }
        return INVALID_HANDLE_VALUE;
    }

    std::wstring final_path;
    if (!GetFinalPathForHandle(hDir.Get(), final_path)) {
        const DWORD final_err = GetLastError();
        if (out_error) {
            *out_error = (final_err != ERROR_SUCCESS) ? final_err : ERROR_GEN_FAILURE;
        }
        return INVALID_HANDLE_VALUE;
    }

    bool verified = false;
    if (root_final_prefix.empty()) {
        verified = true;
    } else if (final_path.size() > root_final_prefix.size() &&
               CompareStringOrdinal(
                   final_path.c_str(), static_cast<int>(root_final_prefix.size()),
                   root_final_prefix.c_str(), static_cast<int>(root_final_prefix.size()),
                   TRUE) == CSTR_EQUAL) {
        verified = true;
    }

    if (!verified) {
        if (out_security_rejected) {
            *out_security_rejected = true;
        }
        if (out_error) {
            *out_error = ERROR_ACCESS_DENIED;
        }
        return INVALID_HANDLE_VALUE;
    }

    if (out_final_path) {
        *out_final_path = std::move(final_path);
    }
    return hDir.Release();
}

void DeleteDirectoryContentsRecursive(const std::wstring& dir,
                                      const std::wstring& root_final_prefix,
                                      int& cleaned_files_count,
                                      int depth = 0) {
    if (depth >= kMaxDeleteRecursionDepth) {
        return;
    }

    const std::wstring trimmed_dir = TrimTrailingSeparators(dir);
    std::wstring search_pattern = JoinPath(trimmed_dir, L"*");
    const std::wstring ext_search = ToExtendedLengthPath(search_pattern);
    WIN32_FIND_DATAW find_data{};
    ScopedFindHandle hFind(FindFirstFileW(ext_search.c_str(), &find_data));
    if (!hFind) {
        return;
    }

    do {
        if (wcscmp(find_data.cFileName, L".") == 0 || wcscmp(find_data.cFileName, L"..") == 0) {
            continue;
        }

        std::wstring child_path = JoinPath(trimmed_dir, find_data.cFileName);
        const bool is_dir = (find_data.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
        const bool is_reparse = (find_data.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
        const bool is_readonly = (find_data.dwFileAttributes & FILE_ATTRIBUTE_READONLY) != 0;
        const std::wstring ext_child_path = ToExtendedLengthPath(child_path);

        if (is_dir) {
            std::wstring child_final;
            if (!is_reparse) {
                Clean4399::ScopedKernelHandle hChild(
                    OpenVerifiedDirectoryNoReparse(
                        child_path, root_final_prefix, &child_final, nullptr, nullptr));
                if (hChild.Get() != INVALID_HANDLE_VALUE) {
                    DeleteDirectoryContentsRecursive(
                        child_final, root_final_prefix, cleaned_files_count, depth + 1);
                    hChild.Reset();
                }
            }
            const std::wstring& remove_path = child_final.empty() ? child_path : child_final;
            const std::wstring ext_remove_path =
                child_final.empty() ? ext_child_path : ToExtendedLengthPath(child_final);
            if (is_readonly) {
                ClearReadOnlyAttribute(remove_path);
            }
            if (!RemoveDirectoryW(ext_remove_path.c_str()) && !is_readonly &&
                GetLastError() == ERROR_ACCESS_DENIED) {
                ClearReadOnlyAttribute(remove_path);
                RemoveDirectoryW(ext_remove_path.c_str());
            }
        } else {
            if (is_readonly) {
                ClearReadOnlyAttribute(child_path);
            }
            if (DeleteFileW(ext_child_path.c_str())) {
                ++cleaned_files_count;
            } else if (!is_readonly && GetLastError() == ERROR_ACCESS_DENIED) {
                ClearReadOnlyAttribute(child_path);
                if (DeleteFileW(ext_child_path.c_str())) {
                    ++cleaned_files_count;
                }
            }
        }
    } while (FindNextFileW(hFind.Get(), &find_data));
}

bool ShouldCleanCacheEntry(const INTERNET_CACHE_ENTRY_INFOW* entry) {
    if (!entry || !entry->lpszSourceUrlName) {
        return false;
    }

    // Never touch cookies or browsing history entries.
    if ((entry->CacheEntryType & (COOKIE_CACHE_ENTRY | URLHISTORY_CACHE_ENTRY)) != 0) {
        return false;
    }

    if (_wcsnicmp(entry->lpszSourceUrlName, L"cookie:", 7) == 0 ||
        _wcsnicmp(entry->lpszSourceUrlName, L"visited:", 8) == 0) {
        return false;
    }

    // Delegate to shared 4399 cache URL matcher (single source of truth with game_tools.cpp).
    return c499::Is4399CacheUrl(entry->lpszSourceUrlName);
}

struct ScopedUrlCacheFindHandle {
    HANDLE handle = nullptr;

    ScopedUrlCacheFindHandle() = default;
    ~ScopedUrlCacheFindHandle() noexcept { Reset(); }

    ScopedUrlCacheFindHandle(const ScopedUrlCacheFindHandle&) = delete;
    ScopedUrlCacheFindHandle& operator=(const ScopedUrlCacheFindHandle&) = delete;

    void Reset(HANDLE h = nullptr) noexcept {
        if (handle != nullptr) {
            FindCloseUrlCache(handle);
        }
        handle = h;
    }

    explicit operator bool() const noexcept { return handle != nullptr; }
};

bool IsAnyClean4399LauncherRunning();

int Clean4399WinInetCache() {
    // Cross-process mutex with short timeout: skip if another Guard is already cleaning WinINet cache.
    ScopedMutexLock wininet_lock(kWinInetCleanMutexName, 500);
    if (!wininet_lock.locked) {
        return 0;
    }
    if (IsAnyClean4399LauncherRunning()) {
        return 0;
    }

    constexpr ULONGLONG kWinInetEnumBudgetMs = 1500;
    constexpr ULONGLONG kWinInetDeleteBudgetMs = 1000;
    const ULONGLONG enum_start_tick = GetTickCount64();

    DWORD buf_size = 4096;
    std::vector<BYTE> buffer(buf_size);

    ScopedUrlCacheFindHandle find_guard;
    for (int retry = 0; retry <= kMaxCacheInsufficientBufRetries; ++retry) {
        buf_size = static_cast<DWORD>(buffer.size());
        HANDLE h = FindFirstUrlCacheEntryExW(
            nullptr,
            0,
            NORMAL_CACHE_ENTRY | SPARSE_CACHE_ENTRY | STICKY_CACHE_ENTRY,
            0,
            reinterpret_cast<LPINTERNET_CACHE_ENTRY_INFOW>(buffer.data()),
            &buf_size,
            nullptr,
            nullptr,
            nullptr);
        if (h != nullptr) {
            find_guard.Reset(h);
            break;
        }
        if (GetLastError() != ERROR_INSUFFICIENT_BUFFER ||
            retry == kMaxCacheInsufficientBufRetries ||
            buf_size == 0 || buf_size > kMaxCacheEntryBufSize) {
            break;
        }
        buffer.resize(buf_size);
    }

    if (!find_guard) {
        return 0;
    }

    std::vector<std::wstring> urls_to_delete;
    while (true) {
        auto* entry = reinterpret_cast<LPINTERNET_CACHE_ENTRY_INFOW>(buffer.data());
        if (ShouldCleanCacheEntry(entry)) {
            urls_to_delete.emplace_back(entry->lpszSourceUrlName);
        }

        if (GetTickCount64() - enum_start_tick >= kWinInetEnumBudgetMs) {
            break;
        }

        BOOL ok = FALSE;
        for (int retry = 0; retry <= kMaxCacheInsufficientBufRetries; ++retry) {
            buf_size = static_cast<DWORD>(buffer.size());
            ok = FindNextUrlCacheEntryExW(
                find_guard.handle,
                reinterpret_cast<LPINTERNET_CACHE_ENTRY_INFOW>(buffer.data()),
                &buf_size,
                nullptr,
                nullptr,
                nullptr);
            if (ok) {
                break;
            }
            if (GetLastError() != ERROR_INSUFFICIENT_BUFFER ||
                retry == kMaxCacheInsufficientBufRetries ||
                buf_size == 0 || buf_size > kMaxCacheEntryBufSize) {
                break;
            }
            buffer.resize(buf_size);
        }

        if (!ok) {
            break;
        }
    }

    find_guard.Reset();

    const ULONGLONG delete_start_tick = GetTickCount64();
    int deleted_count = 0;
    for (const auto& url : urls_to_delete) {
        if (GetTickCount64() - delete_start_tick >= kWinInetDeleteBudgetMs) {
            break;
        }
        if (DeleteUrlCacheEntryW(url.c_str())) {
            ++deleted_count;
        }
    }
    return deleted_count;
}

std::wstring GetCurrentExecutableFileName() {
    std::vector<wchar_t> buffer(MAX_PATH);
    for (;;) {
        DWORD len = GetModuleFileNameW(nullptr, buffer.data(), static_cast<DWORD>(buffer.size()));
        if (len == 0) {
            return {};
        }
        if (len < buffer.size() - 1 || buffer.size() >= 32768) {
            std::wstring full(buffer.data(), len);
            size_t pos = full.find_last_of(L"\\/");
            return (pos == std::wstring::npos) ? full : full.substr(pos + 1);
        }
        buffer.resize(buffer.size() * 2);
    }
}

bool IsAnyMatchingProcessRunningInCurrentSession(bool include_other_guards) {
    Clean4399::ScopedKernelHandle snap(CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0));
    if (snap.Get() == INVALID_HANDLE_VALUE) {
        // Fail safe: avoid removing shared resources if process enumeration fails.
        return true;
    }

    const DWORD current_pid = GetCurrentProcessId();
    const std::wstring current_exe_name =
        include_other_guards ? GetCurrentExecutableFileName() : std::wstring();
    DWORD current_session = 0;
    const bool have_current_session =
        (ProcessIdToSessionId(current_pid, &current_session) != FALSE);

    PROCESSENTRY32W pe = {};
    pe.dwSize = sizeof(pe);
    bool found = false;
    if (Process32FirstW(snap.Get(), &pe)) {
        do {
            if (pe.th32ProcessID == current_pid) {
                continue;
            }
            const bool is_launcher = (_wcsicmp(pe.szExeFile, kLauncherExeName) == 0);
            const bool is_guard =
                include_other_guards &&
                (_wcsicmp(pe.szExeFile, kGuardExeName) == 0 ||
                 (!current_exe_name.empty() &&
                  _wcsicmp(pe.szExeFile, current_exe_name.c_str()) == 0));
            if (!is_launcher && !is_guard) {
                continue;
            }
            if (have_current_session) {
                DWORD proc_session = 0;
                if (ProcessIdToSessionId(pe.th32ProcessID, &proc_session) &&
                    proc_session != current_session) {
                    continue;
                }
            }
            found = true;
            break;
        } while (Process32NextW(snap.Get(), &pe));
    }

    return found;
}

bool IsAnyClean4399LauncherRunning() {
    return IsAnyMatchingProcessRunningInCurrentSession(false);
}

void DeleteTempHkcuKeyIfMarked(const wchar_t* subkey) {
    ScopedRegKey hKey;
    if (RegOpenKeyExW(HKEY_CURRENT_USER, subkey, 0,
                      KEY_READ | KEY_SET_VALUE | DELETE | KEY_WOW64_32KEY,
                      hKey.Put()) != ERROR_SUCCESS) {
        return;
    }

    wchar_t marker[8] = {};
    DWORD sz = sizeof(marker) - sizeof(wchar_t);
    DWORD type = 0;
    const bool is_temp = (RegQueryValueExW(hKey.Get(), L"Clean4399Temp", nullptr, &type,
                                           reinterpret_cast<LPBYTE>(marker), &sz) == ERROR_SUCCESS &&
                          type == REG_SZ && wcscmp(marker, L"1") == 0);
    if (!is_temp) {
        return;
    }

    const LSTATUS tree_rc = RegDeleteTreeW(hKey.Get(), nullptr);
    hKey.Reset();
    const LSTATUS key_rc = RegDeleteKeyExW(HKEY_CURRENT_USER, subkey, KEY_WOW64_32KEY, 0);
    const bool tree_ok = (tree_rc == ERROR_SUCCESS || tree_rc == ERROR_FILE_NOT_FOUND);
    const bool key_ok = (key_rc == ERROR_SUCCESS || key_rc == ERROR_FILE_NOT_FOUND);
    if (!tree_ok || !key_ok) {
        ScopedRegKey hRestore;
        if (RegOpenKeyExW(HKEY_CURRENT_USER, subkey, 0,
                          KEY_SET_VALUE | KEY_WOW64_32KEY,
                          hRestore.Put()) == ERROR_SUCCESS) {
            static constexpr wchar_t kMarkerVal[] = L"1";
            RegSetValueExW(hRestore.Get(), L"Clean4399Temp", 0, REG_SZ,
                           reinterpret_cast<const BYTE*>(kMarkerVal),
                           static_cast<DWORD>(sizeof(kMarkerVal)));
        }
    }
}

void DeleteSessionDirSafe(const std::wstring& session_dir, int& cleaned_files_count, int max_retries) {
    constexpr DWORD kRetryIntervalMs = 150;

    for (int attempt = 0; attempt < max_retries; ++attempt) {
        std::wstring target_dir;
        if (!IsSafeSessionTempDirForDeletion(session_dir, target_dir)) {
            break;
        }

        std::wstring raw_temp = GetBaseTempDir();
        std::wstring norm_temp;
        if (raw_temp.empty() || !NormalizeCanonicalPath(raw_temp, norm_temp)) {
            break;
        }

        std::wstring temp_final;
        bool temp_security_rejected = false;
        DWORD temp_open_err = ERROR_SUCCESS;
        Clean4399::ScopedKernelHandle hTemp(
            OpenVerifiedDirectoryNoReparse(
                norm_temp, L"", &temp_final, &temp_security_rejected, &temp_open_err));
        if (hTemp.Get() == INVALID_HANDLE_VALUE) {
            if (temp_security_rejected ||
                temp_open_err == ERROR_FILE_NOT_FOUND ||
                temp_open_err == ERROR_PATH_NOT_FOUND) {
                break;
            }
            if (attempt + 1 < max_retries) {
                Sleep(kRetryIntervalMs);
            }
            continue;
        }

        std::wstring temp_final_prefix = temp_final;
        if (!temp_final_prefix.empty() && temp_final_prefix.back() != L'\\') {
            temp_final_prefix.push_back(L'\\');
        }
        if (temp_final_prefix.empty()) {
            break;
        }

        std::wstring root_final;
        bool security_rejected = false;
        DWORD open_err = ERROR_SUCCESS;
        Clean4399::ScopedKernelHandle hRoot(
            OpenVerifiedDirectoryNoReparse(
                target_dir, temp_final_prefix, &root_final, &security_rejected, &open_err));
        if (hRoot.Get() == INVALID_HANDLE_VALUE) {
            if (security_rejected ||
                open_err == ERROR_FILE_NOT_FOUND ||
                open_err == ERROR_PATH_NOT_FOUND) {
                break;
            }
            if (attempt + 1 < max_retries) {
                Sleep(kRetryIntervalMs);
            }
            continue;
        }

        if (root_final.size() <= temp_final_prefix.size()) {
            break;
        }
        const std::wstring rel_leaf = root_final.substr(temp_final_prefix.size());
        const size_t prefix_len = wcslen(kSessionDirPrefix);
        if (rel_leaf.find_first_of(L"\\/") != std::wstring::npos ||
            rel_leaf.size() <= prefix_len ||
            CompareStringOrdinal(
                rel_leaf.c_str(), static_cast<int>(prefix_len),
                kSessionDirPrefix, static_cast<int>(prefix_len),
                TRUE) != CSTR_EQUAL) {
            break;
        }

        std::wstring root_final_prefix = root_final;
        if (!root_final_prefix.empty() && root_final_prefix.back() != L'\\') {
            root_final_prefix.push_back(L'\\');
        }

        DeleteDirectoryContentsRecursive(
            root_final, root_final_prefix, cleaned_files_count, 0);
        hRoot.Reset();

        ClearReadOnlyAttribute(root_final);
        const std::wstring ext_root_final = ToExtendedLengthPath(root_final);
        BOOL root_removed = RemoveDirectoryW(ext_root_final.c_str());
        if (root_removed) {
            break;
        }

        DWORD err = GetLastError();
        if (err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND) {
            break;
        }

        if (attempt + 1 < max_retries) {
            Sleep(kRetryIntervalMs);
        }
    }
}

void CleanupTempIeFeatureKey(const wchar_t* subkey) {
    ScopedRegKey hKey;
    if (RegOpenKeyExW(HKEY_CURRENT_USER, subkey, 0,
                      KEY_QUERY_VALUE | KEY_SET_VALUE | KEY_WOW64_32KEY,
                      hKey.Put()) != ERROR_SUCCESS) {
        return;
    }
    const std::wstring marker_name = std::wstring(kLauncherExeName) + L".Clean4399Temp";
    DWORD marker_val = 0;
    DWORD sz = sizeof(marker_val);
    DWORD type = 0;
    if (RegQueryValueExW(hKey.Get(), marker_name.c_str(), nullptr, &type,
                         reinterpret_cast<LPBYTE>(&marker_val), &sz) == ERROR_SUCCESS &&
        type == REG_DWORD && marker_val == 1) {
        const LSTATUS del_main_rc = RegDeleteValueW(hKey.Get(), kLauncherExeName);
        if (del_main_rc == ERROR_SUCCESS || del_main_rc == ERROR_FILE_NOT_FOUND) {
            RegDeleteValueW(hKey.Get(), marker_name.c_str());
        }
    }
}

void CleanupTempHkcuFlashRegistration(bool fast_shutdown) {
    // Cross-process mutex shared with Clean4399Launcher.exe flash_isolator.cpp
    const DWORD mutex_wait_ms = fast_shutdown ? 750 : 5000;
    ScopedMutexLock reg_lock(kHkcuRegMutexName, mutex_wait_ms);
    if (!reg_lock.locked) {
        return;
    }

    // ONLY run cleanup if mutex was acquired and no launcher is running in this session.
    if (!IsAnyClean4399LauncherRunning()) {
        static const wchar_t* const kFlashKeys[] = {
            L"Software\\Classes\\CLSID\\{D27CDB6E-AE6D-11CF-96B8-444553540000}",
            L"Software\\Classes\\CLSID\\{43994399-AE6D-11CF-96B8-444553540001}",
            L"Software\\Classes\\ShockwaveFlash.ShockwaveFlash",
            L"Software\\Classes\\TypeLib\\{D27CDB6B-AE6D-11CF-96B8-444553540000}",
        };
        for (const wchar_t* key : kFlashKeys) {
            DeleteTempHkcuKeyIfMarked(key);
        }

        CleanupTempIeFeatureKey(
            L"Software\\Microsoft\\Internet Explorer\\Main\\FeatureControl\\FEATURE_BROWSER_EMULATION");
        CleanupTempIeFeatureKey(
            L"Software\\Microsoft\\Internet Explorer\\Main\\FeatureControl\\FEATURE_GPU_RENDERING");
    }
}

} // namespace

bool PrepareSessionTempDir(SessionContext& ctx) {
    std::wstring base_temp_dir = GetBaseTempDir();
    if (base_temp_dir.empty()) {
        return false;
    }

    if (!EnsureDirectoryExists(base_temp_dir)) {
        return false;
    }

    // Serialize directory creation + .session.lock acquisition against concurrent
    // SweepStaleSessionTempDirs so a newly created active directory cannot be
    // swept during the gap before .session.lock is opened.
    ScopedMutexLock sweep_lock(kOrphanSweepMutexName, 3000);
    if (!sweep_lock.locked) {
        return false;
    }

    const DWORD pid = GetCurrentProcessId();
    const ULONGLONG tick = GetTickCount64();

    for (int attempt = 0; attempt < 10; ++attempt) {
        const std::wstring suffix = FormatHexU64(GenerateRandomU64());
        std::wstring candidate = JoinPath(
            base_temp_dir,
            std::wstring(kSessionDirPrefix) + std::to_wstring(pid) + L"_" +
                std::to_wstring(tick) + L"_" + suffix);
        const std::wstring ext_candidate = ToExtendedLengthPath(candidate);
        if (ext_candidate.empty()) {
            return false;
        }
        if (CreateDirectoryW(ext_candidate.c_str(), nullptr)) {
            if (!AcquireSessionDirLock(candidate)) {
                RemoveDirectoryW(ext_candidate.c_str());
                return false;
            }
            ctx.session_temp_dir = candidate;
            return true;
        }
        if (GetLastError() != ERROR_ALREADY_EXISTS) {
            return false;
        }
    }

    return false;
}

void SweepStaleSessionTempDirs() {
    ScopedMutexLock sweep_lock(kOrphanSweepMutexName, 3000);
    if (!sweep_lock.locked) {
        return;
    }

    if (!IsAnyMatchingProcessRunningInCurrentSession(true)) {
        std::wstring base_temp_dir = GetBaseTempDir();
        if (!base_temp_dir.empty()) {
            const std::wstring pattern =
                JoinPath(base_temp_dir, std::wstring(kSessionDirPrefix) + L"*");
            const std::wstring ext_pattern = ToExtendedLengthPath(pattern);
            WIN32_FIND_DATAW fd = {};
            ScopedFindHandle hFind(ext_pattern.empty()
                                       ? INVALID_HANDLE_VALUE
                                       : FindFirstFileW(ext_pattern.c_str(), &fd));
            if (hFind) {
                auto filetime_to_u64 = [](const FILETIME& ft) noexcept -> uint64_t {
                    return (static_cast<uint64_t>(ft.dwHighDateTime) << 32) |
                           static_cast<uint64_t>(ft.dwLowDateTime);
                };
                FILETIME now_ft = {};
                GetSystemTimeAsFileTime(&now_ft);
                const uint64_t now_100ns = filetime_to_u64(now_ft);
                constexpr uint64_t kFreshSessionGrace100ns = 50000000ULL; // 5s in 100ns units

                std::vector<std::wstring> stale_dirs;
                do {
                    if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0) {
                        continue;
                    }
                    if ((fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0 &&
                        (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0) {
                        const uint64_t created_100ns = filetime_to_u64(fd.ftCreationTime);
                        if (created_100ns != 0 &&
                            (now_100ns <= created_100ns ||
                             (now_100ns - created_100ns) < kFreshSessionGrace100ns)) {
                            continue;
                        }
                        stale_dirs.push_back(JoinPath(base_temp_dir, fd.cFileName));
                    }
                } while (FindNextFileW(hFind.Get(), &fd));

                hFind.Reset();

                int dummy_cleaned = 0;
                for (const auto& dir : stale_dirs) {
                    if (IsSessionDirLockedByActiveGuard(dir)) {
                        continue;
                    }
                    DeleteSessionDirSafe(dir, dummy_cleaned, 2);
                }
            }
        }
    }

}

void CleanupSessionAfterExit(SessionContext& ctx, bool clean_wininet_cache, bool fast_shutdown) {
    CleanupTempHkcuFlashRegistration(fast_shutdown);
    ctx.cleaned_files_count = 0;
    ctx.cleaned_cache_entries = 0;

    ReleaseCurrentSessionLock();
    if (!ctx.session_temp_dir.empty()) {
        const int max_retries = fast_shutdown ? 2 : 5;
        DeleteSessionDirSafe(ctx.session_temp_dir, ctx.cleaned_files_count, max_retries);
    }

    if (clean_wininet_cache && !IsAnyClean4399LauncherRunning()) {
        ctx.cleaned_cache_entries = Clean4399WinInetCache();
    }
}

} // namespace guard
