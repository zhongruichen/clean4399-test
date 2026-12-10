#include "guard_common.h"
#include "cold_storage.h"
#include "../src/cross_il_mutex.h"

#include <shellapi.h>
#include <algorithm>
#include <cwchar>
#include <iterator>
#include <utility>

namespace {

constexpr const wchar_t* kTargetLauncherExe = L"Clean4399Launcher.exe";
constexpr const wchar_t* kColdPackageName = L"launcher.pkg";
constexpr const wchar_t* kShutdownWndClass = L"Clean4399SafeLaunchGuardShutdownWnd";
constexpr const wchar_t* kColdPkgMutexPrefix = L"Local\\Clean4399_ColdPkgLock_";
constexpr DWORD kColdPkgLockTimeoutMs = 15000;

std::wstring ExpandLongPathBestEffort(const std::wstring& path) {
    if (path.empty()) {
        return path;
    }
    // Always prepend extended-length prefix for absolute paths before calling
    // GetLongPathNameW so a short (<240 chars) 8.3 path whose expanded form
    // exceeds MAX_PATH still succeeds on Win7 / non-LongPathAware systems.
    std::wstring query;
    if (path.compare(0, 4, L"\\\\?\\") == 0 || path.compare(0, 4, L"\\\\.\\") == 0) {
        query = path;
    } else {
        std::wstring norm = path;
        for (wchar_t& ch : norm) {
            if (ch == L'/') {
                ch = L'\\';
            }
        }
        if (norm.compare(0, 4, L"\\\\?\\") == 0 || norm.compare(0, 4, L"\\\\.\\") == 0) {
            query = std::move(norm);
        } else if (norm.size() > 2 && norm[0] == L'\\' && norm[1] == L'\\' && norm[2] != L'\\') {
            query = L"\\\\?\\UNC\\" + norm.substr(2);
        } else if (norm.size() >= 3 &&
                   ((norm[0] >= L'A' && norm[0] <= L'Z') || (norm[0] >= L'a' && norm[0] <= L'z')) &&
                   norm[1] == L':' && norm[2] == L'\\') {
            query = L"\\\\?\\" + norm;
        } else {
            query = path;
        }
    }
    const DWORD needed = GetLongPathNameW(query.c_str(), nullptr, 0);
    if (needed == 0 || needed > 32768) {
        return path;
    }
    std::wstring buf(needed, L'\0');
    for (int attempt = 0; attempt < 2; ++attempt) {
        const DWORD cap = static_cast<DWORD>(buf.size());
        const DWORD written = GetLongPathNameW(query.c_str(), &buf[0], cap);
        if (written == 0) {
            return path;
        }
        if (written < cap) {
            buf.resize(written);
            return buf;
        }
        if (written > 32768) {
            return path;
        }
        buf.resize(written);
    }
    return path;
}

std::wstring NormalizeDirForHash(const std::wstring& dir) {
    std::wstring norm = ExpandLongPathBestEffort(dir);
    for (wchar_t& ch : norm) {
        if (ch == L'/') {
            ch = L'\\';
        }
    }
    if (norm.size() > 8 &&
        (_wcsnicmp(norm.c_str(), L"\\\\?\\UNC\\", 8) == 0 ||
         _wcsnicmp(norm.c_str(), L"\\\\.\\UNC\\", 8) == 0)) {
        norm = L"\\\\" + norm.substr(8);
    } else if (norm.size() > 4 &&
               (norm.compare(0, 4, L"\\\\?\\") == 0 ||
                norm.compare(0, 4, L"\\\\.\\") == 0)) {
        norm = norm.substr(4);
    }
    if (!norm.empty()) {
        CharLowerBuffW(&norm[0], static_cast<DWORD>(norm.size()));
    }
    return guard::TrimTrailingSeparators(std::move(norm));
}

uint64_t ComputeFnv1a64(const std::wstring& text) noexcept {
    uint64_t hash = 14695981039346656037ULL;
    for (wchar_t ch : text) {
        const uint16_t u = static_cast<uint16_t>(ch);
        hash ^= static_cast<uint64_t>(u & 0xFFu);
        hash *= 1099511628211ULL;
        hash ^= static_cast<uint64_t>((u >> 8) & 0xFFu);
        hash *= 1099511628211ULL;
    }
    return hash;
}

std::wstring BuildColdPkgMutexName(const std::wstring& guard_dir) {
    const std::wstring norm = NormalizeDirForHash(guard_dir);
    return std::wstring(kColdPkgMutexPrefix) + guard::FormatHexU64(ComputeFnv1a64(norm));
}

bool IsOrphanColdPkgTempName(const wchar_t* name) noexcept {
    if (!name) {
        return false;
    }
    constexpr const wchar_t* kPrefix = L"launcher.pkg.";
    constexpr const wchar_t* kSuffix = L".tmp";
    const size_t prefix_len = std::wcslen(kPrefix);
    const size_t suffix_len = std::wcslen(kSuffix);
    const size_t name_len = std::wcslen(name);
    if (name_len <= prefix_len + suffix_len) {
        return false;
    }
    if (_wcsnicmp(name, kPrefix, prefix_len) != 0) {
        return false;
    }
    return _wcsicmp(name + (name_len - suffix_len), kSuffix) == 0;
}

void SweepOrphanColdPkgTempFiles(const std::wstring& guard_dir) noexcept {
    if (guard_dir.empty()) {
        return;
    }
    try {
        constexpr DWORD kSkipAttrs =
            FILE_ATTRIBUTE_DIRECTORY |
            FILE_ATTRIBUTE_REPARSE_POINT |
            FILE_ATTRIBUTE_READONLY |
            FILE_ATTRIBUTE_SYSTEM |
            FILE_ATTRIBUTE_DEVICE |
            FILE_ATTRIBUTE_OFFLINE;

        const std::wstring pattern = guard::ToExtendedLengthPath(
            guard::JoinPath(guard_dir, std::wstring(kColdPackageName) + L".*.tmp"));
        class ScopedFindHandle {
        public:
            explicit ScopedFindHandle(HANDLE h) noexcept : handle_(h) {}
            ~ScopedFindHandle() {
                if (handle_ != INVALID_HANDLE_VALUE && handle_ != nullptr) {
                    FindClose(handle_);
                }
            }

            ScopedFindHandle(const ScopedFindHandle&) = delete;
            ScopedFindHandle& operator=(const ScopedFindHandle&) = delete;

            HANDLE get() const noexcept { return handle_; }
            bool valid() const noexcept {
                return handle_ != INVALID_HANDLE_VALUE && handle_ != nullptr;
            }

        private:
            HANDLE handle_ = INVALID_HANDLE_VALUE;
        };

        WIN32_FIND_DATAW fd = {};
        ScopedFindHandle find_handle(FindFirstFileW(pattern.c_str(), &fd));
        if (!find_handle.valid()) {
            return;
        }

        size_t removed_count = 0;
        do {
            if ((fd.dwFileAttributes & kSkipAttrs) != 0) {
                continue;
            }
            if (!IsOrphanColdPkgTempName(fd.cFileName)) {
                continue;
            }
            const std::wstring candidate = guard::ToExtendedLengthPath(
                guard::JoinPath(guard_dir, fd.cFileName));
            // Open exclusively with DELETE | FILE_READ_ATTRIBUTES so in-use/locked
            // files are never touched and GetFileInformationByHandle can re-verify
            // attributes on the opened handle to avoid TOCTOU races.
            HANDLE h = CreateFileW(
                candidate.c_str(),
                DELETE | FILE_READ_ATTRIBUTES,
                0,
                nullptr,
                OPEN_EXISTING,
                FILE_FLAG_OPEN_REPARSE_POINT,
                nullptr);
            if (h == INVALID_HANDLE_VALUE) {
                continue;
            }
            BY_HANDLE_FILE_INFORMATION info = {};
            if (GetFileInformationByHandle(h, &info) &&
                (info.dwFileAttributes & kSkipAttrs) == 0) {
                FILE_DISPOSITION_INFO disp = {};
                disp.DeleteFile = TRUE;
                if (SetFileInformationByHandle(h, FileDispositionInfo, &disp, sizeof(disp))) {
                    ++removed_count;
                }
            }
            CloseHandle(h);
        } while (FindNextFileW(find_handle.get(), &fd));

        if (removed_count > 0) {
            OutputDebugStringW(
                L"[SafeLaunchGuard] Swept orphan launcher.pkg.*.tmp file(s).\n");
        }
    } catch (...) {
    }
}

class ScopedColdPkgLock {
public:
    ScopedColdPkgLock() = default;
    ~ScopedColdPkgLock() { Release(); }

    ScopedColdPkgLock(const ScopedColdPkgLock&) = delete;
    ScopedColdPkgLock& operator=(const ScopedColdPkgLock&) = delete;

    bool Acquire(const std::wstring& guard_dir,
                 DWORD timeout_ms,
                 bool* out_timed_out = nullptr) noexcept {
        Release();
        if (out_timed_out) {
            *out_timed_out = false;
        }
        if (guard_dir.empty()) {
            return false;
        }
        try {
            const std::wstring mutex_name = BuildColdPkgMutexName(guard_dir);
            HANDLE h = Clean4399::CreateOrOpenCrossIlMutex(mutex_name);
            if (h == nullptr) {
                return false;
            }
            const DWORD wait_res = WaitForSingleObject(h, timeout_ms);
            if (wait_res == WAIT_OBJECT_0 || wait_res == WAIT_ABANDONED) {
                if (wait_res == WAIT_ABANDONED) {
                    OutputDebugStringW(
                        L"[SafeLaunchGuard] Recovered abandoned cold-storage package mutex.\n");
                }
                mutex_handle_ = h;
                mutex_locked_ = true;
                return true;
            }
            if (wait_res == WAIT_TIMEOUT && out_timed_out) {
                *out_timed_out = true;
            }
            CloseHandle(h);
            return false;
        } catch (...) {
            return false;
        }
    }

    void Release() noexcept {
        if (mutex_handle_ != nullptr) {
            if (mutex_locked_) {
                ReleaseMutex(mutex_handle_);
                mutex_locked_ = false;
            }
            CloseHandle(mutex_handle_);
            mutex_handle_ = nullptr;
        }
    }

private:
    HANDLE mutex_handle_ = nullptr;
    bool mutex_locked_ = false;
};

void HardenDllSearchOrder() {
    HMODULE kernel32 = GetModuleHandleW(L"kernel32.dll");
    if (kernel32) {
        using SetDefaultDllDirectoriesFn = BOOL(WINAPI*)(DWORD);
        FARPROC proc = GetProcAddress(kernel32, "SetDefaultDllDirectories");
        auto set_default_dll_dirs = reinterpret_cast<SetDefaultDllDirectoriesFn>(
            reinterpret_cast<void*>(proc));
        if (set_default_dll_dirs) {
            constexpr DWORD kLoadLibrarySearchSystem32 = 0x00000800;
            if (set_default_dll_dirs(kLoadLibrarySearchSystem32)) {
                return;
            }
        }
    }
    // Fallback for older Windows 7 systems where SetDefaultDllDirectories is unavailable.
    SetDllDirectoryW(L"");
}

void RunCleanupOnce(guard::SessionContext& ctx, bool clean_wininet_cache, bool fast_shutdown = false) {
    if (ctx.cleanup_done) {
        return;
    }
    ctx.cleanup_done = true;
    guard::CleanupSessionAfterExit(ctx, clean_wininet_cache, fast_shutdown);
}

void WaitForJobProcessesToDrain(HANDLE job_handle, DWORD max_wait_ms) noexcept {
    if (job_handle == nullptr || job_handle == INVALID_HANDLE_VALUE) {
        return;
    }
    constexpr DWORD kPollIntervalMs = 25;
    const ULONGLONG deadline = GetTickCount64() + max_wait_ms;
    for (;;) {
        JOBOBJECT_BASIC_ACCOUNTING_INFORMATION acct = {};
        if (!QueryInformationJobObject(
                job_handle,
                JobObjectBasicAccountingInformation,
                &acct,
                sizeof(acct),
                nullptr)) {
            break;
        }
        if (acct.ActiveProcesses == 0) {
            break;
        }
        const ULONGLONG now = GetTickCount64();
        if (now >= deadline) {
            break;
        }
        const DWORD remaining = static_cast<DWORD>(deadline - now);
        Sleep((remaining < kPollIntervalMs) ? remaining : kPollIntervalMs);
    }
}

LRESULT CALLBACK ShutdownWndProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    if (msg == WM_NCCREATE) {
        auto* cs = reinterpret_cast<CREATESTRUCTW*>(lParam);
        if (cs) {
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(cs->lpCreateParams));
        }
        return DefWindowProcW(hwnd, msg, wParam, lParam);
    }

    if (msg == WM_QUERYENDSESSION) {
        return TRUE;
    }

    if (msg == WM_ENDSESSION) {
        if (wParam != 0) {
            auto* ctx = reinterpret_cast<guard::SessionContext*>(
                GetWindowLongPtrW(hwnd, GWLP_USERDATA));
            if (ctx) {
                ctx->shutdown_requested = true;
                if (ctx->active_job_handle != nullptr) {
                    TerminateJobObject(ctx->active_job_handle, 1);
                }
                if (ctx->active_proc_handle != nullptr) {
                    WaitForSingleObject(ctx->active_proc_handle, 2000);
                }
                if (ctx->active_job_handle != nullptr) {
                    // Poll briefly for all child processes in the Job Object to exit
                    // and release file handles before cleaning up cold-storage/temp dirs.
                    constexpr DWORD kShutdownJobDrainTimeoutMs = 1500;
                    WaitForJobProcessesToDrain(ctx->active_job_handle, kShutdownJobDrainTimeoutMs);
                }
                // Skip full WinINet cache scan and use fast_shutdown timeouts during
                // Windows shutdown (~5s budget), prioritizing HKCU registry keys and
                // temp session directory removal.
                RunCleanupOnce(*ctx, false, true);
            }
        }
        return 0;
    }

    return DefWindowProcW(hwnd, msg, wParam, lParam);
}

// Lightweight hidden top-level window (not HWND_MESSAGE) so Windows shutdown/logoff
// delivers WM_QUERYENDSESSION and WM_ENDSESSION cleanly to trigger session cleanup.
class ShutdownMessageWindow {
public:
    ShutdownMessageWindow(HINSTANCE hinstance, guard::SessionContext& ctx)
        : hinstance_(hinstance) {
        WNDCLASSEXW wc = {};
        wc.cbSize = sizeof(wc);
        wc.lpfnWndProc = ShutdownWndProc;
        wc.hInstance = hinstance_;
        wc.lpszClassName = kShutdownWndClass;

        if (RegisterClassExW(&wc) != 0) {
            class_registered_ = true;
        } else if (GetLastError() == ERROR_CLASS_ALREADY_EXISTS) {
            class_registered_ = false;
        } else {
            return;
        }

        hwnd_ = CreateWindowExW(
            0,
            kShutdownWndClass,
            guard::GUARD_NAME,
            WS_OVERLAPPED,
            0, 0, 0, 0,
            nullptr,
            nullptr,
            hinstance_,
            &ctx);
    }

    ~ShutdownMessageWindow() {
        if (hwnd_ != nullptr) {
            DestroyWindow(hwnd_);
            hwnd_ = nullptr;
        }
        if (class_registered_) {
            UnregisterClassW(kShutdownWndClass, hinstance_);
            class_registered_ = false;
        }
    }

    ShutdownMessageWindow(const ShutdownMessageWindow&) = delete;
    ShutdownMessageWindow& operator=(const ShutdownMessageWindow&) = delete;

private:
    HINSTANCE hinstance_ = nullptr;
    HWND hwnd_ = nullptr;
    bool class_registered_ = false;
};

template <typename Fn>
class ScopeExit {
public:
    explicit ScopeExit(Fn fn) : fn_(std::move(fn)) {}
    ~ScopeExit() {
        if (active_) {
            try {
                fn_();
            } catch (...) {
            }
        }
    }

    ScopeExit(const ScopeExit&) = delete;
    ScopeExit& operator=(const ScopeExit&) = delete;

    void Dismiss() { active_ = false; }

private:
    Fn fn_;
    bool active_ = true;
};

template <typename Fn>
ScopeExit<Fn> MakeScopeExit(Fn fn) {
    return ScopeExit<Fn>(std::move(fn));
}

std::wstring GetParentDir(const std::wstring& path) {
    const size_t pos = path.find_last_of(L"\\/");
    if (pos == std::wstring::npos) {
        return std::wstring();
    }
    if (pos == 2 && path.size() >= 3 && path[1] == L':') {
        return path.substr(0, 3);
    }
    if (pos == 6 && path.size() >= 7 &&
        (path.compare(0, 4, L"\\\\?\\") == 0 || path.compare(0, 4, L"\\\\.\\") == 0) &&
        path[5] == L':') {
        return path.substr(0, 7);
    }
    if (pos == 0) {
        return path.substr(0, 1);
    }
    return path.substr(0, pos);
}

std::wstring GetExecutablePath() {
    std::vector<wchar_t> buffer(MAX_PATH);
    for (;;) {
        DWORD len = GetModuleFileNameW(nullptr, buffer.data(), static_cast<DWORD>(buffer.size()));
        if (len == 0) {
            return std::wstring();
        }
        if (len < buffer.size() - 1) {
            return std::wstring(buffer.data(), len);
        }
        if (buffer.size() >= 32768) {
            return std::wstring();
        }
        buffer.resize(buffer.size() * 2);
    }
}

bool GetVerifiedDirFinalPath(const std::wstring& dir_path, std::wstring& out_final) {
    out_final.clear();
    if (dir_path.empty()) {
        return false;
    }
    const std::wstring ext_dir = guard::ToExtendedLengthPath(dir_path);
    if (ext_dir.empty()) {
        return false;
    }
    Clean4399::ScopedKernelHandle hDir(CreateFileW(
        ext_dir.c_str(),
        FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr,
        OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
        nullptr));
    if (hDir.Get() == INVALID_HANDLE_VALUE) {
        return false;
    }
    BY_HANDLE_FILE_INFORMATION dir_info = {};
    if (!GetFileInformationByHandle(hDir.Get(), &dir_info)) {
        return false;
    }
    if ((dir_info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0 ||
        (dir_info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
        return false;
    }
    return guard::GetFinalPathForHandle(hDir.Get(), out_final);
}

bool IsFinalPathStrictlyInsideDir(const std::wstring& final_path, const std::wstring& dir_final) {
    if (final_path.empty() || dir_final.empty()) {
        return false;
    }
    std::wstring prefix = dir_final;
    if (prefix.back() != L'\\') {
        prefix.push_back(L'\\');
    }
    if (final_path.size() <= prefix.size()) {
        return false;
    }
    return CompareStringOrdinal(
               final_path.c_str(), static_cast<int>(prefix.size()),
               prefix.c_str(), static_cast<int>(prefix.size()),
               TRUE) == CSTR_EQUAL;
}

bool VerifyRegularDiskFileInDirFinal(const std::wstring& file_path,
                                     const std::wstring& expected_dir_final) {
    if (file_path.empty() || expected_dir_final.empty()) {
        return false;
    }
    const std::wstring ext_path = guard::ToExtendedLengthPath(file_path);
    if (ext_path.empty()) {
        return false;
    }
    Clean4399::ScopedKernelHandle hFile(CreateFileW(
        ext_path.c_str(),
        FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr,
        OPEN_EXISTING,
        FILE_FLAG_OPEN_REPARSE_POINT,
        nullptr));
    if (hFile.Get() == INVALID_HANDLE_VALUE) {
        return false;
    }
    if (GetFileType(hFile.Get()) != FILE_TYPE_DISK) {
        return false;
    }
    BY_HANDLE_FILE_INFORMATION info = {};
    if (!GetFileInformationByHandle(hFile.Get(), &info)) {
        return false;
    }
    if ((info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0 ||
        (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
        return false;
    }
    std::wstring file_final;
    if (!guard::GetFinalPathForHandle(hFile.Get(), file_final)) {
        return false;
    }
    return IsFinalPathStrictlyInsideDir(file_final, expected_dir_final);
}

bool VerifyTargetExecutableInDir(const std::wstring& exe_path, const std::wstring& expected_dir) {
    std::wstring dir_final;
    if (!GetVerifiedDirFinalPath(expected_dir, dir_final)) {
        return false;
    }
    return VerifyRegularDiskFileInDirFinal(exe_path, dir_final);
}

struct ColdBinaryEntry {
    std::wstring rel_path;
    guard::FileSha256Digest digest;

    bool operator==(const ColdBinaryEntry& other) const noexcept {
        return rel_path == other.rel_path && digest == other.digest;
    }
};

struct ColdBinaryBaseline {
    std::vector<ColdBinaryEntry> entries;
    bool valid = false;

    bool operator==(const ColdBinaryBaseline& other) const noexcept {
        return valid == other.valid && entries == other.entries;
    }
    bool operator!=(const ColdBinaryBaseline& other) const noexcept {
        return !(*this == other);
    }
};

std::wstring ToLowerCopy(std::wstring text) {
    if (!text.empty()) {
        CharLowerBuffW(&text[0], static_cast<DWORD>(text.size()));
    }
    return text;
}

bool ScanFlashBinaryEntriesRecursive(const std::wstring& dir_path,
                                     const std::wstring& rel_prefix,
                                     const std::wstring& session_root_final,
                                     std::vector<ColdBinaryEntry>& out_entries,
                                     int depth) {
    constexpr int kMaxFlashScanDepth = 16;
    if (depth >= kMaxFlashScanDepth) {
        return false;
    }

    std::wstring dir_final;
    if (!GetVerifiedDirFinalPath(dir_path, dir_final) ||
        !IsFinalPathStrictlyInsideDir(dir_final, session_root_final)) {
        return false;
    }

    const std::wstring pattern = guard::ToExtendedLengthPath(guard::JoinPath(dir_path, L"*"));
    if (pattern.empty()) {
        return false;
    }

    WIN32_FIND_DATAW fd = {};
    HANDLE raw_find = FindFirstFileW(pattern.c_str(), &fd);
    if (raw_find == INVALID_HANDLE_VALUE) {
        const DWORD err = GetLastError();
        return err == ERROR_FILE_NOT_FOUND;
    }

    struct ScopedFindClose {
        HANDLE h = INVALID_HANDLE_VALUE;
        ~ScopedFindClose() {
            if (h != INVALID_HANDLE_VALUE && h != nullptr) {
                FindClose(h);
            }
        }
    } find_guard{raw_find};

    do {
        if (std::wcscmp(fd.cFileName, L".") == 0 || std::wcscmp(fd.cFileName, L"..") == 0) {
            continue;
        }
        if ((fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
            return false;
        }

        const std::wstring child_full = guard::JoinPath(dir_path, fd.cFileName);
        const std::wstring child_rel =
            rel_prefix.empty() ? std::wstring(fd.cFileName) : (rel_prefix + L"\\" + fd.cFileName);

        if ((fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) {
            if (!ScanFlashBinaryEntriesRecursive(
                    child_full, child_rel, session_root_final, out_entries, depth + 1)) {
                return false;
            }
        } else {
            if (!VerifyRegularDiskFileInDirFinal(child_full, session_root_final)) {
                return false;
            }
            guard::FileSha256Digest digest;
            if (!guard::ComputeFileSha256(child_full, digest)) {
                return false;
            }
            ColdBinaryEntry entry;
            entry.rel_path = ToLowerCopy(L"data\\flash\\" + child_rel);
            entry.digest = digest;
            out_entries.push_back(std::move(entry));
        }
    } while (FindNextFileW(find_guard.h, &fd));

    return GetLastError() == ERROR_NO_MORE_FILES;
}

bool ComputeColdBinaryBaseline(const std::wstring& session_root,
                               const std::wstring& exe_path,
                               ColdBinaryBaseline& out_baseline) {
    out_baseline = {};
    if (session_root.empty() || exe_path.empty()) {
        return false;
    }

    std::wstring session_root_final;
    if (!GetVerifiedDirFinalPath(session_root, session_root_final)) {
        return false;
    }

    if (!VerifyRegularDiskFileInDirFinal(exe_path, session_root_final)) {
        return false;
    }

    guard::FileSha256Digest exe_digest;
    if (!guard::ComputeFileSha256(exe_path, exe_digest)) {
        return false;
    }

    std::vector<ColdBinaryEntry> entries;
    ColdBinaryEntry exe_entry;
    exe_entry.rel_path = L"__target_exe__";
    exe_entry.digest = exe_digest;
    entries.push_back(std::move(exe_entry));

    const std::wstring data_dir = guard::JoinPath(session_root, L"data");
    const std::wstring flash_dir = guard::JoinPath(data_dir, L"flash");
    const std::wstring ext_flash_dir = guard::ToExtendedLengthPath(flash_dir);
    const DWORD flash_attrs = GetFileAttributesW(ext_flash_dir.c_str());
    if (flash_attrs == INVALID_FILE_ATTRIBUTES) {
        const DWORD err = GetLastError();
        if (err != ERROR_FILE_NOT_FOUND && err != ERROR_PATH_NOT_FOUND) {
            return false;
        }
    } else {
        if ((flash_attrs & FILE_ATTRIBUTE_DIRECTORY) == 0 ||
            (flash_attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
            return false;
        }
        if (!ScanFlashBinaryEntriesRecursive(
                flash_dir, std::wstring(), session_root_final, entries, 0)) {
            return false;
        }
    }

    std::sort(entries.begin(), entries.end(), [](const ColdBinaryEntry& a, const ColdBinaryEntry& b) {
        return a.rel_path < b.rel_path;
    });

    out_baseline.entries = std::move(entries);
    out_baseline.valid = true;
    return true;
}

std::wstring QuoteArgIfNeeded(const std::wstring& arg) {
    if (arg.empty()) {
        return L"\"\"";
    }
    if (arg.find_first_of(L" \t\"") == std::wstring::npos) {
        return arg;
    }
    std::wstring out = L"\"";
    size_t backslashes = 0;
    for (wchar_t ch : arg) {
        if (ch == L'\\') {
            ++backslashes;
        } else if (ch == L'"') {
            out.append(backslashes * 2 + 1, L'\\');
            out.push_back(L'"');
            backslashes = 0;
        } else {
            out.append(backslashes, L'\\');
            out.push_back(ch);
            backslashes = 0;
        }
    }
    out.append(backslashes * 2, L'\\');
    out.push_back(L'"');
    return out;
}

const wchar_t* FormatDialogTitle(wchar_t* buf, size_t cap) noexcept {
    if (!buf || cap == 0) {
        return guard::GUARD_NAME;
    }
    const wchar_t* parts[] = {guard::GUARD_NAME, L" v", guard::GUARD_VERSION};
    size_t pos = 0;
    for (const wchar_t* part : parts) {
        if (!part) {
            continue;
        }
        while (*part != L'\0' && pos + 1 < cap) {
            buf[pos++] = *part++;
        }
    }
    buf[pos] = L'\0';
    return buf;
}

void ShowErrorPopup(bool silent, const wchar_t* message) noexcept {
    if (silent) {
        return;
    }
    wchar_t title[128] = {};
    MessageBoxW(
        nullptr,
        message ? message : L"",
        FormatDialogTitle(title, std::size(title)),
        MB_OK | MB_ICONERROR);
}

void ShowErrorPopup(bool silent, const std::wstring& message) noexcept {
    ShowErrorPopup(silent, message.c_str());
}

void ShowInfoPopup(bool silent, const std::wstring& message) noexcept {
    if (silent) {
        return;
    }
    wchar_t title[128] = {};
    MessageBoxW(
        nullptr,
        message.c_str(),
        FormatDialogTitle(title, std::size(title)),
        MB_OK | MB_ICONINFORMATION);
}

void ShowWritebackWarning(const guard::SessionContext& ctx,
                          bool silent,
                          const wchar_t* message) noexcept {
    if (silent || ctx.shutdown_requested) {
        if (message && message[0] != L'\0') {
            OutputDebugStringW(L"[SafeLaunchGuard] Writeback warning suppressed: ");
            OutputDebugStringW(message);
            OutputDebugStringW(L"\n");
        }
        return;
    }
    wchar_t title[128] = {};
    MessageBoxW(
        nullptr,
        message ? message : L"",
        FormatDialogTitle(title, std::size(title)),
        MB_OK | MB_ICONWARNING);
}

struct LaunchOptions {
    bool pack_mode = false;
    bool silent = false;
    std::wstring extra_args;
};

LaunchOptions ParseCommandLine() {
    LaunchOptions opts;
    int argc = 0;
    Clean4399::ScopedLocalAlloc<LPWSTR*> argv_guard;
    argv_guard.Reset(CommandLineToArgvW(GetCommandLineW(), &argc));
    LPWSTR* const argv = argv_guard.Get();
    if (!argv) {
        return opts;
    }

    for (int i = 1; i < argc; ++i) {
        if (_wcsicmp(argv[i], L"--pack") == 0) {
            opts.pack_mode = true;
        } else if (_wcsicmp(argv[i], L"--silent") == 0) {
            opts.silent = true;
        } else {
            if (!opts.extra_args.empty()) {
                opts.extra_args.push_back(L' ');
            }
            opts.extra_args += QuoteArgIfNeeded(argv[i]);
        }
    }

    return opts;
}

int HandlePackMode(const std::wstring& guard_dir, bool silent) {
    const std::wstring launcher_exe = guard::JoinPath(guard_dir, kTargetLauncherExe);
    if (!VerifyTargetExecutableInDir(launcher_exe, guard_dir)) {
        ShowErrorPopup(
            silent,
            L"未在当前目录找到 " + std::wstring(kTargetLauncherExe) +
                L"，无法生成冷存储包。\n目录：" + guard_dir);
        return 1;
    }

    const std::wstring pkg_path = guard::JoinPath(guard_dir, kColdPackageName);
    ScopedColdPkgLock pkg_lock;
    bool lock_timed_out = false;
    if (!pkg_lock.Acquire(guard_dir, kColdPkgLockTimeoutMs, &lock_timed_out)) {
        ShowErrorPopup(
            silent,
            lock_timed_out
                ? L"等待冷存储包独占锁超时，请等待其他实例结束后再执行打包。"
                : L"获取冷存储包独占锁失败，无法生成冷存储包。");
        return 1;
    }
    SweepOrphanColdPkgTempFiles(guard_dir);
    const bool packed = guard::CreateColdPackageFromDir(guard_dir, pkg_path);
    pkg_lock.Release();
    if (!packed) {
        ShowErrorPopup(
            silent,
            L"打包冷存储文件 " + std::wstring(kColdPackageName) +
                L" 失败，请检查目录权限与磁盘空间。");
        return 1;
    }

    ShowInfoPopup(
        silent,
        L"冷存储打包完成：\n" + pkg_path +
            L"\n\n已将 Clean4399Launcher.exe 与 data\\ 封装至 launcher.pkg。");
    return 0;
}

void SyncColdPackageIfModified(const guard::SessionContext& ctx,
                               const guard::ColdDataSnapshot& initial_snapshot,
                               const guard::FileSha256Digest& initial_pkg_digest,
                               const ColdBinaryBaseline& initial_binary_baseline,
                               const std::wstring& pkg_path,
                               bool silent) noexcept {
    if (!ctx.used_cold_storage ||
        !ctx.launched_target ||
        ctx.shutdown_requested ||
        ctx.cleanup_done ||
        pkg_path.empty()) {
        return;
    }

    if (ctx.exit_code != 0 || ctx.target_abnormal_exit) {
        OutputDebugStringW(
            L"[SafeLaunchGuard] Target exited abnormally or with non-zero exit code; skipping launcher.pkg writeback.\n");
        return;
    }

    if (!initial_snapshot.valid || !initial_pkg_digest.valid || !initial_binary_baseline.valid) {
        return;
    }

    try {
        guard::ColdDataSnapshot final_snapshot;
        if (!guard::ComputeColdDataSnapshot(ctx.session_temp_dir, final_snapshot)) {
            OutputDebugStringW(
                L"[SafeLaunchGuard] Failed to compute post-exit cold-storage snapshot; skipping launcher.pkg writeback.\n");
            ShowWritebackWarning(
                ctx,
                silent,
                L"无法校验本次会话的冷存储数据变更，本次自定义改动未写入 launcher.pkg，已保留原冷存储包。");
            return;
        }
        if (final_snapshot == initial_snapshot) {
            return;
        }
        if (!guard::ValidateColdCatalogJson(ctx.session_temp_dir)) {
            OutputDebugStringW(
                L"[SafeLaunchGuard] Post-exit data\\data.json failed validation; preserving original launcher.pkg.\n");
            ShowWritebackWarning(
                ctx,
                silent,
                L"检测到 data\\data.json 结构校验失败，为防止损坏数据，本次自定义改动未写入 launcher.pkg，已保留原冷存储包。");
            return;
        }

        ColdBinaryBaseline final_binary_baseline;
        if (!ComputeColdBinaryBaseline(
                ctx.session_temp_dir, ctx.target_exe_path, final_binary_baseline) ||
            final_binary_baseline != initial_binary_baseline) {
            OutputDebugStringW(
                L"[SafeLaunchGuard] Cold-storage binary payload SHA-256 baseline mismatch (Clean4399Launcher.exe or data\\flash\\* modified/added/removed); refusing launcher.pkg writeback.\n");
            ShowWritebackWarning(
                ctx,
                silent,
                L"检测到冷存储二进制负载（Clean4399Launcher.exe 或 data\\flash\\*）在会话期间被修改或增删，为防止污染冷存储包，本次改动未写入 launcher.pkg，已保留原文件。");
            return;
        }

        const std::wstring lock_dir = ctx.guard_dir.empty() ? GetParentDir(pkg_path) : ctx.guard_dir;
        ScopedColdPkgLock pkg_lock;
        bool lock_timed_out = false;
        if (!pkg_lock.Acquire(lock_dir, kColdPkgLockTimeoutMs, &lock_timed_out)) {
            OutputDebugStringW(
                L"[SafeLaunchGuard] Failed to acquire cold-storage package mutex for writeback; preserving original launcher.pkg.\n");
            ShowWritebackWarning(
                ctx,
                silent,
                lock_timed_out
                    ? L"等待冷存储包独占锁超时（可能有另一个实例正在读写 launcher.pkg），本次自定义改动未写入冷存储包，已保留原文件。"
                    : L"获取冷存储包独占锁失败，本次自定义改动未写入 launcher.pkg，已保留原文件。");
            return;
        }

        SweepOrphanColdPkgTempFiles(lock_dir);

        guard::FileSha256Digest current_pkg_digest;
        if (!guard::ComputeFileSha256(pkg_path, current_pkg_digest)) {
            pkg_lock.Release();
            OutputDebugStringW(
                L"[SafeLaunchGuard] Failed to compute current launcher.pkg digest before writeback; preserving existing file.\n");
            ShowWritebackWarning(
                ctx,
                silent,
                L"无法读取当前磁盘上的 launcher.pkg 指纹，本次自定义改动未写入冷存储包，已保留原文件。");
            return;
        }
        if (current_pkg_digest != initial_pkg_digest) {
            pkg_lock.Release();
            OutputDebugStringW(
                L"[SafeLaunchGuard] Concurrent modification detected on launcher.pkg (SHA-256 mismatch); refusing to overwrite.\n");
            ShowWritebackWarning(
                ctx,
                silent,
                L"检测到 launcher.pkg 已被另一个并发实例修改，为避免覆盖其他实例的改动，本次自定义改动未写入冷存储包。");
            return;
        }

        const bool wrote_pkg = guard::CreateColdPackageFromDir(ctx.session_temp_dir, pkg_path);
        pkg_lock.Release();
        if (!wrote_pkg) {
            OutputDebugStringW(
                L"[SafeLaunchGuard] Atomic writeback to launcher.pkg failed; original launcher.pkg preserved.\n");
            ShowWritebackWarning(
                ctx,
                silent,
                L"写回冷存储包 launcher.pkg 失败（可能被其他程序占用或磁盘权限不足），本次自定义改动未写入冷存储包，已保留原文件。");
            return;
        }
        OutputDebugStringW(
            L"[SafeLaunchGuard] Persisted modified cold-storage catalog back to launcher.pkg.\n");
    } catch (...) {
        OutputDebugStringW(
            L"[SafeLaunchGuard] Unexpected exception during cold-storage writeback; original launcher.pkg preserved.\n");
        ShowWritebackWarning(
            ctx,
            silent,
            L"冷存储包回写过程中发生异常，本次自定义改动未写入 launcher.pkg，已保留原文件。");
    }
}

} // namespace

int WINAPI wWinMain(HINSTANCE hInstance, HINSTANCE hPrevInstance, PWSTR lpCmdLine, int nCmdShow) {
    (void)hPrevInstance;
    (void)lpCmdLine;
    (void)nCmdShow;

    HardenDllSearchOrder();
    SetProcessShutdownParameters(0x200, 0);

    bool silent = false;
    try {
        const LaunchOptions opts = ParseCommandLine();
        silent = opts.silent;

        const std::wstring guard_exe_path = GetExecutablePath();
        const std::wstring guard_dir =
            guard_exe_path.empty() ? std::wstring() : GetParentDir(guard_exe_path);
        if (guard_dir.empty()) {
            ShowErrorPopup(opts.silent, L"无法获取跳板程序所在目录。");
            return 1;
        }

        if (opts.pack_mode) {
            return HandlePackMode(guard_dir, opts.silent);
        }

        // Sweep any stale orphan session temp directories left by previous abnormal exits
        // if no other guard or launcher instance is currently running in this session.
        guard::SweepStaleSessionTempDirs();

        guard::SessionContext ctx;
        ctx.guard_dir = guard_dir;
        ctx.guard_exe_path = guard_exe_path;

        if (!guard::PrepareSessionTempDir(ctx)) {
            ShowErrorPopup(opts.silent, L"初始化隔离会话临时目录失败。");
            return 1;
        }

        ShutdownMessageWindow shutdown_wnd(hInstance, ctx);

        // Guarantee session cleanup runs on every exit path, including early returns and exceptions.
        auto cleanup_guard = MakeScopeExit([&ctx]() {
            RunCleanupOnce(ctx, ctx.launched_target);
        });

        guard::ColdDataSnapshot initial_cold_snapshot;
        guard::FileSha256Digest initial_pkg_digest;
        ColdBinaryBaseline initial_binary_baseline;
        std::wstring cold_pkg_path;

        if (guard::HasColdPackage(ctx.guard_dir)) {
            cold_pkg_path = guard::JoinPath(ctx.guard_dir, kColdPackageName);
            std::wstring extracted_exe;
            {
                ScopedColdPkgLock pkg_lock;
                bool lock_timed_out = false;
                if (!pkg_lock.Acquire(ctx.guard_dir, kColdPkgLockTimeoutMs, &lock_timed_out)) {
                    RunCleanupOnce(ctx, false);
                    cleanup_guard.Dismiss();
                    ShowErrorPopup(
                        opts.silent,
                        lock_timed_out
                            ? L"等待冷存储包独占锁超时（可能有另一个实例正在更新 launcher.pkg），请稍后重试。"
                            : L"获取冷存储包独占锁失败，无法解包 " + std::wstring(kColdPackageName) + L"。");
                    return 1;
                }
                SweepOrphanColdPkgTempFiles(ctx.guard_dir);
                if (!guard::ComputeFileSha256(cold_pkg_path, initial_pkg_digest)) {
                    OutputDebugStringW(
                        L"[SafeLaunchGuard] Failed to compute initial launcher.pkg SHA-256 digest; auto writeback disabled for this session.\n");
                }
                const bool extracted =
                    guard::ExtractColdPackage(cold_pkg_path, ctx.session_temp_dir, extracted_exe) &&
                    !extracted_exe.empty() &&
                    VerifyTargetExecutableInDir(extracted_exe, ctx.session_temp_dir);
                pkg_lock.Release();
                if (!extracted) {
                    // Skip unnecessary full WinINet cache scan when cold extraction fails before launch.
                    RunCleanupOnce(ctx, false);
                    cleanup_guard.Dismiss();
                    ShowErrorPopup(
                        opts.silent,
                        L"解包冷存储文件 " + std::wstring(kColdPackageName) + L" 失败。");
                    return 1;
                }
            }
            ctx.used_cold_storage = true;
            ctx.target_exe_path = extracted_exe;
            const std::wstring exe_dir = GetParentDir(extracted_exe);
            ctx.target_work_dir = exe_dir.empty() ? ctx.session_temp_dir : exe_dir;

            if (!guard::ComputeColdDataSnapshot(ctx.session_temp_dir, initial_cold_snapshot)) {
                OutputDebugStringW(
                    L"[SafeLaunchGuard] Failed to compute initial cold-storage snapshot; auto writeback disabled for this session.\n");
            }
            if (!ComputeColdBinaryBaseline(
                    ctx.session_temp_dir, ctx.target_exe_path, initial_binary_baseline)) {
                OutputDebugStringW(
                    L"[SafeLaunchGuard] Failed to compute initial cold-storage binary SHA-256 baseline; auto writeback disabled for this session.\n");
            }
        } else {
            const std::wstring direct_exe = guard::JoinPath(ctx.guard_dir, kTargetLauncherExe);
            if (!VerifyTargetExecutableInDir(direct_exe, ctx.guard_dir)) {
                RunCleanupOnce(ctx, false);
                cleanup_guard.Dismiss();
                ShowErrorPopup(
                    opts.silent,
                    L"未找到 " + std::wstring(kColdPackageName) + L" 或 " +
                        std::wstring(kTargetLauncherExe) + L"。\n目录：" + ctx.guard_dir);
                return 1;
            }
            ctx.used_cold_storage = false;
            ctx.target_exe_path = direct_exe;
            ctx.target_work_dir = ctx.guard_dir;
        }

        std::wstring sandbox_error;
        const bool ok = guard::RunInJobSandbox(ctx, opts.extra_args, sandbox_error);

        SyncColdPackageIfModified(
            ctx,
            initial_cold_snapshot,
            initial_pkg_digest,
            initial_binary_baseline,
            cold_pkg_path,
            opts.silent);

        RunCleanupOnce(ctx, ctx.launched_target);
        cleanup_guard.Dismiss();

        if (!ok) {
            if (sandbox_error.empty()) {
                sandbox_error = L"在 Win32 Job 沙箱中启动或运行目标程序失败。";
            }
            ShowErrorPopup(opts.silent, sandbox_error);
            return 1;
        }

        return static_cast<int>(ctx.exit_code);
    } catch (...) {
        ShowErrorPopup(silent, L"跳板程序运行期间发生异常，已尝试清理临时会话。");
        return 1;
    }
}
