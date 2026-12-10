#pragma once

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0600
#endif

#include <windows.h>
#include <wincrypt.h>
#include <cstdint>
#include <string>
#include <utility>
#include <vector>

namespace guard {

inline constexpr const wchar_t* GUARD_NAME = L"4399纯净跳板 (SafeLaunchGuard)";
inline constexpr const wchar_t* GUARD_VERSION = L"3.3.50.0";

struct SessionContext {
    std::wstring guard_exe_path;
    std::wstring guard_dir;
    std::wstring session_temp_dir;
    std::wstring target_exe_path;
    std::wstring target_work_dir;
    bool used_cold_storage = false;
    bool launched_target = false;
    bool target_abnormal_exit = false;
    bool shutdown_requested = false;
    bool cleanup_done = false;
    HANDLE active_job_handle = nullptr;
    HANDLE active_proc_handle = nullptr;
    DWORD exit_code = 0;
    int cleaned_files_count = 0;
    int cleaned_cache_entries = 0;
};

// job_sandbox.cpp: Runs target_exe inside a Windows Job Object with KILL_ON_JOB_CLOSE
// and isolated TEMP/TMP environment variables; blocks until all active processes in the
// job exit (or until Windows shutdown/logoff requests immediate termination).
bool RunInJobSandbox(SessionContext& ctx, const std::wstring& extra_args, std::wstring& out_error);

// session_cleaner.cpp: Creates isolated session temp dir, cleans it recursively after exit,
// sweeps stale orphan session temp dirs on startup, and removes only 4399 official domains WinINet cache entries.
bool PrepareSessionTempDir(SessionContext& ctx);
void SweepStaleSessionTempDirs();
void CleanupSessionAfterExit(SessionContext& ctx, bool clean_wininet_cache = true, bool fast_shutdown = false);

// cold_storage.cpp: Optional cold-storage mode (launcher.pkg -> session temp -> shred on exit).
// Pure C++ binary container (no external tools).
bool HasColdPackage(const std::wstring& guard_dir);
bool ExtractColdPackage(const std::wstring& pkg_path, const std::wstring& dest_dir, std::wstring& out_exe_path);
bool CreateColdPackageFromDir(const std::wstring& src_dir, const std::wstring& pkg_path);

// Shared low-level helpers consolidated across guard translation units.
inline uint64_t GenerateRandomU64() {
    uint64_t value = 0;
    HCRYPTPROV prov = 0;
    if (CryptAcquireContextW(&prov, nullptr, nullptr, PROV_RSA_AES, CRYPT_VERIFYCONTEXT) ||
        CryptAcquireContextW(&prov, nullptr, MS_ENH_RSA_AES_PROV_W, PROV_RSA_AES, CRYPT_VERIFYCONTEXT)) {
        const BOOL ok = CryptGenRandom(
            prov, static_cast<DWORD>(sizeof(value)), reinterpret_cast<BYTE*>(&value));
        CryptReleaseContext(prov, 0);
        if (ok) {
            return value;
        }
    }
    LARGE_INTEGER qpc = {};
    QueryPerformanceCounter(&qpc);
    return static_cast<uint64_t>(GetTickCount64()) ^
           static_cast<uint64_t>(qpc.QuadPart) ^
           (static_cast<uint64_t>(GetCurrentProcessId()) << 32) ^
           (static_cast<uint64_t>(GetCurrentThreadId()) << 16);
}

inline std::wstring FormatHexU64(uint64_t value) {
    static constexpr wchar_t kHex[] = L"0123456789abcdef";
    std::wstring out(16, L'0');
    for (int i = 15; i >= 0; --i) {
        out[static_cast<size_t>(i)] = kHex[value & 0xFu];
        value >>= 4;
    }
    return out;
}

inline std::wstring TrimTrailingSeparators(std::wstring path) {
    while (path.size() > 1 && (path.back() == L'\\' || path.back() == L'/')) {
        // Keep drive roots like "C:\" and extended/device drive roots like "\\?\C:\" or "\\.\C:\"
        if (path.size() == 3 && path[1] == L':') {
            break;
        }
        if (path.size() == 7 &&
            (path.compare(0, 4, L"\\\\?\\") == 0 || path.compare(0, 4, L"\\\\.\\") == 0) &&
            path[5] == L':' && (path[6] == L'\\' || path[6] == L'/')) {
            break;
        }
        path.pop_back();
    }
    return path;
}

inline std::wstring JoinPath(const std::wstring& base, const std::wstring& child) {
    if (base.empty()) {
        return child;
    }
    if (child.empty()) {
        return base;
    }
    const wchar_t last = base.back();
    if (last == L'\\' || last == L'/') {
        return base + child;
    }
    return base + L"\\" + child;
}

inline bool GetFinalPathForHandle(HANDLE h, std::wstring& out_final) {
    out_final.clear();
    DWORD needed = GetFinalPathNameByHandleW(h, nullptr, 0, FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
    if (needed == 0) {
        return false;
    }
    std::wstring buf(needed, L'\0');
    DWORD written = GetFinalPathNameByHandleW(h, &buf[0], needed, FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
    if (written == 0 || written >= needed) {
        return false;
    }
    buf.resize(written);
    out_final = TrimTrailingSeparators(std::move(buf));
    return !out_final.empty();
}

inline std::wstring ToExtendedLengthPath(const std::wstring& path) {
    if (path.size() < 240) {
        return path;
    }
    if (path.compare(0, 4, L"\\\\?\\") == 0 || path.compare(0, 4, L"\\\\.\\") == 0) {
        return path;
    }
    std::wstring norm = path;
    for (wchar_t& ch : norm) {
        if (ch == L'/') {
            ch = L'\\';
        }
    }
    if (norm.compare(0, 4, L"\\\\?\\") == 0 || norm.compare(0, 4, L"\\\\.\\") == 0) {
        return norm;
    }
    if (norm.size() >= 2 && norm[0] == L'\\' && norm[1] == L'\\') {
        return L"\\\\?\\UNC\\" + norm.substr(2);
    }
    if (norm.size() >= 3 &&
        ((norm[0] >= L'A' && norm[0] <= L'Z') || (norm[0] >= L'a' && norm[0] <= L'z')) &&
        norm[1] == L':' && norm[2] == L'\\') {
        return L"\\\\?\\" + norm;
    }
    return path;
}

} // namespace guard
