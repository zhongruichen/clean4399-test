#pragma once

#include <windows.h>
#include <sddl.h>
#include <new>
#include <string>
#include <utility>
#include <vector>

namespace Clean4399 {

class ScopedKernelHandle {
public:
    ScopedKernelHandle() = default;
    explicit ScopedKernelHandle(HANDLE h) noexcept : handle_(h) {}
    ~ScopedKernelHandle() { Reset(); }

    ScopedKernelHandle(const ScopedKernelHandle&) = delete;
    ScopedKernelHandle& operator=(const ScopedKernelHandle&) = delete;

    ScopedKernelHandle(ScopedKernelHandle&& other) noexcept : handle_(other.handle_) {
        other.handle_ = nullptr;
    }
    ScopedKernelHandle& operator=(ScopedKernelHandle&& other) noexcept {
        if (this != &other) {
            Reset();
            handle_ = other.handle_;
            other.handle_ = nullptr;
        }
        return *this;
    }

    HANDLE Get() const noexcept { return handle_; }
    HANDLE* Put() noexcept {
        Reset();
        return &handle_;
    }
    HANDLE Release() noexcept {
        HANDLE h = handle_;
        handle_ = nullptr;
        return h;
    }
    void Reset(HANDLE h = nullptr) noexcept {
        if (handle_ == h) {
            return;
        }
        if (handle_ != nullptr && handle_ != INVALID_HANDLE_VALUE) {
            CloseHandle(handle_);
        }
        handle_ = h;
    }

private:
    HANDLE handle_ = nullptr;
};

template <typename Ptr>
class ScopedLocalAlloc {
public:
    ScopedLocalAlloc() = default;
    ~ScopedLocalAlloc() { Reset(); }

    ScopedLocalAlloc(const ScopedLocalAlloc&) = delete;
    ScopedLocalAlloc& operator=(const ScopedLocalAlloc&) = delete;

    Ptr Get() const noexcept { return ptr_; }
    Ptr* Put() noexcept {
        Reset();
        return &ptr_;
    }
    void Reset(Ptr p = nullptr) noexcept {
        if (ptr_ == p) {
            return;
        }
        if (ptr_ != nullptr) {
            LocalFree(reinterpret_cast<HLOCAL>(ptr_));
        }
        ptr_ = p;
    }

private:
    Ptr ptr_ = nullptr;
};

inline bool GetCurrentUserSidString(std::wstring& out_sid) noexcept {
    out_sid.clear();
    try {
        ScopedKernelHandle token;
        if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, token.Put())) {
            return false;
        }
        DWORD needed = 0;
        if (GetTokenInformation(token.Get(), TokenUser, nullptr, 0, &needed) ||
            GetLastError() != ERROR_INSUFFICIENT_BUFFER ||
            needed < sizeof(TOKEN_USER)) {
            return false;
        }
        std::vector<BYTE> buffer(needed);
        if (!GetTokenInformation(
                token.Get(), TokenUser, buffer.data(), needed, &needed)) {
            return false;
        }
        const auto* token_user = reinterpret_cast<const TOKEN_USER*>(buffer.data());
        if (!token_user->User.Sid) {
            return false;
        }
        ScopedLocalAlloc<LPWSTR> sid_str;
        if (!ConvertSidToStringSidW(token_user->User.Sid, sid_str.Put()) ||
            sid_str.Get() == nullptr || sid_str.Get()[0] == L'\0') {
            return false;
        }
        out_sid.assign(sid_str.Get());
        return true;
    } catch (...) {
        out_sid.clear();
        return false;
    }
}

inline HANDLE CreateMutexWithSddl(const wchar_t* mutex_name,
                                  const std::wstring& sddl,
                                  DWORD& out_error) noexcept {
    out_error = ERROR_SUCCESS;
    if (!mutex_name || mutex_name[0] == L'\0') {
        out_error = ERROR_INVALID_PARAMETER;
        return nullptr;
    }
    ScopedLocalAlloc<PSECURITY_DESCRIPTOR> sd;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.c_str(), SDDL_REVISION_1, sd.Put(), nullptr) ||
        sd.Get() == nullptr) {
        out_error = GetLastError();
        return nullptr;
    }
    SECURITY_ATTRIBUTES sa = {};
    sa.nLength = sizeof(sa);
    sa.lpSecurityDescriptor = sd.Get();
    sa.bInheritHandle = FALSE;
    HANDLE h = CreateMutexW(&sa, FALSE, mutex_name);
    if (h == nullptr) {
        out_error = GetLastError();
    }
    return h;
}

inline HANDLE OpenExistingCrossIlMutex(const wchar_t* mutex_name,
                                       DWORD& out_error) noexcept {
    out_error = ERROR_SUCCESS;
    if (!mutex_name || mutex_name[0] == L'\0') {
        out_error = ERROR_INVALID_PARAMETER;
        return nullptr;
    }
    HANDLE h = OpenMutexW(SYNCHRONIZE | MUTEX_MODIFY_STATE, FALSE, mutex_name);
    if (h != nullptr) {
        return h;
    }
    const DWORD first_err = GetLastError();
    if (first_err == ERROR_FILE_NOT_FOUND) {
        out_error = first_err;
        return nullptr;
    }
    h = OpenMutexW(SYNCHRONIZE, FALSE, mutex_name);
    if (h == nullptr) {
        out_error = GetLastError();
    }
    return h;
}

struct CrossIlSddlCache {
    std::wstring dacl_only;
    std::wstring cross_il_sddl;
};

namespace detail {

inline BOOL WINAPI InitCrossIlSddlOnce(PINIT_ONCE, PVOID, PVOID* context) noexcept {
    try {
        std::wstring user_sid;
        if (!GetCurrentUserSidString(user_sid) || user_sid.empty()) {
            return FALSE;
        }
        std::wstring dacl_only =
            L"D:(A;;0x001F0001;;;SY)(A;;0x001F0001;;;" + user_sid + L")";
        std::wstring cross_il_sddl = dacl_only + L"S:(ML;;NW;;;ME)";
        auto* cache = new (std::nothrow) CrossIlSddlCache{
            std::move(dacl_only),
            std::move(cross_il_sddl),
        };
        if (!cache) {
            return FALSE;
        }
        if (!context) {
            delete cache;
            return FALSE;
        }
        *context = cache;
        return TRUE;
    } catch (...) {
        return FALSE;
    }
}

}  // namespace detail

// Process-wide thread-safe cache for current user's cross-IL mutex SDDL strings.
// TokenUser SID is immutable for the lifetime of a process; failures return
// FALSE from InitCrossIlSddlOnce so INIT_ONCE remains uninitialized for retry.
inline const CrossIlSddlCache* GetCachedCrossIlSddl() noexcept {
    static INIT_ONCE s_init_once = INIT_ONCE_STATIC_INIT;
    PVOID ctx = nullptr;
    if (!InitOnceExecuteOnce(
            &s_init_once, &detail::InitCrossIlSddlOnce, nullptr, &ctx)) {
        return nullptr;
    }
    return static_cast<const CrossIlSddlCache*>(ctx);
}

// Unified cross-IL named mutex creator/opener shared by Guard & Launcher:
// - Uses DACL (SYSTEM + current TokenUser, MUTEX_ALL_ACCESS) + SACL Medium IL
//   so High-IL and Medium-IL processes contend on the exact same mutex.
// - Retries up to 2 times on transient ERROR_FILE_NOT_FOUND (when an existing
//   mutex closes between CreateMutexW ERROR_ACCESS_DENIED and OpenMutexW).
// - On the final attempt, allows clean fallback to DACL-only and default SD so
//   Low-IL / restricted tokens that cannot assign Medium SACL still succeed.
inline HANDLE CreateOrOpenCrossIlMutex(const wchar_t* mutex_name) noexcept {
    if (!mutex_name || mutex_name[0] == L'\0') {
        return nullptr;
    }
    try {
        const CrossIlSddlCache* sddl_cache = GetCachedCrossIlSddl();
        const bool has_user_sid = (sddl_cache != nullptr);

        constexpr int kMaxTransientRetries = 2;
        constexpr DWORD kTransientRetryDelayMs = 10;

        for (int attempt = 0; attempt <= kMaxTransientRetries; ++attempt) {
            bool transient_not_found = false;
            if (has_user_sid) {
                DWORD err = ERROR_SUCCESS;
                HANDLE h = CreateMutexWithSddl(
                    mutex_name, sddl_cache->cross_il_sddl, err);
                if (h != nullptr) {
                    return h;
                }
                if (err == ERROR_ACCESS_DENIED) {
                    DWORD open_err = ERROR_SUCCESS;
                    h = OpenExistingCrossIlMutex(mutex_name, open_err);
                    if (h != nullptr) {
                        return h;
                    }
                    if (open_err == ERROR_FILE_NOT_FOUND &&
                        attempt < kMaxTransientRetries) {
                        transient_not_found = true;
                    }
                }
                if (!transient_not_found) {
                    h = CreateMutexWithSddl(
                        mutex_name, sddl_cache->dacl_only, err);
                    if (h != nullptr) {
                        return h;
                    }
                    if (err == ERROR_ACCESS_DENIED) {
                        DWORD open_err = ERROR_SUCCESS;
                        h = OpenExistingCrossIlMutex(mutex_name, open_err);
                        if (h != nullptr) {
                            return h;
                        }
                        if (open_err == ERROR_FILE_NOT_FOUND &&
                            attempt < kMaxTransientRetries) {
                            transient_not_found = true;
                        }
                    }
                }
            }
            if (!transient_not_found) {
                HANDLE h = CreateMutexW(nullptr, FALSE, mutex_name);
                if (h != nullptr) {
                    return h;
                }
                if (GetLastError() == ERROR_ACCESS_DENIED) {
                    DWORD open_err = ERROR_SUCCESS;
                    h = OpenExistingCrossIlMutex(mutex_name, open_err);
                    if (h != nullptr) {
                        return h;
                    }
                    if (open_err == ERROR_FILE_NOT_FOUND &&
                        attempt < kMaxTransientRetries) {
                        transient_not_found = true;
                    }
                }
            }
            if (!transient_not_found || attempt == kMaxTransientRetries) {
                break;
            }
            Sleep(kTransientRetryDelayMs);
        }
        return nullptr;
    } catch (...) {
        return nullptr;
    }
}

inline HANDLE CreateOrOpenCrossIlMutex(const std::wstring& mutex_name) noexcept {
    return CreateOrOpenCrossIlMutex(mutex_name.c_str());
}

}  // namespace Clean4399
