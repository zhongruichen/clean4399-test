#include "flash_isolator.h"
#include "cross_il_mutex.h"
#include "time_scale.h"

#include <objbase.h>
#include <shellapi.h>
#include <wininet.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <cwchar>
#include <iomanip>
#include <limits>
#include <new>
#include <sstream>
#include <vector>

#ifndef LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR
#define LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR 0x00000100
#endif
#ifndef LOAD_LIBRARY_SEARCH_SYSTEM32
#define LOAD_LIBRARY_SEARCH_SYSTEM32 0x00000800
#endif

namespace clean4399 {

namespace {

// Shockwave Flash ActiveX CLSID: {D27CDB6E-AE6D-11CF-96B8-444553540000}
constexpr CLSID kClsidShockwaveFlash = {
    0xD27CDB6E, 0xAE6D, 0x11CF,
    { 0x96, 0xB8, 0x44, 0x45, 0x53, 0x54, 0x00, 0x00 }
};

// Kill-Bit-free private proxy CLSID: {43994399-AE6D-11CF-96B8-444553540001}
constexpr CLSID kClsidPrivateFlash = {
    0x43994399, 0xAE6D, 0x11CF,
    { 0x96, 0xB8, 0x44, 0x45, 0x53, 0x54, 0x00, 0x01 }
};

constexpr const wchar_t* kHkcuClsidKey =
    L"Software\\Classes\\CLSID\\{D27CDB6E-AE6D-11CF-96B8-444553540000}";
constexpr const wchar_t* kHkcuProgIdKey =
    L"Software\\Classes\\ShockwaveFlash.ShockwaveFlash";
constexpr const wchar_t* kHkcuProxyKey =
    L"Software\\Classes\\CLSID\\{43994399-AE6D-11CF-96B8-444553540001}";
constexpr const wchar_t* kHkcuTypeLibKey =
    L"Software\\Classes\\TypeLib\\{D27CDB6B-AE6D-11CF-96B8-444553540000}";

constexpr const wchar_t* kHkcuSessionKeys[4] = {
    kHkcuClsidKey,
    kHkcuProgIdKey,
    kHkcuProxyKey,
    kHkcuTypeLibKey
};

constexpr REGSAM kFlashRegWow64Flag = KEY_WOW64_32KEY;

class PrivateFlashFactory final : public IClassFactory {
public:
    explicit PrivateFlashFactory(IClassFactory* inner) : ref_(1), inner_(inner) {
        if (inner_) inner_->AddRef();
    }
    ~PrivateFlashFactory() {
        if (inner_) {
            inner_->Release();
            inner_ = nullptr;
        }
    }
    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID riid, void** ppv) override {
        if (!ppv) return E_POINTER;
        *ppv = nullptr;
        if (IsEqualIID(riid, IID_IUnknown) || IsEqualIID(riid, IID_IClassFactory)) {
            *ppv = static_cast<IClassFactory*>(this);
            AddRef();
            return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG STDMETHODCALLTYPE AddRef() override {
        return static_cast<ULONG>(InterlockedIncrement(&ref_));
    }
    ULONG STDMETHODCALLTYPE Release() override {
        ULONG c = static_cast<ULONG>(InterlockedDecrement(&ref_));
        if (c == 0) delete this;
        return c;
    }
    HRESULT STDMETHODCALLTYPE CreateInstance(IUnknown* pUnkOuter, REFIID riid, void** ppv) override {
        if (!inner_) return E_FAIL;
        return inner_->CreateInstance(pUnkOuter, riid, ppv);
    }
    HRESULT STDMETHODCALLTYPE LockServer(BOOL fLock) override {
        if (!inner_) return E_FAIL;
        return inner_->LockServer(fLock);
    }
private:
    volatile LONG ref_;
    IClassFactory* inner_;
};

using DllGetClassObjectFn = HRESULT(STDAPICALLTYPE*)(REFCLSID, REFIID, LPVOID*);
using DllCanUnloadNowFn = HRESULT(STDAPICALLTYPE*)();

// Fast in-memory state locks only; never held across LoadLibrary/FreeLibrary,
// COM STA calls, registry I/O, or cross-process mutex waits.
SRWLOCK g_lock = SRWLOCK_INIT;
CONDITION_VARIABLE g_state_cv = CONDITION_VARIABLE_INIT;
bool g_state_busy = false;
DWORD g_state_busy_tid = 0;

SRWLOCK g_ie_lock = SRWLOCK_INIT;
CONDITION_VARIABLE g_ie_cv = CONDITION_VARIABLE_INIT;
bool g_ie_busy = false;
DWORD g_ie_busy_tid = 0;

class ScopedSrwLock {
public:
    explicit ScopedSrwLock(SRWLOCK& lock) noexcept : lock_(lock) {
        AcquireSRWLockExclusive(&lock_);
    }
    ~ScopedSrwLock() noexcept {
        ReleaseSRWLockExclusive(&lock_);
    }
    ScopedSrwLock(const ScopedSrwLock&) = delete;
    ScopedSrwLock& operator=(const ScopedSrwLock&) = delete;

private:
    SRWLOCK& lock_;
};

class ScopedSrwSharedLock {
public:
    explicit ScopedSrwSharedLock(SRWLOCK& lock) noexcept : lock_(lock) {
        AcquireSRWLockShared(&lock_);
    }
    ~ScopedSrwSharedLock() noexcept {
        ReleaseSRWLockShared(&lock_);
    }
    ScopedSrwSharedLock(const ScopedSrwSharedLock&) = delete;
    ScopedSrwSharedLock& operator=(const ScopedSrwSharedLock&) = delete;

private:
    SRWLOCK& lock_;
};

class ScopedBusyReset {
public:
    ScopedBusyReset(SRWLOCK& lock, CONDITION_VARIABLE& cv, bool& busy, DWORD& busy_tid) noexcept
        : lock_(lock), cv_(cv), busy_(busy), busy_tid_(busy_tid) {}
    ~ScopedBusyReset() noexcept {
        if (active_) {
            ScopedSrwLock guard(lock_);
            busy_ = false;
            busy_tid_ = 0;
            WakeAllConditionVariable(&cv_);
        }
    }
    void ReleaseNowLocked() noexcept {
        busy_ = false;
        busy_tid_ = 0;
        WakeAllConditionVariable(&cv_);
        active_ = false;
    }
    ScopedBusyReset(const ScopedBusyReset&) = delete;
    ScopedBusyReset& operator=(const ScopedBusyReset&) = delete;

private:
    SRWLOCK& lock_;
    CONDITION_VARIABLE& cv_;
    bool& busy_;
    DWORD& busy_tid_;
    bool active_ = true;
};

struct RetiredComReg {
    DWORD reg_tid = 0;
    FILETIME create_time = {};
    bool has_create_time = false;
    DWORD class_cookie = 0;
    bool has_class_cookie = false;
    DWORD proxy_cookie = 0;
    bool has_proxy_cookie = false;
};

HMODULE g_ocx_module = nullptr;
std::wstring g_ocx_module_path;
std::vector<HMODULE> g_retired_modules;
std::vector<RetiredComReg> g_retired_com_regs;
DWORD g_class_reg_cookie = 0;
bool g_class_registered = false;
DWORD g_proxy_reg_cookie = 0;
bool g_proxy_registered = false;
DWORD g_com_reg_thread_id = 0;
FILETIME g_com_reg_thread_create_time = {};
bool g_com_reg_has_create_time = false;
int g_active_sessions = 0;
int g_pending_shutdowns = 0;
int g_flash_launcher_lock_refs = 0;
std::array<bool, 4> g_created_hkcu_keys = { false, false, false, false };
FlashStatus g_status;

constexpr const wchar_t* kCrossProcessHkcuMutex = L"Local\\Clean4399_HkcuRegLock";
constexpr const wchar_t* kIeEmulationKey =
    L"Software\\Microsoft\\Internet Explorer\\Main\\FeatureControl\\FEATURE_BROWSER_EMULATION";
constexpr const wchar_t* kIeGpuKey =
    L"Software\\Microsoft\\Internet Explorer\\Main\\FeatureControl\\FEATURE_GPU_RENDERING";

// Separate lock files decouple Flash HKCU lifecycle from IE FeatureControl lifecycle.
HANDLE g_flash_hkcu_lock_file = INVALID_HANDLE_VALUE;
HANDLE g_ie_features_lock_file = INVALID_HANDLE_VALUE;
int g_ie_features_refcount = 0;
int g_ie_launcher_lock_refs = 0;

// L-07: Launcher-owned shared session lock in cold-storage temp dir so sibling
// instances can distinguish a live launcher from a Guard pack-back teardown window.
SRWLOCK g_launcher_lock_srw = SRWLOCK_INIT;
HANDLE g_launcher_session_lock_file = INVALID_HANDLE_VALUE;
int g_launcher_lock_refcount = 0;

HMODULE LoadSystemDll(const wchar_t* dll_name) {
    if (!dll_name || !dll_name[0]) return nullptr;
    HMODULE mod = LoadLibraryExW(dll_name, nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
    if (mod != nullptr) {
        return mod;
    }
    // Fallback for older Windows 7 without KB2533623.
    if (GetLastError() == ERROR_INVALID_PARAMETER) {
        std::wstring sys_dir(MAX_PATH, L'\0');
        UINT len = GetSystemDirectoryW(sys_dir.data(), static_cast<UINT>(sys_dir.size()));
        if (len >= sys_dir.size()) {
            sys_dir.resize(len + 1);
            len = GetSystemDirectoryW(sys_dir.data(), static_cast<UINT>(sys_dir.size()));
        }
        if (len > 0 && len < sys_dir.size()) {
            sys_dir.resize(len);
            if (!sys_dir.empty() && sys_dir.back() != L'\\') {
                sys_dir.push_back(L'\\');
            }
            sys_dir += dll_name;
            return LoadLibraryExW(sys_dir.c_str(), nullptr, 0);
        }
    }
    return nullptr;
}

bool RegKeyExists(HKEY root, const wchar_t* subkey, REGSAM wow64_flag = kFlashRegWow64Flag) {
    HKEY hKey = nullptr;
    LONG rc = RegOpenKeyExW(root, subkey, 0, KEY_READ | wow64_flag, &hKey);
    if (rc == ERROR_SUCCESS && hKey) {
        RegCloseKey(hKey);
        return true;
    }
    return false;
}

bool HasClean4399TempMarker(HKEY root, const wchar_t* subkey, REGSAM wow64_flag = kFlashRegWow64Flag) noexcept {
    HKEY hKey = nullptr;
    if (RegOpenKeyExW(root, subkey, 0, KEY_READ | wow64_flag, &hKey) != ERROR_SUCCESS || !hKey) {
        return false;
    }
    wchar_t buf[16] = {};
    DWORD type = 0;
    DWORD sz = sizeof(buf);
    LONG rc = RegQueryValueExW(hKey, L"Clean4399Temp", nullptr, &type,
                               reinterpret_cast<BYTE*>(buf), &sz);
    RegCloseKey(hKey);
    if (rc != ERROR_SUCCESS || type != REG_SZ) {
        return false;
    }
    buf[(sizeof(buf) / sizeof(buf[0])) - 1] = L'\0';
    return wcscmp(buf, L"1") == 0;
}

struct ScopedRegKey {
    HKEY hKey = nullptr;
    ScopedRegKey() noexcept = default;
    ~ScopedRegKey() noexcept {
        Reset();
    }
    void Reset() noexcept {
        if (hKey != nullptr) {
            RegCloseKey(hKey);
            hKey = nullptr;
        }
    }
    ScopedRegKey(const ScopedRegKey&) = delete;
    ScopedRegKey& operator=(const ScopedRegKey&) = delete;
};

bool CreateRegKey(HKEY root, const wchar_t* subkey, ScopedRegKey& out_key,
                  REGSAM wow64_flag = kFlashRegWow64Flag) noexcept {
    out_key.Reset();
    HKEY hKey = nullptr;
    if (RegCreateKeyExW(root, subkey, 0, nullptr, REG_OPTION_NON_VOLATILE,
                        KEY_WRITE | wow64_flag, nullptr, &hKey, nullptr) != ERROR_SUCCESS) {
        return false;
    }
    out_key.hKey = hKey;
    return true;
}

bool SetRegStrValue(HKEY hKey, const wchar_t* val_name, const std::wstring& data) noexcept {
    if (hKey == nullptr) {
        return false;
    }
    const LONG rc = RegSetValueExW(hKey, val_name, 0, REG_SZ,
                                   reinterpret_cast<const BYTE*>(data.c_str()),
                                   static_cast<DWORD>((data.size() + 1) * sizeof(wchar_t)));
    return rc == ERROR_SUCCESS;
}

bool SetRegStr(HKEY root, const wchar_t* subkey, const wchar_t* val_name,
               const std::wstring& data, REGSAM wow64_flag = kFlashRegWow64Flag) noexcept {
    ScopedRegKey key;
    if (!CreateRegKey(root, subkey, key, wow64_flag)) {
        return false;
    }
    return SetRegStrValue(key.hKey, val_name, data);
}

bool WriteInprocServer32(HKEY parent_key, const std::wstring& ocx_path,
                         REGSAM wow64_flag = kFlashRegWow64Flag) noexcept {
    ScopedRegKey inproc_key;
    if (!CreateRegKey(parent_key, L"InprocServer32", inproc_key, wow64_flag)) {
        return false;
    }
    return SetRegStrValue(inproc_key.hKey, nullptr, ocx_path) &&
           SetRegStrValue(inproc_key.hKey, L"ThreadingModel", L"Apartment");
}

void DeleteRegTreeWow64(HKEY root, const wchar_t* subkey, REGSAM wow64_flag = kFlashRegWow64Flag) noexcept {
    HKEY hKey = nullptr;
    if (RegOpenKeyExW(root, subkey, 0,
                      DELETE | KEY_ENUMERATE_SUB_KEYS | KEY_QUERY_VALUE | KEY_SET_VALUE | wow64_flag,
                      &hKey) == ERROR_SUCCESS && hKey) {
        RegDeleteTreeW(hKey, nullptr);
        RegCloseKey(hKey);
    }
    RegDeleteKeyExW(root, subkey, wow64_flag, 0);
}

bool CreateMarkedSessionKey(HKEY root, const wchar_t* subkey, bool existed,
                            ScopedRegKey& out_key, REGSAM wow64_flag = kFlashRegWow64Flag) noexcept {
    out_key.Reset();
    HKEY hKey = nullptr;
    DWORD disposition = 0;
    if (RegCreateKeyExW(root, subkey, 0, nullptr, REG_OPTION_NON_VOLATILE,
                        KEY_WRITE | wow64_flag, nullptr, &hKey, &disposition) != ERROR_SUCCESS) {
        return false;
    }
    out_key.hKey = hKey;
    if (!SetRegStrValue(out_key.hKey, L"Clean4399Temp", L"1")) {
        out_key.Reset();
        if (!existed && disposition == REG_CREATED_NEW_KEY) {
            DeleteRegTreeWow64(root, subkey, wow64_flag);
        }
        return false;
    }
    return true;
}

bool ReadRegStrValue(HKEY root, const wchar_t* subkey, const wchar_t* val_name,
                     std::wstring& out_val, REGSAM wow64_flag = kFlashRegWow64Flag) {
    out_val.clear();
    HKEY hKey = nullptr;
    if (RegOpenKeyExW(root, subkey, 0, KEY_READ | wow64_flag, &hKey) != ERROR_SUCCESS || !hKey) {
        return false;
    }
    DWORD type = 0;
    DWORD cb = 0;
    LONG rc = RegQueryValueExW(hKey, val_name, nullptr, &type, nullptr, &cb);
    if (rc != ERROR_SUCCESS || (type != REG_SZ && type != REG_EXPAND_SZ) ||
        cb < sizeof(wchar_t) || cb > 65536u) {
        RegCloseKey(hKey);
        return false;
    }
    std::wstring buf((cb / sizeof(wchar_t)) + 1, L'\0');
    DWORD buf_bytes = static_cast<DWORD>(buf.size() * sizeof(wchar_t));
    rc = RegQueryValueExW(hKey, val_name, nullptr, &type,
                          reinterpret_cast<BYTE*>(buf.data()), &buf_bytes);
    RegCloseKey(hKey);
    if (rc != ERROR_SUCCESS || (type != REG_SZ && type != REG_EXPAND_SZ)) {
        return false;
    }
    size_t len = buf_bytes / sizeof(wchar_t);
    if (len > buf.size()) {
        len = buf.size();
    }
    while (len > 0 && buf[len - 1] == L'\0') {
        --len;
    }
    buf.resize(len);
    out_val = std::move(buf);
    return !out_val.empty();
}

bool IsExistingRegularFile(const std::wstring& path) noexcept {
    if (path.empty()) {
        return false;
    }
    const DWORD attrs = GetFileAttributesW(path.c_str());
    return attrs != INVALID_FILE_ATTRIBUTES &&
           (attrs & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) == 0;
}

bool IsExistingNonReparseDirectory(const std::wstring& dir_path) noexcept {
    if (dir_path.empty()) {
        return false;
    }
    const DWORD attrs = GetFileAttributesW(dir_path.c_str());
    return attrs != INVALID_FILE_ATTRIBUTES &&
           (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0 &&
           (attrs & FILE_ATTRIBUTE_REPARSE_POINT) == 0;
}

bool IsRegularNonReparseFileHandle(HANDLE h) noexcept {
    if (h == INVALID_HANDLE_VALUE || h == nullptr) {
        return false;
    }
    BY_HANDLE_FILE_INFORMATION info = {};
    if (!GetFileInformationByHandle(h, &info)) {
        return false;
    }
    return (info.dwFileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY)) == 0;
}

std::wstring TrimTrailingSlashes(std::wstring path) {
    while (!path.empty() && (path.back() == L'\\' || path.back() == L'/')) {
        path.pop_back();
    }
    return path;
}

std::wstring NormalizePathForCompare(std::wstring path) {
    for (wchar_t& ch : path) {
        if (ch == L'/') {
            ch = L'\\';
        }
    }
    while (path.size() > 3 && path.back() == L'\\') {
        path.pop_back();
    }
    if (path.size() > 1 && path.back() == L'\\' && !(path.size() == 3 && path[1] == L':')) {
        path.pop_back();
    }
    return path;
}

std::wstring ExtractColdSessionRootDir(const std::wstring& path) {
    if (path.empty()) {
        return L"";
    }
    constexpr const wchar_t* kSessionPrefix = L"Clean4399_Session_";
    constexpr size_t kSessionPrefixLen = 18;

    size_t i = 0;
    const size_t n = path.size();
    while (i < n) {
        while (i < n && (path[i] == L'\\' || path[i] == L'/')) {
            ++i;
        }
        if (i >= n) {
            break;
        }
        size_t seg_end = i;
        while (seg_end < n && path[seg_end] != L'\\' && path[seg_end] != L'/') {
            ++seg_end;
        }
        const size_t seg_len = seg_end - i;
        if (seg_len > kSessionPrefixLen &&
            _wcsnicmp(path.c_str() + i, kSessionPrefix, kSessionPrefixLen) == 0) {
            return path.substr(0, seg_end);
        }
        i = seg_end;
    }
    return L"";
}

enum class LockFileProbeState {
    kActive,
    kPresentUnlocked,
    kAbsent,
    kUnknownError
};

LockFileProbeState ProbeExclusiveLockFileState(const std::wstring& session_root,
                                               const wchar_t* lock_filename) noexcept {
    if (session_root.empty() || !lock_filename || !lock_filename[0]) {
        return LockFileProbeState::kAbsent;
    }
    try {
        const std::wstring lock_path = TrimTrailingSlashes(session_root) + L"\\" + lock_filename;
        HANDLE hProbe = CreateFileW(
            lock_path.c_str(),
            GENERIC_READ | GENERIC_WRITE,
            0, // Exclusive probe: ERROR_SHARING_VIOLATION confirms an active holder owns the lock.
            nullptr,
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
            nullptr);
        if (hProbe != INVALID_HANDLE_VALUE) {
            CloseHandle(hProbe);
            return LockFileProbeState::kPresentUnlocked;
        }
        const DWORD err = GetLastError();
        if (err == ERROR_SHARING_VIOLATION) {
            return LockFileProbeState::kActive;
        }
        if (err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND) {
            return LockFileProbeState::kAbsent;
        }
        return LockFileProbeState::kUnknownError;
    } catch (...) {
        return LockFileProbeState::kUnknownError;
    }
}

bool IsColdSessionDirAlive(const std::wstring& session_root) noexcept {
    return ProbeExclusiveLockFileState(session_root, L".session.lock") == LockFileProbeState::kActive;
}

bool IsColdSessionLauncherAlive(const std::wstring& session_root,
                                LockFileProbeState* out_state = nullptr) noexcept {
    const LockFileProbeState state = ProbeExclusiveLockFileState(session_root, L".launcher.lock");
    if (out_state) {
        *out_state = state;
    }
    return state == LockFileProbeState::kActive;
}

bool TryAddRefLauncherSessionLock() noexcept {
    ScopedSrwLock guard(g_launcher_lock_srw);
    if (g_launcher_session_lock_file != INVALID_HANDLE_VALUE) {
        ++g_launcher_lock_refcount;
        return true;
    }
    return false;
}

bool EnsureLauncherSessionLock(const std::wstring& hint_path = L"") noexcept {
    {
        ScopedSrwLock guard(g_launcher_lock_srw);
        if (g_launcher_session_lock_file != INVALID_HANDLE_VALUE) {
            ++g_launcher_lock_refcount;
            return true;
        }
    }
    try {
        std::wstring session_root = ExtractColdSessionRootDir(GetExeDir());
        if (session_root.empty() && !hint_path.empty()) {
            session_root = ExtractColdSessionRootDir(hint_path);
        }
        if (session_root.empty()) {
            return false;
        }
        const std::wstring lock_path = TrimTrailingSlashes(session_root) + L"\\.launcher.lock";
        constexpr int kMaxSharingRetries = 6;
        constexpr DWORD kBaseRetryDelayMs = 15;
        for (int attempt = 0; attempt <= kMaxSharingRetries; ++attempt) {
            DWORD last_err = ERROR_SUCCESS;
            {
                ScopedSrwLock guard(g_launcher_lock_srw);
                if (g_launcher_session_lock_file != INVALID_HANDLE_VALUE) {
                    ++g_launcher_lock_refcount;
                    return true;
                }
                // L-07 + T-L15 + T-M15: Shared write-holder mode allows multiple windows/processes
                // in the same cold session to hold .launcher.lock concurrently while exclusive probes
                // (dwShareMode = 0) still observe ERROR_SHARING_VIOLATION until all holders exit.
                HANDLE h = CreateFileW(
                    lock_path.c_str(),
                    GENERIC_WRITE | FILE_READ_ATTRIBUTES,
                    FILE_SHARE_READ | FILE_SHARE_WRITE,
                    nullptr,
                    OPEN_ALWAYS,
                    FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_TEMPORARY | FILE_FLAG_OPEN_REPARSE_POINT,
                    nullptr);
                if (h != INVALID_HANDLE_VALUE) {
                    if (!IsRegularNonReparseFileHandle(h)) {
                        CloseHandle(h);
                        return false;
                    }
                    g_launcher_session_lock_file = h;
                    g_launcher_lock_refcount = 1;
                    return true;
                }
                last_err = GetLastError();
            }
            if (last_err != ERROR_SHARING_VIOLATION || attempt == kMaxSharingRetries) {
                break;
            }
            Sleep(kBaseRetryDelayMs * static_cast<DWORD>(attempt + 1));
        }
    } catch (...) {
        // Best-effort session marker; never fail initialization.
    }
    return false;
}

void ReleaseLauncherSessionLock() noexcept {
    ScopedSrwLock guard(g_launcher_lock_srw);
    if (g_launcher_lock_refcount > 0) {
        --g_launcher_lock_refcount;
    }
    if (g_launcher_lock_refcount == 0 && g_launcher_session_lock_file != INVALID_HANDLE_VALUE) {
        CloseHandle(g_launcher_session_lock_file);
        g_launcher_session_lock_file = INVALID_HANDLE_VALUE;
    }
}

struct ScopedLauncherSessionLockGuard {
    int count = 0;

    ScopedLauncherSessionLockGuard() = default;
    explicit ScopedLauncherSessionLockGuard(bool acquired) noexcept : count(acquired ? 1 : 0) {}
    explicit ScopedLauncherSessionLockGuard(int release_count) noexcept
        : count(release_count > 0 ? release_count : 0) {}
    ~ScopedLauncherSessionLockGuard() noexcept {
        ReleaseNow();
    }
    void Acquire(const std::wstring& hint_path = L"") noexcept {
        if (count == 0 && EnsureLauncherSessionLock(hint_path)) {
            count = 1;
        }
    }
    void ReleaseNow() noexcept {
        while (count > 0) {
            --count;
            ReleaseLauncherSessionLock();
        }
    }
    bool IsActive() const noexcept { return count > 0; }
    void Dismiss() noexcept { count = 0; }

    ScopedLauncherSessionLockGuard(const ScopedLauncherSessionLockGuard&) = delete;
    ScopedLauncherSessionLockGuard& operator=(const ScopedLauncherSessionLockGuard&) = delete;
};

bool HasOtherLiveFlashHkcuInstance(HANDLE& lock_file) noexcept {
    if (lock_file == INVALID_HANDLE_VALUE) {
        return true; // Conservative fail-safe if lock handle is unavailable.
    }
    OVERLAPPED ov = {};
    UnlockFileEx(lock_file, 0, 1, 0, &ov);
    const bool is_sole_process =
        (LockFileEx(lock_file,
                    LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY,
                    0, 1, 0, &ov) != FALSE);
    if (is_sole_process) {
        UnlockFileEx(lock_file, 0, 1, 0, &ov);
    }
    if (!LockFileEx(lock_file, LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, &ov)) {
        CloseHandle(lock_file);
        lock_file = INVALID_HANDLE_VALUE;
    }
    return !is_sole_process;
}

bool IsColdStorageEnvEnabled() noexcept {
    wchar_t buf[8] = {};
    const DWORD len = GetEnvironmentVariableW(
        L"CLEAN4399_COLD_STORAGE", buf, static_cast<DWORD>(sizeof(buf) / sizeof(buf[0])));
    return len == 1 && buf[0] == L'1';
}

bool HasLiveTempRegisteredOcx(const wchar_t* base_subkey,
                              const wchar_t* path_rel_subkey,
                              bool has_other_live_instance,
                              bool allow_upgrade_from_cold_session) {
    // M-03: Short-circuit immediately when no other launcher holds flash_hkcu.lock,
    // preventing a Guard pack-back window (.session.lock still held) from keeping a
    // soon-to-be-deleted Session_A path in HKCU.
    if (!has_other_live_instance) {
        return false;
    }
    if (!HasClean4399TempMarker(HKEY_CURRENT_USER, base_subkey, kFlashRegWow64Flag)) {
        return false;
    }
    std::wstring full_subkey = std::wstring(base_subkey) + L"\\" + path_rel_subkey;
    std::wstring registered_ocx;
    if (!ReadRegStrValue(HKEY_CURRENT_USER, full_subkey.c_str(), nullptr,
                         registered_ocx, kFlashRegWow64Flag)) {
        return false;
    }
    if (!IsExistingRegularFile(registered_ocx)) {
        return false;
    }
    // L-14 + L-06: Verify the owning session is still live so crash leftovers do not block
    // registration. When a persistent portable instance starts alongside a cold-storage
    // session, allow upgrading HKCU from the temporary session path to the persistent path.
    const std::wstring session_root = ExtractColdSessionRootDir(registered_ocx);
    if (!session_root.empty()) {
        if (allow_upgrade_from_cold_session) {
            return false;
        }
        // L-09: Distinguish active .launcher.lock, unlocked leftover (exited launcher in
        // Guard pack-back teardown -> never fall back to .session.lock), and absent file
        // (legacy session or pre-init transient -> fall back to .session.lock).
        LockFileProbeState launcher_state = LockFileProbeState::kUnknownError;
        if (IsColdSessionLauncherAlive(session_root, &launcher_state)) {
            return true;
        }
        if (launcher_state == LockFileProbeState::kAbsent) {
            return IsColdSessionDirAlive(session_root);
        }
        return false;
    }
    // Non-Guard portable directory: another live instance holds flash_hkcu.lock.
    return true;
}

bool RegisterSessionHkcuFlash(const std::wstring& ocx_path,
                              std::array<bool, 4>& created_keys,
                              bool has_other_live_instance) {
    created_keys.fill(false);
    bool all_core_ok = true;

    // L-06: A persistent portable instance (non-cold-storage, outside Clean4399_Session_*)
    // may upgrade an existing temporary cold-session HKCU registration to its persistent OCX
    // path so it will not dangle if the cold-storage instance exits first.
    const bool allow_upgrade_from_cold_session =
        !IsColdStorageEnvEnabled() &&
        ExtractColdSessionRootDir(ocx_path).empty() &&
        ExtractColdSessionRootDir(GetExeDir()).empty();

    // H-06 + L-14 + M-03 + L-06: If a live session already registered Clean4399Temp="1"
    // keys pointing to an existing OCX on disk, preserve those paths unless this persistent
    // portable instance is upgrading a temporary cold-storage registration.
    const bool preserve_live_clsid =
        HasLiveTempRegisteredOcx(kHkcuClsidKey, L"InprocServer32",
                                 has_other_live_instance, allow_upgrade_from_cold_session);
    const bool preserve_live_proxy =
        HasLiveTempRegisteredOcx(kHkcuProxyKey, L"InprocServer32",
                                 has_other_live_instance, allow_upgrade_from_cold_session);
    const bool preserve_live_typelib =
        HasLiveTempRegisteredOcx(kHkcuTypeLibKey, L"1.0\\0\\win32",
                                 has_other_live_instance, allow_upgrade_from_cold_session);

    // 0. Standard Flash CLSID key (never overwrite a pre-existing user key).
    // Always write Clean4399Temp="1" BEFORE subkeys/values so crash recovery can clean it up.
    if (!preserve_live_clsid) {
        const bool existed = RegKeyExists(HKEY_CURRENT_USER, kHkcuClsidKey, kFlashRegWow64Flag);
        if (!existed || HasClean4399TempMarker(HKEY_CURRENT_USER, kHkcuClsidKey, kFlashRegWow64Flag)) {
            ScopedRegKey clsid_key;
            if (CreateMarkedSessionKey(HKEY_CURRENT_USER, kHkcuClsidKey, existed, clsid_key)) {
                const bool def_ok = SetRegStrValue(clsid_key.hKey, nullptr, L"Shockwave Flash Object");
                const bool inproc_ok = WriteInprocServer32(clsid_key.hKey, ocx_path);
                if (def_ok && inproc_ok) {
                    SetRegStr(clsid_key.hKey, L"ProgID", nullptr, L"ShockwaveFlash.ShockwaveFlash");
                    SetRegStr(clsid_key.hKey, L"Control", nullptr, L"");
                    SetRegStr(clsid_key.hKey, L"Programmable", nullptr, L"");
                    SetRegStr(clsid_key.hKey, L"MiscStatus", nullptr, L"0");
                    SetRegStr(clsid_key.hKey, L"MiscStatus\\1", nullptr, L"131473");
                    SetRegStr(clsid_key.hKey, L"TypeLib", nullptr, L"{D27CDB6B-AE6D-11CF-96B8-444553540000}");
                    SetRegStr(clsid_key.hKey, L"Version", nullptr, L"1.0");
                    SetRegStr(clsid_key.hKey, L"Implemented Categories\\{7DD95801-9882-11CF-9FA9-00AA006C42C4}", nullptr, L"");
                    SetRegStr(clsid_key.hKey, L"Implemented Categories\\{7DD95802-9882-11CF-9FA9-00AA006C42C4}", nullptr, L"");
                    created_keys[0] = true;
                } else {
                    all_core_ok = false;
                    clsid_key.Reset();
                    if (!existed) {
                        DeleteRegTreeWow64(HKEY_CURRENT_USER, kHkcuClsidKey, kFlashRegWow64Flag);
                    } else {
                        created_keys[0] = true;
                    }
                }
            } else {
                all_core_ok = false;
            }
        }
    }

    // 1. ProgID key
    {
        const bool existed = RegKeyExists(HKEY_CURRENT_USER, kHkcuProgIdKey, kFlashRegWow64Flag);
        if (!existed || HasClean4399TempMarker(HKEY_CURRENT_USER, kHkcuProgIdKey, kFlashRegWow64Flag)) {
            ScopedRegKey progid_key;
            if (CreateMarkedSessionKey(HKEY_CURRENT_USER, kHkcuProgIdKey, existed, progid_key)) {
                const bool def_ok = SetRegStrValue(progid_key.hKey, nullptr, L"Shockwave Flash Object");
                const bool clsid_ok = SetRegStr(progid_key.hKey, L"CLSID", nullptr, L"{D27CDB6E-AE6D-11CF-96B8-444553540000}");
                if (def_ok && clsid_ok) {
                    created_keys[1] = true;
                } else {
                    all_core_ok = false;
                    progid_key.Reset();
                    if (!existed) {
                        DeleteRegTreeWow64(HKEY_CURRENT_USER, kHkcuProgIdKey, kFlashRegWow64Flag);
                    } else {
                        created_keys[1] = true;
                    }
                }
            } else {
                all_core_ok = false;
            }
        }
    }

    // 2. Kill-Bit-free private proxy CLSID {43994399-AE6D-11CF-96B8-444553540001}
    if (!preserve_live_proxy) {
        const bool existed = RegKeyExists(HKEY_CURRENT_USER, kHkcuProxyKey, kFlashRegWow64Flag);
        if (!existed || HasClean4399TempMarker(HKEY_CURRENT_USER, kHkcuProxyKey, kFlashRegWow64Flag)) {
            ScopedRegKey proxy_key;
            if (CreateMarkedSessionKey(HKEY_CURRENT_USER, kHkcuProxyKey, existed, proxy_key)) {
                const bool def_ok = SetRegStrValue(proxy_key.hKey, nullptr, L"Clean4399 Isolated Flash Proxy");
                const bool inproc_ok = WriteInprocServer32(proxy_key.hKey, ocx_path);
                if (def_ok && inproc_ok) {
                    SetRegStr(proxy_key.hKey, L"Control", nullptr, L"");
                    SetRegStr(proxy_key.hKey, L"Programmable", nullptr, L"");
                    SetRegStr(proxy_key.hKey, L"MiscStatus", nullptr, L"0");
                    SetRegStr(proxy_key.hKey, L"MiscStatus\\1", nullptr, L"131473");
                    SetRegStr(proxy_key.hKey, L"TypeLib", nullptr, L"{D27CDB6B-AE6D-11CF-96B8-444553540000}");
                    SetRegStr(proxy_key.hKey, L"Version", nullptr, L"1.0");
                    SetRegStr(proxy_key.hKey, L"Implemented Categories\\{7DD95801-9882-11CF-9FA9-00AA006C42C4}", nullptr, L"");
                    SetRegStr(proxy_key.hKey, L"Implemented Categories\\{7DD95802-9882-11CF-9FA9-00AA006C42C4}", nullptr, L"");
                    created_keys[2] = true;
                } else {
                    all_core_ok = false;
                    proxy_key.Reset();
                    if (!existed) {
                        DeleteRegTreeWow64(HKEY_CURRENT_USER, kHkcuProxyKey, kFlashRegWow64Flag);
                    } else {
                        created_keys[2] = true;
                    }
                }
            } else {
                all_core_ok = false;
            }
        }
    }

    // 3. TypeLib for ExternalInterface / IDispatch scripting
    if (!preserve_live_typelib) {
        const bool existed = RegKeyExists(HKEY_CURRENT_USER, kHkcuTypeLibKey, kFlashRegWow64Flag);
        if (!existed || HasClean4399TempMarker(HKEY_CURRENT_USER, kHkcuTypeLibKey, kFlashRegWow64Flag)) {
            ScopedRegKey typelib_key;
            if (CreateMarkedSessionKey(HKEY_CURRENT_USER, kHkcuTypeLibKey, existed, typelib_key)) {
                const bool ver_ok = SetRegStr(typelib_key.hKey, L"1.0", nullptr, L"Shockwave Flash");
                const bool win32_ok = SetRegStr(typelib_key.hKey, L"1.0\\0\\win32", nullptr, ocx_path);
                const bool flags_ok = SetRegStr(typelib_key.hKey, L"1.0\\FLAGS", nullptr, L"0");
                if (ver_ok && win32_ok && flags_ok) {
                    created_keys[3] = true;
                } else {
                    all_core_ok = false;
                    typelib_key.Reset();
                    if (!existed) {
                        DeleteRegTreeWow64(HKEY_CURRENT_USER, kHkcuTypeLibKey, kFlashRegWow64Flag);
                    } else {
                        created_keys[3] = true;
                    }
                }
            } else {
                all_core_ok = false;
            }
        }
    }

    return all_core_ok;
}

struct CrossProcessRegLock {
    HANDLE mutex = nullptr;
    bool locked = false;
    CrossProcessRegLock() noexcept {
        mutex = Clean4399::CreateOrOpenCrossIlMutex(kCrossProcessHkcuMutex);
        if (mutex) {
            DWORD w = WaitForSingleObject(mutex, 5000);
            locked = (w == WAIT_OBJECT_0 || w == WAIT_ABANDONED);
        }
    }
    ~CrossProcessRegLock() noexcept {
        if (mutex) {
            if (locked) ReleaseMutex(mutex);
            CloseHandle(mutex);
        }
    }
    CrossProcessRegLock(const CrossProcessRegLock&) = delete;
    CrossProcessRegLock& operator=(const CrossProcessRegLock&) = delete;
};

std::wstring GetCurrentExeFileName() {
    std::wstring buf(MAX_PATH, L'\0');
    for (;;) {
        DWORD n = GetModuleFileNameW(nullptr, buf.data(), static_cast<DWORD>(buf.size()));
        if (n == 0) return L"Clean4399Launcher.exe";
        if (n < buf.size() - 1) {
            buf.resize(n);
            break;
        }
        if (buf.size() >= 32768) {
            buf.resize(n);
            break;
        }
        buf.resize(buf.size() * 2);
    }
    size_t pos = buf.find_last_of(L"\\/");
    return (pos == std::wstring::npos) ? buf : buf.substr(pos + 1);
}

std::wstring BuildIeFeaturesLockFileName(const std::wstring& exe_name) {
    static constexpr wchar_t kHexDigits[] = L"0123456789abcdef";
    constexpr size_t kMaxReadablePrefixLen = 32;

    std::wstring folded_name = exe_name;
    if (!folded_name.empty()) {
        const size_t total = folded_name.size();
        size_t offset = 0;
        while (offset < total) {
            const size_t remaining = total - offset;
            const DWORD chunk = (remaining > static_cast<size_t>(std::numeric_limits<DWORD>::max()))
                ? std::numeric_limits<DWORD>::max()
                : static_cast<DWORD>(remaining);
            CharLowerBuffW(folded_name.data() + offset, chunk);
            offset += static_cast<size_t>(chunk);
        }
    }

    std::uint64_t hash = 14695981039346656037ULL;
    std::wstring prefix;
    prefix.reserve(kMaxReadablePrefixLen);

    for (wchar_t norm : folded_name) {
        const unsigned int v = static_cast<unsigned short>(norm);
        hash ^= static_cast<std::uint64_t>(v & 0xFFu);
        hash *= 1099511628211ULL;
        hash ^= static_cast<std::uint64_t>((v >> 8) & 0xFFu);
        hash *= 1099511628211ULL;

        if (prefix.size() < kMaxReadablePrefixLen) {
            if ((norm >= L'a' && norm <= L'z') ||
                (norm >= L'0' && norm <= L'9') ||
                norm == L'_' || norm == L'-' || norm == L'.') {
                prefix.push_back(norm);
            } else if (prefix.size() + 5 <= kMaxReadablePrefixLen) {
                prefix.push_back(L'_');
                prefix.push_back(kHexDigits[(v >> 12) & 0xFu]);
                prefix.push_back(kHexDigits[(v >> 8) & 0xFu]);
                prefix.push_back(kHexDigits[(v >> 4) & 0xFu]);
                prefix.push_back(kHexDigits[v & 0xFu]);
            }
        }
    }
    while (!prefix.empty() && (prefix.back() == L'.' || prefix.back() == L' ')) {
        prefix.pop_back();
    }
    if (prefix.empty()) {
        prefix = L"clean4399launcher";
    }

    std::wstring hash_hex(16, L'0');
    for (int i = 15; i >= 0; --i) {
        hash_hex[static_cast<size_t>(i)] = kHexDigits[hash & 0xFu];
        hash >>= 4;
    }

    return L"ie_features_" + prefix + L"_" + hash_hex + L".lock";
}

bool AcquireSharedSessionLock(HANDLE& lock_file, const wchar_t* lock_filename) {
    if (lock_file != INVALID_HANDLE_VALUE) {
        return true;
    }
    std::wstring dir = GetAppDataDir();
    CreateDirectoryW(dir.c_str(), nullptr);
    std::wstring lock_path = dir + L"\\" + lock_filename;
    HANDLE h = CreateFileW(lock_path.c_str(), GENERIC_READ | GENERIC_WRITE,
                           FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                           OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (h != INVALID_HANDLE_VALUE) {
        if (!IsRegularNonReparseFileHandle(h)) {
            CloseHandle(h);
            return false;
        }
        constexpr int kMaxLockRetries = 40;
        constexpr DWORD kRetryDelayMs = 10;
        for (int attempt = 0; attempt <= kMaxLockRetries; ++attempt) {
            OVERLAPPED ov = {};
            if (LockFileEx(h, LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, &ov)) {
                lock_file = h;
                return true;
            }
            const DWORD err = GetLastError();
            if (err != ERROR_LOCK_VIOLATION || attempt == kMaxLockRetries) {
                break;
            }
            Sleep(kRetryDelayMs);
        }
        CloseHandle(h);
    }
    return false;
}

// Releases this process's shared lock and probes whether we are the last live process.
// Fail-safe: if the lock file was never acquired, returns false so HKCU keys are preserved.
bool ReleaseAndCheckIfLastProcess(HANDLE& lock_file) noexcept {
    if (lock_file == INVALID_HANDLE_VALUE) {
        return false;
    }
    OVERLAPPED ov = {};
    UnlockFileEx(lock_file, 0, 1, 0, &ov);
    bool is_last = (LockFileEx(lock_file,
                               LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY,
                               0, 1, 0, &ov) != FALSE);
    if (is_last) {
        UnlockFileEx(lock_file, 0, 1, 0, &ov);
    }
    CloseHandle(lock_file);
    lock_file = INVALID_HANDLE_VALUE;
    return is_last;
}

// Rolls back kHkcuProxyKey if CoRegisterClassObject for kClsidPrivateFlash failed,
// only deleting when no other live process holds the shared session lock.
void RollbackProxyHkcuKey(HANDLE& lock_file, bool& created_proxy_key) noexcept {
    if (!created_proxy_key || lock_file == INVALID_HANDLE_VALUE) {
        return;
    }
    CrossProcessRegLock reg_lock;
    if (!reg_lock.locked) {
        return;
    }
    OVERLAPPED ov = {};
    UnlockFileEx(lock_file, 0, 1, 0, &ov);
    const bool is_sole_process =
        (LockFileEx(lock_file, LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY,
                    0, 1, 0, &ov) != FALSE);
    if (is_sole_process) {
        if (HasClean4399TempMarker(HKEY_CURRENT_USER, kHkcuProxyKey, kFlashRegWow64Flag)) {
            DeleteRegTreeWow64(HKEY_CURRENT_USER, kHkcuProxyKey, kFlashRegWow64Flag);
        }
        created_proxy_key = false;
        UnlockFileEx(lock_file, 0, 1, 0, &ov);
    }
    // Re-acquire our shared lock for the remaining HKCU session keys.
    if (!LockFileEx(lock_file, LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, &ov)) {
        CloseHandle(lock_file);
        lock_file = INVALID_HANDLE_VALUE;
    }
}

bool RegDwordValueExists(HKEY root, const wchar_t* subkey, const wchar_t* value_name, DWORD* out_val = nullptr) noexcept {
    HKEY hKey = nullptr;
    if (RegOpenKeyExW(root, subkey, 0, KEY_READ, &hKey) != ERROR_SUCCESS) {
        return false;
    }
    DWORD type = 0;
    DWORD data = 0;
    DWORD size = sizeof(data);
    LONG rc = RegQueryValueExW(hKey, value_name, nullptr, &type, reinterpret_cast<BYTE*>(&data), &size);
    RegCloseKey(hKey);
    if (rc == ERROR_SUCCESS && type == REG_DWORD) {
        if (out_val) *out_val = data;
        return true;
    }
    return false;
}

bool WriteSessionIeFeatureValue(const wchar_t* subkey, const std::wstring& exe_name, DWORD val) {
    const std::wstring marker_name = exe_name + L".Clean4399Temp";
    DWORD marker_val = 0;
    const bool has_marker = RegDwordValueExists(HKEY_CURRENT_USER, subkey, marker_name.c_str(), &marker_val) && marker_val == 1;
    const bool exists = RegDwordValueExists(HKEY_CURRENT_USER, subkey, exe_name.c_str());
    if (exists && !has_marker) {
        return true; // Preserve user-configured value.
    }
    HKEY hKey = nullptr;
    const LONG create_rc = RegCreateKeyExW(HKEY_CURRENT_USER, subkey, 0, nullptr, REG_OPTION_NON_VOLATILE,
                                           KEY_WRITE, nullptr, &hKey, nullptr);
    if (create_rc != ERROR_SUCCESS) {
        const std::wstring msg = L"[Clean4399] WriteSessionIeFeatureValue: RegCreateKeyExW failed for " +
                                 std::wstring(subkey ? subkey : L"") + L" (rc=" +
                                 std::to_wstring(create_rc) + L")\n";
        OutputDebugStringW(msg.c_str());
        return false;
    }

    DWORD one = 1;
    // Write Clean4399Temp marker BEFORE the feature value for crash safety.
    const LONG marker_rc = RegSetValueExW(hKey, marker_name.c_str(), 0, REG_DWORD,
                                          reinterpret_cast<const BYTE*>(&one), sizeof(one));
    if (marker_rc != ERROR_SUCCESS) {
        RegCloseKey(hKey);
        const std::wstring msg = L"[Clean4399] WriteSessionIeFeatureValue: failed to write temp marker for " +
                                 std::wstring(subkey ? subkey : L"") + L" (rc=" +
                                 std::to_wstring(marker_rc) + L")\n";
        OutputDebugStringW(msg.c_str());
        return false;
    }

    const LONG val_rc = RegSetValueExW(hKey, exe_name.c_str(), 0, REG_DWORD,
                                       reinterpret_cast<const BYTE*>(&val), sizeof(val));
    if (val_rc != ERROR_SUCCESS) {
        if (!has_marker) {
            // Roll back the newly created orphan Clean4399Temp marker.
            RegDeleteValueW(hKey, marker_name.c_str());
        }
        RegCloseKey(hKey);
        const std::wstring msg = L"[Clean4399] WriteSessionIeFeatureValue: failed to write feature value for " +
                                 std::wstring(subkey ? subkey : L"") + L" (rc=" +
                                 std::to_wstring(val_rc) + L")\n";
        OutputDebugStringW(msg.c_str());
        return false;
    }

    RegCloseKey(hKey);
    return true;
}

void CleanupSessionIeFeatureValue(const wchar_t* subkey, const wchar_t* exe_name,
                                  const wchar_t* marker_name) noexcept {
    DWORD marker_val = 0;
    if (!RegDwordValueExists(HKEY_CURRENT_USER, subkey, marker_name, &marker_val) || marker_val != 1) {
        return;
    }
    HKEY hKey = nullptr;
    if (RegOpenKeyExW(HKEY_CURRENT_USER, subkey, 0, KEY_SET_VALUE, &hKey) == ERROR_SUCCESS) {
        RegDeleteValueW(hKey, exe_name);
        RegDeleteValueW(hKey, marker_name);
        RegCloseKey(hKey);
    }
}

bool IsPe32Ocx(const std::wstring& path) {
    HANDLE h = CreateFileW(
        path.c_str(),
        GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
        nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        return false;
    }
    struct ScopedHandleClose {
        HANDLE handle = INVALID_HANDLE_VALUE;
        ~ScopedHandleClose() noexcept {
            if (handle != INVALID_HANDLE_VALUE) {
                CloseHandle(handle);
            }
        }
    } handle_guard{ h };

    BY_HANDLE_FILE_INFORMATION file_info = {};
    if (!GetFileInformationByHandle(h, &file_info) ||
        (file_info.dwFileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY)) != 0) {
        return false;
    }
    const std::uint64_t file_size =
        (static_cast<std::uint64_t>(file_info.nFileSizeHigh) << 32) |
        static_cast<std::uint64_t>(file_info.nFileSizeLow);
    if (file_size < sizeof(IMAGE_DOS_HEADER)) {
        return false;
    }

    auto read_at = [&](std::uint64_t offset, void* buf, DWORD size) -> bool {
        if (size == 0) {
            return true;
        }
        if (offset > file_size || static_cast<std::uint64_t>(size) > file_size - offset) {
            return false;
        }
        LARGE_INTEGER pos = {};
        pos.QuadPart = static_cast<LONGLONG>(offset);
        if (!SetFilePointerEx(h, pos, nullptr, FILE_BEGIN)) {
            return false;
        }
        DWORD got = 0;
        return ReadFile(h, buf, size, &got, nullptr) != FALSE && got == size;
    };

    IMAGE_DOS_HEADER dos = {};
    if (!read_at(0, &dos, sizeof(dos)) ||
        dos.e_magic != IMAGE_DOS_SIGNATURE ||
        dos.e_lfanew <= 0 ||
        dos.e_lfanew >= 0x100000) {
        return false;
    }

    const std::uint64_t nt_offset = static_cast<std::uint64_t>(dos.e_lfanew);
    DWORD sig = 0;
    IMAGE_FILE_HEADER fh = {};
    if (!read_at(nt_offset, &sig, sizeof(sig)) ||
        sig != IMAGE_NT_SIGNATURE ||
        !read_at(nt_offset + sizeof(sig), &fh, sizeof(fh))) {
        return false;
    }

    constexpr size_t kMinOptHdrForExport =
        offsetof(IMAGE_OPTIONAL_HEADER32, DataDirectory) + sizeof(IMAGE_DATA_DIRECTORY);
    if (fh.Machine != IMAGE_FILE_MACHINE_I386 ||
        (fh.Characteristics & IMAGE_FILE_DLL) == 0 ||
        fh.SizeOfOptionalHeader < kMinOptHdrForExport ||
        fh.NumberOfSections == 0 ||
        fh.NumberOfSections > 96) {
        return false;
    }

    IMAGE_OPTIONAL_HEADER32 opt = {};
    const DWORD opt_read_size = static_cast<DWORD>(
        std::min<size_t>(fh.SizeOfOptionalHeader, sizeof(IMAGE_OPTIONAL_HEADER32)));
    if (!read_at(nt_offset + sizeof(sig) + sizeof(fh), &opt, opt_read_size) ||
        opt.Magic != IMAGE_NT_OPTIONAL_HDR32_MAGIC ||
        opt.NumberOfRvaAndSizes <= IMAGE_DIRECTORY_ENTRY_EXPORT) {
        return false;
    }

    const DWORD export_rva = opt.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress;
    const DWORD export_size = opt.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].Size;
    if (export_rva == 0 || export_size < sizeof(IMAGE_EXPORT_DIRECTORY)) {
        return false;
    }

    const std::uint64_t sections_offset =
        nt_offset + sizeof(sig) + sizeof(fh) + static_cast<std::uint64_t>(fh.SizeOfOptionalHeader);
    std::vector<IMAGE_SECTION_HEADER> sections(fh.NumberOfSections);
    if (!read_at(sections_offset,
                 sections.data(),
                 static_cast<DWORD>(sections.size() * sizeof(IMAGE_SECTION_HEADER)))) {
        return false;
    }

    auto rva_to_offset = [&](DWORD rva, std::uint64_t* out_offset, std::uint64_t* out_avail = nullptr) -> bool {
        for (const auto& sec : sections) {
            const std::uint64_t va = sec.VirtualAddress;
            const std::uint64_t raw_size = sec.SizeOfRawData;
            const std::uint64_t span = std::max<std::uint64_t>(sec.Misc.VirtualSize, raw_size);
            if (static_cast<std::uint64_t>(rva) >= va && static_cast<std::uint64_t>(rva) < va + span) {
                const std::uint64_t delta = static_cast<std::uint64_t>(rva) - va;
                if (delta >= raw_size) {
                    return false;
                }
                const std::uint64_t file_off = static_cast<std::uint64_t>(sec.PointerToRawData) + delta;
                if (file_off >= file_size) {
                    return false;
                }
                *out_offset = file_off;
                if (out_avail) {
                    *out_avail = std::min<std::uint64_t>(raw_size - delta, file_size - file_off);
                }
                return true;
            }
        }
        return false;
    };

    std::uint64_t export_off = 0;
    if (!rva_to_offset(export_rva, &export_off)) {
        return false;
    }
    IMAGE_EXPORT_DIRECTORY exp_dir = {};
    if (!read_at(export_off, &exp_dir, sizeof(exp_dir))) {
        return false;
    }

    constexpr DWORD kMaxExportNames = 65536;
    if (exp_dir.NumberOfNames == 0 ||
        exp_dir.NumberOfNames > kMaxExportNames ||
        exp_dir.NumberOfFunctions == 0 ||
        exp_dir.AddressOfNames == 0 ||
        exp_dir.AddressOfNameOrdinals == 0 ||
        exp_dir.AddressOfFunctions == 0) {
        return false;
    }

    std::uint64_t names_off = 0;
    std::uint64_t names_avail = 0;
    std::uint64_t ordinals_off = 0;
    std::uint64_t ordinals_avail = 0;
    std::uint64_t funcs_off = 0;
    std::uint64_t funcs_avail = 0;
    if (!rva_to_offset(exp_dir.AddressOfNames, &names_off, &names_avail) ||
        !rva_to_offset(exp_dir.AddressOfNameOrdinals, &ordinals_off, &ordinals_avail) ||
        !rva_to_offset(exp_dir.AddressOfFunctions, &funcs_off, &funcs_avail)) {
        return false;
    }

    const std::uint64_t names_bytes = static_cast<std::uint64_t>(exp_dir.NumberOfNames) * sizeof(DWORD);
    const std::uint64_t ordinals_bytes = static_cast<std::uint64_t>(exp_dir.NumberOfNames) * sizeof(WORD);
    const std::uint64_t funcs_bytes = static_cast<std::uint64_t>(exp_dir.NumberOfFunctions) * sizeof(DWORD);
    if (names_bytes > names_avail || ordinals_bytes > ordinals_avail || funcs_bytes > funcs_avail) {
        return false;
    }

    std::vector<DWORD> name_rvas(exp_dir.NumberOfNames);
    if (!read_at(names_off, name_rvas.data(), static_cast<DWORD>(names_bytes))) {
        return false;
    }

    constexpr char kTargetExport[] = "DllGetClassObject";
    constexpr size_t kTargetExportLen = sizeof(kTargetExport) - 1;

    auto read_export_name = [&](DWORD name_rva, char (&buf)[32], DWORD& out_read_len) -> bool {
        std::uint64_t str_off = 0;
        std::uint64_t str_avail = 0;
        if (!rva_to_offset(name_rva, &str_off, &str_avail) || str_avail == 0) {
            return false;
        }
        out_read_len = static_cast<DWORD>(std::min<std::uint64_t>(str_avail, sizeof(buf) - 1));
        if (!read_at(str_off, buf, out_read_len)) {
            return false;
        }
        buf[out_read_len] = '\0';
        return true;
    };

    auto verify_export_slot = [&](DWORD name_index) -> bool {
        WORD ordinal = 0;
        if (!read_at(ordinals_off + static_cast<std::uint64_t>(name_index) * sizeof(WORD),
                     &ordinal,
                     sizeof(ordinal)) ||
            ordinal >= exp_dir.NumberOfFunctions) {
            return false;
        }
        DWORD func_rva = 0;
        if (!read_at(funcs_off + static_cast<std::uint64_t>(ordinal) * sizeof(DWORD),
                     &func_rva,
                     sizeof(func_rva))) {
            return false;
        }
        return func_rva != 0;
    };

    // Binary search sorted export name table first (O(log N) I/O).
    DWORD lo = 0;
    DWORD hi = exp_dir.NumberOfNames;
    while (lo < hi) {
        const DWORD mid = lo + (hi - lo) / 2;
        char name_buf[32] = {};
        DWORD read_len = 0;
        if (!read_export_name(name_rvas[mid], name_buf, read_len)) {
            break;
        }
        const int cmp = std::strcmp(name_buf, kTargetExport);
        if (cmp == 0) {
            if (read_len > kTargetExportLen &&
                std::memcmp(name_buf, kTargetExport, kTargetExportLen + 1) == 0 &&
                verify_export_slot(mid)) {
                return true;
            }
            break;
        }
        if (cmp < 0) {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }

    // Fallback linear scan for small/unsorted export tables.
    if (exp_dir.NumberOfNames <= 1024) {
        for (DWORD i = 0; i < exp_dir.NumberOfNames; ++i) {
            char name_buf[32] = {};
            DWORD read_len = 0;
            if (!read_export_name(name_rvas[i], name_buf, read_len)) {
                continue;
            }
            if (read_len > kTargetExportLen &&
                std::memcmp(name_buf, kTargetExport, kTargetExportLen + 1) == 0 &&
                verify_export_slot(i)) {
                return true;
            }
        }
    }

    return false;
}

bool EndsWithOcxIgnoreCase(const wchar_t* name) {
    if (!name) return false;
    size_t len = wcslen(name);
    return len >= 4 && _wcsicmp(name + len - 4, L".ocx") == 0;
}

bool ParseFlash32Version(const wchar_t* filename, std::array<unsigned int, 4>& out_ver) {
    out_ver = { 0, 0, 0, 0 };
    if (!filename) return false;
    size_t len = wcslen(filename);
    if (len <= 12) return false; // Need at least "Flash32_" (8) + 1 digit + ".ocx" (4)
    if (_wcsnicmp(filename, L"Flash32_", 8) != 0 || !EndsWithOcxIgnoreCase(filename)) {
        return false;
    }

    const wchar_t* p = filename + 8;
    const wchar_t* end = filename + (len - 4);
    size_t part_idx = 0;
    while (p < end && part_idx < 4) {
        if (*p < L'0' || *p > L'9') {
            return false;
        }
        unsigned long long val = 0;
        while (p < end && *p >= L'0' && *p <= L'9') {
            val = val * 10ULL + static_cast<unsigned long long>(*p - L'0');
            if (val > std::numeric_limits<unsigned int>::max()) {
                val = std::numeric_limits<unsigned int>::max();
            }
            ++p;
        }
        out_ver[part_idx++] = static_cast<unsigned int>(val);
        if (p < end) {
            if (*p != L'_' && *p != L'.') {
                return false;
            }
            ++p;
            if (p == end) {
                return false; // Trailing separator without digits
            }
        }
    }
    return (part_idx > 0 && p == end);
}

struct ScopedFindHandle {
    HANDLE handle = INVALID_HANDLE_VALUE;
    explicit ScopedFindHandle(HANDLE h) noexcept : handle(h) {}
    ~ScopedFindHandle() noexcept {
        if (handle != INVALID_HANDLE_VALUE && handle != nullptr) {
            FindClose(handle);
        }
    }
    ScopedFindHandle(const ScopedFindHandle&) = delete;
    ScopedFindHandle& operator=(const ScopedFindHandle&) = delete;
};

std::wstring FindFlashOcxInDir(const std::wstring& flash_dir) {
    const std::wstring trimmed_flash_dir = TrimTrailingSlashes(flash_dir);
    if (!IsExistingNonReparseDirectory(trimmed_flash_dir)) {
        return L"";
    }
    const size_t parent_sep = trimmed_flash_dir.find_last_of(L"\\/");
    if (parent_sep != std::wstring::npos && parent_sep > 0) {
        const std::wstring parent_dir = trimmed_flash_dir.substr(0, parent_sep);
        if (!(parent_dir.size() == 2 && parent_dir[1] == L':') &&
            !IsExistingNonReparseDirectory(parent_dir)) {
            return L"";
        }
    }

    struct Flash32Candidate {
        std::wstring full_path;
        std::wstring file_name;
        bool has_version = false;
        std::array<unsigned int, 4> version = { 0, 0, 0, 0 };
    };

    std::vector<Flash32Candidate> flash32_candidates;
    std::wstring exact_flash_ocx;
    std::vector<std::wstring> other_candidates;

    WIN32_FIND_DATAW fd = {};
    if (ScopedFindHandle find_guard(FindFirstFileW((trimmed_flash_dir + L"\\*.ocx").c_str(), &fd));
        find_guard.handle != INVALID_HANDLE_VALUE) {
        do {
            if ((fd.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) != 0) continue;
            if (!EndsWithOcxIgnoreCase(fd.cFileName)) continue;
            std::wstring full = trimmed_flash_dir + L"\\" + fd.cFileName;
            if (!IsPe32Ocx(full)) continue; // Skip 64-bit Flash64_*.ocx or non-PE32 DLL files.
            if (_wcsnicmp(fd.cFileName, L"Flash32_", 8) == 0) {
                Flash32Candidate cand;
                cand.full_path = std::move(full);
                cand.file_name = fd.cFileName;
                cand.has_version = ParseFlash32Version(fd.cFileName, cand.version);
                flash32_candidates.push_back(std::move(cand));
            } else if (_wcsicmp(fd.cFileName, L"Flash.ocx") == 0) {
                exact_flash_ocx = std::move(full);
            } else {
                other_candidates.push_back(std::move(full));
            }
        } while (FindNextFileW(find_guard.handle, &fd));
    }

    if (!flash32_candidates.empty()) {
        std::sort(flash32_candidates.begin(), flash32_candidates.end(),
                  [](const Flash32Candidate& a, const Flash32Candidate& b) {
                      if (a.has_version != b.has_version) {
                          return a.has_version > b.has_version;
                      }
                      if (a.version != b.version) {
                          return a.version > b.version;
                      }
                      return _wcsicmp(a.file_name.c_str(), b.file_name.c_str()) > 0;
                  });
        return flash32_candidates.front().full_path;
    }
    if (!exact_flash_ocx.empty()) {
        return exact_flash_ocx;
    }
    if (!other_candidates.empty()) {
        std::sort(other_candidates.begin(), other_candidates.end(),
                  [](const std::wstring& a, const std::wstring& b) {
                      return _wcsicmp(a.c_str(), b.c_str()) > 0;
                  });
        return other_candidates.front();
    }
    return L"";
}

bool IsPathInCurrentSession(const std::wstring& reg_path,
                            const std::wstring& self_ocx_path,
                            const std::wstring& self_session_root) {
    if (reg_path.empty()) {
        return false;
    }
    const std::wstring norm_reg = NormalizePathForCompare(reg_path);
    if (!self_ocx_path.empty()) {
        const std::wstring norm_self = NormalizePathForCompare(self_ocx_path);
        if (_wcsicmp(norm_reg.c_str(), norm_self.c_str()) == 0) {
            return true;
        }
    }
    if (!self_session_root.empty()) {
        const std::wstring reg_session_root = ExtractColdSessionRootDir(reg_path);
        if (!reg_session_root.empty()) {
            const std::wstring norm_reg_root = NormalizePathForCompare(reg_session_root);
            const std::wstring norm_self_root = NormalizePathForCompare(self_session_root);
            if (_wcsicmp(norm_reg_root.c_str(), norm_self_root.c_str()) == 0) {
                return true;
            }
        }
    }
    return false;
}

bool AnyHkcuFlashKeyPointsToCurrentSession(const std::wstring& self_ocx_path,
                                           const std::wstring& self_session_root) {
    struct PathKeySpec {
        const wchar_t* base_subkey;
        const wchar_t* rel_subkey;
    };
    constexpr PathKeySpec kSpecs[3] = {
        { kHkcuClsidKey, L"InprocServer32" },
        { kHkcuProxyKey, L"InprocServer32" },
        { kHkcuTypeLibKey, L"1.0\\0\\win32" }
    };
    for (const auto& spec : kSpecs) {
        if (!HasClean4399TempMarker(HKEY_CURRENT_USER, spec.base_subkey, kFlashRegWow64Flag)) {
            continue;
        }
        std::wstring full_subkey = std::wstring(spec.base_subkey) + L"\\" + spec.rel_subkey;
        std::wstring current_val;
        if (ReadRegStrValue(HKEY_CURRENT_USER, full_subkey.c_str(), nullptr,
                            current_val, kFlashRegWow64Flag) &&
            IsPathInCurrentSession(current_val, self_ocx_path, self_session_root)) {
            return true;
        }
    }
    return false;
}

std::wstring FindOtherLiveColdSessionOcx(const std::wstring& self_session_root) {
    const std::wstring trimmed_self = TrimTrailingSlashes(self_session_root);
    const size_t sep = trimmed_self.find_last_of(L"\\/");
    if (sep == std::wstring::npos || sep == 0) {
        return L"";
    }
    const std::wstring temp_parent = trimmed_self.substr(0, sep);
    const std::wstring norm_self = NormalizePathForCompare(trimmed_self);

    std::wstring fallback_session_ocx;
    WIN32_FIND_DATAW fd = {};
    if (ScopedFindHandle find_guard(
            FindFirstFileW((temp_parent + L"\\Clean4399_Session_*").c_str(), &fd));
        find_guard.handle != INVALID_HANDLE_VALUE) {
        do {
            if ((fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0) continue;
            if ((fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) continue;
            if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0) continue;

            std::wstring cand_root = temp_parent + L"\\" + fd.cFileName;
            if (_wcsicmp(NormalizePathForCompare(cand_root).c_str(), norm_self.c_str()) == 0) {
                continue;
            }
            // L-09: Only fall back to .session.lock when .launcher.lock is absent.
            // An unlocked .launcher.lock on disk confirms the launcher already exited.
            LockFileProbeState launcher_state = LockFileProbeState::kUnknownError;
            const bool launcher_alive = IsColdSessionLauncherAlive(cand_root, &launcher_state);
            if (!launcher_alive) {
                if (launcher_state != LockFileProbeState::kAbsent ||
                    !IsColdSessionDirAlive(cand_root)) {
                    continue;
                }
            }
            const std::wstring cand_data_dir = cand_root + L"\\data";
            const std::wstring cand_flash_dir = cand_data_dir + L"\\flash";
            if (!IsExistingNonReparseDirectory(cand_data_dir) ||
                !IsExistingNonReparseDirectory(cand_flash_dir)) {
                continue;
            }
            std::wstring cand_ocx = FindFlashOcxInDir(cand_flash_dir);
            if (cand_ocx.empty()) {
                continue;
            }
            if (launcher_alive) {
                return cand_ocx;
            }
            if (fallback_session_ocx.empty()) {
                fallback_session_ocx = std::move(cand_ocx);
            }
        } while (FindNextFileW(find_guard.handle, &fd));
    }
    return fallback_session_ocx;
}

void RedirectSessionHkcuFlashOcx(const std::wstring& self_ocx_path,
                                 const std::wstring& self_session_root,
                                 const std::wstring& replacement_ocx) noexcept {
    if (replacement_ocx.empty()) {
        return;
    }
    try {
        struct PathKeySpec {
            const wchar_t* base_subkey;
            const wchar_t* rel_subkey;
            bool is_inproc;
        };
        constexpr PathKeySpec kSpecs[3] = {
            { kHkcuClsidKey, L"InprocServer32", true },
            { kHkcuProxyKey, L"InprocServer32", true },
            { kHkcuTypeLibKey, L"1.0\\0\\win32", false }
        };
        for (const auto& spec : kSpecs) {
            if (!HasClean4399TempMarker(HKEY_CURRENT_USER, spec.base_subkey, kFlashRegWow64Flag)) {
                continue;
            }
            std::wstring full_subkey = std::wstring(spec.base_subkey) + L"\\" + spec.rel_subkey;
            std::wstring current_val;
            if (!ReadRegStrValue(HKEY_CURRENT_USER, full_subkey.c_str(), nullptr,
                                 current_val, kFlashRegWow64Flag)) {
                continue;
            }
            if (!IsPathInCurrentSession(current_val, self_ocx_path, self_session_root)) {
                continue;
            }
            if (spec.is_inproc) {
                ScopedRegKey base_key;
                if (CreateRegKey(HKEY_CURRENT_USER, spec.base_subkey, base_key, kFlashRegWow64Flag)) {
                    WriteInprocServer32(base_key.hKey, replacement_ocx, kFlashRegWow64Flag);
                }
            } else {
                SetRegStr(HKEY_CURRENT_USER, full_subkey.c_str(), nullptr,
                          replacement_ocx, kFlashRegWow64Flag);
            }
        }
    } catch (...) {
        // Keep noexcept guarantee during teardown.
    }
}

// Returns true if cleanup completed (or nothing to clean), false if CrossProcessRegLock
// timed out/failed (in which case lock_file and created_keys are left untouched).
bool UnregisterSessionHkcuFlash(HANDLE& lock_file,
                                std::array<bool, 4>& created_keys,
                                const std::wstring& self_ocx_path) noexcept {
    bool any_created = false;
    for (bool c : created_keys) {
        if (c) {
            any_created = true;
            break;
        }
    }
    if (lock_file == INVALID_HANDLE_VALUE && !any_created) {
        return true;
    }

    CrossProcessRegLock reg_lock;
    if (!reg_lock.locked) {
        // P1-1: Fail safely without releasing the session lock file or deleting HKCU keys.
        return false;
    }
    if (!ReleaseAndCheckIfLastProcess(lock_file)) {
        // M-08: When exiting in FIFO order under cold storage while another instance is still
        // alive, redirect HKCU away from this session's soon-to-be-deleted OCX to a live sibling.
        try {
            std::wstring self_session_root = ExtractColdSessionRootDir(self_ocx_path);
            if (self_session_root.empty()) {
                self_session_root = ExtractColdSessionRootDir(GetExeDir());
            }
            if (!self_session_root.empty() &&
                AnyHkcuFlashKeyPointsToCurrentSession(self_ocx_path, self_session_root)) {
                const std::wstring replacement_ocx = FindOtherLiveColdSessionOcx(self_session_root);
                if (!replacement_ocx.empty()) {
                    RedirectSessionHkcuFlashOcx(self_ocx_path, self_session_root, replacement_ocx);
                }
            }
        } catch (...) {
            // Keep noexcept guarantee during teardown.
        }
        created_keys.fill(false);
        return true;
    }
    for (size_t i = 0; i < 4; ++i) {
        if (HasClean4399TempMarker(HKEY_CURRENT_USER, kHkcuSessionKeys[i], kFlashRegWow64Flag)) {
            DeleteRegTreeWow64(HKEY_CURRENT_USER, kHkcuSessionKeys[i], kFlashRegWow64Flag);
        }
        created_keys[i] = false;
    }
    // Note: IE FeatureControl keys are decoupled and managed solely by Init/ShutdownSessionIeFeatures().
    return true;
}

std::wstring GetPrivateDataDir() {
    std::wstring exe_dir = TrimTrailingSlashes(GetExeDir());
    return exe_dir + L"\\data";
}

std::wstring GetPrivateFlashDir() {
    return GetPrivateDataDir() + L"\\flash";
}

std::wstring ExtractFileName(const std::wstring& path) {
    size_t pos = path.find_last_of(L"\\/");
    return (pos == std::wstring::npos) ? path : path.substr(pos + 1);
}

std::wstring FormatHex32(DWORD value) {
    std::wostringstream oss;
    oss << L"0x" << std::uppercase << std::hex << std::setw(8) << std::setfill(L'0') << value;
    return oss.str();
}

bool TryUnloadOcxModule(HMODULE mod) noexcept {
    if (!mod) return true;
    FARPROC raw_can_unload = GetProcAddress(mod, "DllCanUnloadNow");
    auto fn_can_unload =
        reinterpret_cast<DllCanUnloadNowFn>(reinterpret_cast<void*>(raw_can_unload));
    if (fn_can_unload != nullptr && fn_can_unload() == S_OK) {
        FreeLibrary(mod);
        return true;
    }
    return false;
}

void TryUnloadModules(std::vector<HMODULE>& modules) noexcept {
    auto it = modules.begin();
    while (it != modules.end()) {
        if (TryUnloadOcxModule(*it)) {
            it = modules.erase(it);
        } else {
            ++it;
        }
    }
}

bool HasPriorFlashStateLocked() {
    return g_ocx_module != nullptr ||
           !g_retired_modules.empty() ||
           g_active_sessions > 0 ||
           g_class_registered ||
           g_proxy_registered ||
           g_flash_hkcu_lock_file != INVALID_HANDLE_VALUE;
}

bool GetThreadCreationTime(HANDLE thread, FILETIME& out_create_time) noexcept {
    FILETIME exit_time = {};
    FILETIME kernel_time = {};
    FILETIME user_time = {};
    out_create_time = {};
    return GetThreadTimes(thread, &out_create_time, &exit_time, &kernel_time, &user_time) != FALSE;
}

bool FileTimeEquals(const FILETIME& a, const FILETIME& b) noexcept {
    return a.dwLowDateTime == b.dwLowDateTime && a.dwHighDateTime == b.dwHighDateTime;
}

bool IsThreadStillAlive(DWORD tid, bool has_create_time, const FILETIME& expected_create_time) noexcept {
    if (tid == 0) {
        return false;
    }
    HANDLE hThread = OpenThread(SYNCHRONIZE | THREAD_QUERY_LIMITED_INFORMATION, FALSE, tid);
    if (hThread == nullptr) {
        return GetLastError() == ERROR_ACCESS_DENIED;
    }
    bool alive = false;
    const DWORD thread_pid = GetProcessIdOfThread(hThread);
    if (thread_pid != 0 && thread_pid == GetCurrentProcessId()) {
        alive = (WaitForSingleObject(hThread, 0) == WAIT_TIMEOUT);
        if (alive && has_create_time) {
            FILETIME actual_create_time = {};
            if (GetThreadCreationTime(hThread, actual_create_time) &&
                !FileTimeEquals(actual_create_time, expected_create_time)) {
                alive = false;
            }
        }
    }
    CloseHandle(hThread);
    return alive;
}

void ExtractRetiredComRegsForThreadLocked(DWORD tid,
                                          bool has_current_create_time,
                                          const FILETIME& current_create_time,
                                          std::vector<RetiredComReg>& out) {
    auto it = g_retired_com_regs.begin();
    while (it != g_retired_com_regs.end()) {
        if (it->reg_tid == tid) {
            const bool same_thread =
                !(it->has_create_time && has_current_create_time &&
                  !FileTimeEquals(it->create_time, current_create_time));
            if (same_thread) {
                out.push_back(*it);
            }
            it = g_retired_com_regs.erase(it);
        } else if (!IsThreadStillAlive(it->reg_tid, it->has_create_time, it->create_time)) {
            it = g_retired_com_regs.erase(it);
        } else {
            ++it;
        }
    }
}

void RetireActiveComRegsLocked(DWORD current_tid,
                               bool has_current_create_time,
                               const FILETIME& current_create_time,
                               std::vector<RetiredComReg>& out_for_current_tid) {
    if (!g_class_registered && !g_proxy_registered) {
        g_com_reg_thread_id = 0;
        g_com_reg_thread_create_time = {};
        g_com_reg_has_create_time = false;
        return;
    }
    RetiredComReg entry;
    entry.reg_tid = g_com_reg_thread_id;
    entry.create_time = g_com_reg_thread_create_time;
    entry.has_create_time = g_com_reg_has_create_time;
    entry.class_cookie = g_class_registered ? g_class_reg_cookie : 0;
    entry.has_class_cookie = g_class_registered;
    entry.proxy_cookie = g_proxy_registered ? g_proxy_reg_cookie : 0;
    entry.has_proxy_cookie = g_proxy_registered;

    if (entry.has_class_cookie || entry.has_proxy_cookie) {
        if (entry.reg_tid == current_tid) {
            const bool same_thread =
                !(entry.has_create_time && has_current_create_time &&
                  !FileTimeEquals(entry.create_time, current_create_time));
            if (same_thread) {
                out_for_current_tid.push_back(entry);
            }
        } else if (entry.reg_tid != 0 &&
                   IsThreadStillAlive(entry.reg_tid, entry.has_create_time, entry.create_time)) {
            g_retired_com_regs.push_back(entry);
        }
    }

    g_proxy_registered = false;
    g_proxy_reg_cookie = 0;
    g_class_registered = false;
    g_class_reg_cookie = 0;
    g_com_reg_thread_id = 0;
    g_com_reg_thread_create_time = {};
    g_com_reg_has_create_time = false;
}

bool RevokeRetiredComRegs(const std::vector<RetiredComReg>& regs) noexcept {
    bool revoked_any = false;
    for (const auto& reg : regs) {
        if (reg.has_proxy_cookie) {
            CoRevokeClassObject(reg.proxy_cookie);
            revoked_any = true;
        }
        if (reg.has_class_cookie) {
            CoRevokeClassObject(reg.class_cookie);
            revoked_any = true;
        }
    }
    return revoked_any;
}

// Owns retired COM registrations popped from g_retired_com_regs / active state and
// guarantees they are revoked outside g_lock even if an exception unwinds early.
// Must be constructed BEFORE ScopedSrwLock(g_lock) so its destructor runs outside g_lock.
class ScopedRetiredComRevoker {
public:
    ScopedRetiredComRevoker() noexcept = default;
    ~ScopedRetiredComRevoker() noexcept {
        if (RevokeNow()) {
            CoFreeUnusedLibraries();
        }
    }

    std::vector<RetiredComReg>& Regs() noexcept {
        return regs_;
    }

    bool RevokeNow() noexcept {
        if (regs_.empty()) {
            return false;
        }
        const bool revoked_any = RevokeRetiredComRegs(regs_);
        regs_.clear();
        return revoked_any;
    }

    ScopedRetiredComRevoker(const ScopedRetiredComRevoker&) = delete;
    ScopedRetiredComRevoker& operator=(const ScopedRetiredComRevoker&) = delete;

private:
    std::vector<RetiredComReg> regs_;
};

void MergeRetiredModulesLocked(std::vector<HMODULE>& retired_mods) noexcept {
    if (retired_mods.empty()) {
        return;
    }
    if (g_retired_modules.empty()) {
        g_retired_modules.swap(retired_mods);
        return;
    }
    try {
        g_retired_modules.reserve(g_retired_modules.size() + retired_mods.size());
        for (HMODULE m : retired_mods) {
            g_retired_modules.push_back(m);
        }
    } catch (...) {
        // Keep retired-module write-back strictly noexcept while holding g_lock.
    }
    retired_mods.clear();
}

// Restores moved-out Flash state if an exception unwinds during lock-free teardown/init.
// Must be constructed AFTER ScopedBusyReset so its destructor runs while g_state_busy is still true.
class ScopedFlashStateRestore {
public:
    ScopedFlashStateRestore(HMODULE& mod,
                            std::wstring& mod_path,
                            HANDLE& lock_file,
                            std::array<bool, 4>& created_keys,
                            std::vector<HMODULE>& retired_mods,
                            bool reset_status = true) noexcept
        : mod_(mod),
          mod_path_(mod_path),
          lock_file_(lock_file),
          created_keys_(created_keys),
          retired_mods_(retired_mods),
          reset_status_(reset_status) {}

    ~ScopedFlashStateRestore() noexcept {
        if (!active_) {
            return;
        }
        ScopedSrwLock lock(g_lock);
        if (reset_status_) {
            g_status.private_ocx_active = false;
            g_status.status_text.clear();
        }
        if (mod_ != nullptr && g_ocx_module == nullptr) {
            g_ocx_module = mod_;
            g_ocx_module_path = std::move(mod_path_);
            mod_ = nullptr;
            mod_path_.clear();
        }
        if (lock_file_ != INVALID_HANDLE_VALUE && g_flash_hkcu_lock_file == INVALID_HANDLE_VALUE) {
            g_flash_hkcu_lock_file = lock_file_;
            g_created_hkcu_keys = created_keys_;
            lock_file_ = INVALID_HANDLE_VALUE;
            created_keys_.fill(false);
        }
        MergeRetiredModulesLocked(retired_mods_);
    }

    void Dismiss() noexcept {
        active_ = false;
    }

    ScopedFlashStateRestore(const ScopedFlashStateRestore&) = delete;
    ScopedFlashStateRestore& operator=(const ScopedFlashStateRestore&) = delete;

private:
    HMODULE& mod_;
    std::wstring& mod_path_;
    HANDLE& lock_file_;
    std::array<bool, 4>& created_keys_;
    std::vector<HMODULE>& retired_mods_;
    bool reset_status_ = true;
    bool active_ = true;
};

class ScopedModuleUnload {
public:
    explicit ScopedModuleUnload(std::vector<HMODULE>& retired_mods) noexcept
        : retired_mods_(retired_mods) {}
    ~ScopedModuleUnload() noexcept {
        ReleaseNow();
    }
    void Arm(HMODULE mod) noexcept {
        mod_ = mod;
        com_initialized_ = false;
    }
    bool IsArmed() const noexcept {
        return mod_ != nullptr;
    }
    void MarkComInitialized() noexcept {
        if (mod_ != nullptr) {
            com_initialized_ = true;
        }
    }
    void ReleaseNow() noexcept {
        if (mod_ == nullptr) {
            return;
        }
        HMODULE mod = mod_;
        const bool com_init = com_initialized_;
        mod_ = nullptr;
        com_initialized_ = false;
        if (!com_init) {
            FreeLibrary(mod);
            return;
        }
        CoFreeUnusedLibraries();
        if (!TryUnloadOcxModule(mod)) {
            try {
                retired_mods_.push_back(mod);
            } catch (...) {
                // Never allow an exception to escape a noexcept cleanup path.
            }
        }
    }
    void Dismiss() noexcept {
        mod_ = nullptr;
        com_initialized_ = false;
    }
    ScopedModuleUnload(const ScopedModuleUnload&) = delete;
    ScopedModuleUnload& operator=(const ScopedModuleUnload&) = delete;

private:
    std::vector<HMODULE>& retired_mods_;
    HMODULE mod_ = nullptr;
    bool com_initialized_ = false;
};

template <typename T>
class ScopedComPtr {
public:
    ScopedComPtr() noexcept = default;
    explicit ScopedComPtr(T* ptr) noexcept : ptr_(ptr) {}
    ~ScopedComPtr() noexcept {
        Reset();
    }
    T* Get() const noexcept {
        return ptr_;
    }
    T** Put() noexcept {
        Reset();
        return &ptr_;
    }
    void Reset(T* ptr = nullptr) noexcept {
        if (ptr_ != nullptr) {
            ptr_->Release();
        }
        ptr_ = ptr;
    }
    ScopedComPtr(const ScopedComPtr&) = delete;
    ScopedComPtr& operator=(const ScopedComPtr&) = delete;

private:
    T* ptr_ = nullptr;
};

class ScopedComRegistration {
public:
    ScopedComRegistration() noexcept = default;
    ~ScopedComRegistration() noexcept {
        RevokeNow();
    }
    void Arm(DWORD cookie) noexcept {
        cookie_ = cookie;
        active_ = true;
    }
    void RevokeNow() noexcept {
        if (active_) {
            CoRevokeClassObject(cookie_);
            cookie_ = 0;
            active_ = false;
        }
    }
    void Dismiss() noexcept {
        cookie_ = 0;
        active_ = false;
    }
    ScopedComRegistration(const ScopedComRegistration&) = delete;
    ScopedComRegistration& operator=(const ScopedComRegistration&) = delete;

private:
    DWORD cookie_ = 0;
    bool active_ = false;
};

// Restores moved-out IE features lock file handle if an exception unwinds outside g_ie_lock.
// Must be constructed AFTER ScopedBusyReset so its destructor runs while g_ie_busy is still true.
class ScopedIeLockFileRestore {
public:
    explicit ScopedIeLockFileRestore(HANDLE& lock_file) noexcept
        : lock_file_(lock_file) {}

    ~ScopedIeLockFileRestore() noexcept {
        if (!active_) {
            return;
        }
        ScopedSrwLock lock(g_ie_lock);
        if (lock_file_ != INVALID_HANDLE_VALUE && g_ie_features_lock_file == INVALID_HANDLE_VALUE) {
            g_ie_features_lock_file = lock_file_;
            lock_file_ = INVALID_HANDLE_VALUE;
        }
    }

    void Dismiss() noexcept {
        active_ = false;
    }

    ScopedIeLockFileRestore(const ScopedIeLockFileRestore&) = delete;
    ScopedIeLockFileRestore& operator=(const ScopedIeLockFileRestore&) = delete;

private:
    HANDLE& lock_file_;
    bool active_ = true;
};

bool DrainPendingFlashShutdowns() noexcept {
    thread_local bool s_draining = false;
    if (s_draining) {
        return false;
    }
    struct ScopedDrainFlag {
        bool& flag;
        explicit ScopedDrainFlag(bool& f) noexcept : flag(f) { flag = true; }
        ~ScopedDrainFlag() noexcept { flag = false; }
    } drain_guard(s_draining);

    const DWORD tid = GetCurrentThreadId();
    bool drained_any = false;
    for (;;) {
        bool should_shutdown = false;
        {
            ScopedSrwLock lock(g_lock);
            if (g_pending_shutdowns <= 0 || (g_state_busy && g_state_busy_tid == tid)) {
                break;
            }
            --g_pending_shutdowns;
            should_shutdown = true;
        }
        if (!should_shutdown) {
            break;
        }
        drained_any = true;
        try {
            clean4399::ShutdownPrivateFlash();
        } catch (...) {
            // Keep drain strictly noexcept.
        }
    }
    return drained_any;
}

class ScopedPendingShutdownDrainer {
public:
    ScopedPendingShutdownDrainer() noexcept = default;
    ~ScopedPendingShutdownDrainer() noexcept {
        DrainNow();
    }
    bool DrainNow() noexcept {
        if (!active_) {
            return false;
        }
        active_ = false;
        return DrainPendingFlashShutdowns();
    }
    ScopedPendingShutdownDrainer(const ScopedPendingShutdownDrainer&) = delete;
    ScopedPendingShutdownDrainer& operator=(const ScopedPendingShutdownDrainer&) = delete;

private:
    bool active_ = true;
};

bool HasIdlePendingFlashCleanupLocked() noexcept {
    if (g_active_sessions != 0) {
        return false;
    }
    const bool has_inactive_ocx =
        (!g_status.private_ocx_active && g_ocx_module != nullptr);
    const bool has_pending_hkcu_lock =
        (!g_status.private_ocx_active && g_flash_hkcu_lock_file != INVALID_HANDLE_VALUE);
    return has_inactive_ocx || !g_retired_modules.empty() || has_pending_hkcu_lock;
}

// Retries unloading pending retired OCX modules (and, when idle with no active sessions,
// any inactive leftover OCX image or pending HKCU session lock retained after a cross-thread
// shutdown, CrossProcessRegLock timeout, or prior S_FALSE) outside g_lock.
void RetryPendingFlashCleanupOutsideLock(DWORD tid, bool revoked_retired_com) noexcept {
    HMODULE pending_ocx_mod = nullptr;
    std::wstring pending_ocx_path;
    HANDLE pending_lock_file = INVALID_HANDLE_VALUE;
    std::array<bool, 4> pending_created_keys = { false, false, false, false };
    std::vector<HMODULE> pending_retired;
    bool acquired_busy = false;
    {
        ScopedSrwLock lock(g_lock);
        while (g_state_busy) {
            if (g_state_busy_tid == tid) {
                break;
            }
            SleepConditionVariableSRW(&g_state_cv, &g_lock, INFINITE, 0);
        }
        if (!g_state_busy) {
            const bool has_idle_pending = HasIdlePendingFlashCleanupLocked();
            const bool has_retired_mods = !g_retired_modules.empty();
            if (has_idle_pending || (revoked_retired_com && has_retired_mods)) {
                // Strictly noexcept window from g_state_busy = true until ScopedBusyReset.
                g_state_busy = true;
                g_state_busy_tid = tid;
                acquired_busy = true;
                if (has_idle_pending && !g_status.private_ocx_active) {
                    if (g_ocx_module != nullptr) {
                        pending_ocx_mod = g_ocx_module;
                        g_ocx_module = nullptr;
                        pending_ocx_path = std::move(g_ocx_module_path);
                        g_ocx_module_path.clear();
                    }
                    if (g_flash_hkcu_lock_file != INVALID_HANDLE_VALUE) {
                        pending_lock_file = g_flash_hkcu_lock_file;
                        g_flash_hkcu_lock_file = INVALID_HANDLE_VALUE;
                        pending_created_keys = g_created_hkcu_keys;
                        g_created_hkcu_keys.fill(false);
                    }
                }
                if (has_retired_mods) {
                    pending_retired.swap(g_retired_modules);
                }
            }
        }
    }

    if (acquired_busy) {
        ScopedPendingShutdownDrainer pending_shutdown_drainer;
        ScopedBusyReset busy_reset(g_lock, g_state_cv, g_state_busy, g_state_busy_tid);
        ScopedFlashStateRestore state_restore(
            pending_ocx_mod, pending_ocx_path, pending_lock_file, pending_created_keys, pending_retired,
            /*reset_status=*/false);
        if (pending_lock_file != INVALID_HANDLE_VALUE) {
            UnregisterSessionHkcuFlash(pending_lock_file, pending_created_keys, pending_ocx_path);
        }
        if (!revoked_retired_com && (pending_ocx_mod != nullptr || !pending_retired.empty())) {
            CoFreeUnusedLibraries();
        }
        if (pending_ocx_mod != nullptr && TryUnloadOcxModule(pending_ocx_mod)) {
            pending_ocx_mod = nullptr;
            pending_ocx_path.clear();
        }
        TryUnloadModules(pending_retired);

        ScopedSrwLock lock(g_lock);
        if (pending_ocx_mod != nullptr) {
            g_ocx_module = pending_ocx_mod;
            g_ocx_module_path = std::move(pending_ocx_path);
        }
        if (pending_lock_file != INVALID_HANDLE_VALUE) {
            g_flash_hkcu_lock_file = pending_lock_file;
            g_created_hkcu_keys = pending_created_keys;
        }
        MergeRetiredModulesLocked(pending_retired);
        state_restore.Dismiss();
        busy_reset.ReleaseNowLocked();
    }
}

} // namespace

std::wstring FindPrivateFlashOcx() {
    return FindFlashOcxInDir(GetPrivateFlashDir());
}

bool InitPrivateFlash(FlashStatus& out_status) {
    const DWORD tid = GetCurrentThreadId();
    FILETIME current_thread_create_time = {};
    const bool has_current_thread_create_time =
        GetThreadCreationTime(GetCurrentThread(), current_thread_create_time);
    HMODULE existing_mod = nullptr;
    std::wstring existing_mod_path;
    HANDLE session_lock_file = INVALID_HANDLE_VALUE;
    std::array<bool, 4> created_keys = { false, false, false, false };
    std::vector<HMODULE> prior_retired;
    ScopedRetiredComRevoker retired_com_to_revoke;
    std::wstring init_status_text = L"正在初始化私有 Flash...";
    bool need_prior_cleanup = false;
    bool reuse_active_session = false;
    bool cross_thread_active_conflict = false;
    bool reuse_acquired_launcher_lock = false;
    int stale_launcher_lock_refs = 0;

    {
        ScopedSrwLock lock(g_lock);
        while (g_state_busy) {
            if (g_state_busy_tid == tid) {
                // Guard against same-thread COM STA message-pump reentrancy.
                out_status = g_status;
                return false;
            }
            SleepConditionVariableSRW(&g_state_cv, &g_lock, INFINITE, 0);
        }

        ExtractRetiredComRegsForThreadLocked(
            tid, has_current_thread_create_time, current_thread_create_time, retired_com_to_revoke.Regs());

        if (g_active_sessions > 0 && g_status.private_ocx_active) {
            const bool com_reg_thread_alive =
                g_com_reg_thread_id != 0 &&
                IsThreadStillAlive(
                    g_com_reg_thread_id, g_com_reg_has_create_time, g_com_reg_thread_create_time);
            const bool same_sta_thread =
                com_reg_thread_alive &&
                (tid == g_com_reg_thread_id) &&
                !(g_com_reg_has_create_time && has_current_thread_create_time &&
                  !FileTimeEquals(g_com_reg_thread_create_time, current_thread_create_time));
            if (same_sta_thread) {
                out_status = g_status;
                ++g_active_sessions;
                if (TryAddRefLauncherSessionLock()) {
                    ++g_flash_launcher_lock_refs;
                    reuse_acquired_launcher_lock = true;
                }
                reuse_active_session = true;
            } else if (com_reg_thread_alive) {
                // T-H04: Another live STA thread owns the active COM class registration;
                // refuse direct cross-STA reuse without clobbering the owning thread's session.
                out_status = g_status;
                out_status.private_ocx_active = false;
                out_status.status_text =
                    L"私有 Flash 已在其他 STA 线程激活，当前线程不支持跨 STA 复用";
                cross_thread_active_conflict = true;
            }
            // If !com_reg_thread_alive, the original STA registration thread has exited;
            // fall through to re-initialize COM class registration on the current STA thread.
        }

        if (!reuse_active_session && !cross_thread_active_conflict) {
            const bool has_prior_state = HasPriorFlashStateLocked();
            if (has_prior_state && (g_class_registered || g_proxy_registered)) {
                retired_com_to_revoke.Regs().reserve(retired_com_to_revoke.Regs().size() + 1);
                g_retired_com_regs.reserve(g_retired_com_regs.size() + 1);
            }

            // Strictly noexcept window from g_state_busy = true until RAII guards are constructed.
            g_state_busy = true;
            g_state_busy_tid = tid;

            if (has_prior_state) {
                need_prior_cleanup = true;
                RetireActiveComRegsLocked(
                    tid, has_current_thread_create_time, current_thread_create_time, retired_com_to_revoke.Regs());
                session_lock_file = g_flash_hkcu_lock_file;
                g_flash_hkcu_lock_file = INVALID_HANDLE_VALUE;
                created_keys = g_created_hkcu_keys;
                g_created_hkcu_keys.fill(false);
                prior_retired.swap(g_retired_modules);
            }
            g_active_sessions = 0;
            if (g_flash_launcher_lock_refs > 0) {
                stale_launcher_lock_refs = g_flash_launcher_lock_refs;
                g_flash_launcher_lock_refs = 0;
            }
            g_status.private_ocx_active = false;
            g_status.status_text = std::move(init_status_text);
            existing_mod = g_ocx_module;
            g_ocx_module = nullptr;
            existing_mod_path = std::move(g_ocx_module_path);
            g_ocx_module_path.clear();
        }
    }

    if (cross_thread_active_conflict) {
        if (retired_com_to_revoke.RevokeNow()) {
            CoFreeUnusedLibraries();
            RetryPendingFlashCleanupOutsideLock(tid, /*revoked_retired_com=*/true);
        }
        return false;
    }

    if (reuse_active_session) {
        if (!reuse_acquired_launcher_lock && EnsureLauncherSessionLock(out_status.ocx_path)) {
            bool keep_launcher_lock = false;
            {
                ScopedSrwLock lock(g_lock);
                if (g_active_sessions > 0) {
                    ++g_flash_launcher_lock_refs;
                    keep_launcher_lock = true;
                }
            }
            if (!keep_launcher_lock) {
                ReleaseLauncherSessionLock();
            }
        }
        if (retired_com_to_revoke.RevokeNow()) {
            CoFreeUnusedLibraries();
            RetryPendingFlashCleanupOutsideLock(tid, /*revoked_retired_com=*/true);
        }
        return true;
    }

    ScopedLauncherSessionLockGuard stale_launcher_lock_releaser(stale_launcher_lock_refs);
    stale_launcher_lock_releaser.ReleaseNow();

    ScopedPendingShutdownDrainer pending_shutdown_drainer;
    ScopedBusyReset busy_reset(g_lock, g_state_cv, g_state_busy, g_state_busy_tid);
    ScopedFlashStateRestore state_restore(
        existing_mod, existing_mod_path, session_lock_file, created_keys, prior_retired);

    // Perform any leftover cleanup OUTSIDE g_lock.
    if (need_prior_cleanup) {
        RestoreFlashTimeScale();
        const bool revoked_com = retired_com_to_revoke.RevokeNow();
        UnregisterSessionHkcuFlash(session_lock_file, created_keys, existing_mod_path);
        if (revoked_com || existing_mod != nullptr || !prior_retired.empty()) {
            CoFreeUnusedLibraries();
        }
        if (existing_mod != nullptr && TryUnloadOcxModule(existing_mod)) {
            existing_mod = nullptr;
            existing_mod_path.clear();
        }
        TryUnloadModules(prior_retired);
    } else if (retired_com_to_revoke.RevokeNow()) {
        CoFreeUnusedLibraries();
    }

    auto commit_failure = [&]() {
        FlashStatus committed_status = out_status;
        ScopedSrwLock lock(g_lock);
        g_status = std::move(committed_status);
        g_ocx_module = existing_mod;
        g_ocx_module_path = std::move(existing_mod_path);
        g_flash_hkcu_lock_file = session_lock_file;
        g_created_hkcu_keys = created_keys;
        MergeRetiredModulesLocked(prior_retired);
        state_restore.Dismiss();
        busy_reset.ReleaseNowLocked();
    };

    out_status = FlashStatus{};

    const std::wstring ocx_path = FindPrivateFlashOcx();
    if (ocx_path.empty()) {
        out_status.private_ocx_found = false;
        out_status.private_ocx_active = false;
        out_status.ocx_path.clear();
        out_status.status_text =
            L"未检测到私有 Flash 组件：请将单文件 Flash.ocx（32位）放入 data\\flash\\ 目录后重启（不影响程序正常启动）";
        commit_failure();
        return false;
    }

    out_status.private_ocx_found = true;
    out_status.ocx_path = ocx_path;
    ScopedLauncherSessionLockGuard launcher_lock_guard;
    launcher_lock_guard.Acquire(ocx_path);
    const std::wstring ocx_name = ExtractFileName(ocx_path);

    // Reuse already-loaded identical OCX module to avoid leaking loader refcounts on re-init.
    HMODULE mod = nullptr;
    bool reused_retired = false;
    ScopedModuleUnload new_mod_guard(prior_retired);
    if (existing_mod != nullptr &&
        !existing_mod_path.empty() &&
        _wcsicmp(existing_mod_path.c_str(), ocx_path.c_str()) == 0) {
        mod = existing_mod;
    } else {
        // Load private OCX with tightened search path: try pure System32 first,
        // fall back to OCX directory + System32 only on dependency-resolution errors
        // (avoiding re-running DllMain on ERROR_DLL_INIT_FAILED), and fall back to 0
        // only on unpatched Windows 7 without KB2533623 (ERROR_INVALID_PARAMETER).
        mod = LoadLibraryExW(
            ocx_path.c_str(),
            nullptr,
            LOAD_LIBRARY_SEARCH_SYSTEM32);
        DWORD load_err = (mod == nullptr) ? GetLastError() : ERROR_SUCCESS;
        const bool is_dep_resolution_err =
            (load_err == ERROR_MOD_NOT_FOUND ||
             load_err == ERROR_PROC_NOT_FOUND ||
             load_err == ERROR_SXS_CANT_GEN_ACTCTX);
        if (mod == nullptr && is_dep_resolution_err) {
            mod = LoadLibraryExW(
                ocx_path.c_str(),
                nullptr,
                LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32);
            load_err = (mod == nullptr) ? GetLastError() : ERROR_SUCCESS;
        }
        if (mod == nullptr && load_err == ERROR_INVALID_PARAMETER) {
            mod = LoadLibraryExW(ocx_path.c_str(), nullptr, 0);
            load_err = (mod == nullptr) ? GetLastError() : ERROR_SUCCESS;
        }
        if (mod == nullptr) {
            DWORD err = load_err;
            out_status.private_ocx_active = false;
            out_status.status_text =
                L"私有 Flash 组件加载失败（" + ocx_name + L"，错误码 " + FormatHex32(err) +
                L"）：请确认放入的是 32 位 ActiveX 版 Flash.ocx";
            commit_failure();
            return false;
        }
        // OPT-07: If a path alias (short path, symlink, hardlink, etc.) resolves to an
        // already-loaded HMODULE we own, immediately release the extra loader refcount.
        if (mod == existing_mod) {
            FreeLibrary(mod);
        } else if (std::find(prior_retired.begin(), prior_retired.end(), mod) != prior_retired.end()) {
            FreeLibrary(mod);
            reused_retired = true;
        } else {
            new_mod_guard.Arm(mod);
        }
    }

    FARPROC raw_proc = GetProcAddress(mod, "DllGetClassObject");
    auto fn_get_class_object =
        reinterpret_cast<DllGetClassObjectFn>(reinterpret_cast<void*>(raw_proc));
    if (fn_get_class_object == nullptr) {
        new_mod_guard.ReleaseNow();
        mod = nullptr;
        out_status.private_ocx_active = false;
        out_status.status_text =
            L"私有 Flash 组件无效（" + ocx_name + L" 缺少 DllGetClassObject 导出）";
        commit_failure();
        return false;
    }

    if (new_mod_guard.IsArmed()) {
        prior_retired.reserve(prior_retired.size() + 1);
        new_mod_guard.MarkComInitialized();
    }

    ScopedComPtr<IClassFactory> factory;
    HRESULT hr = fn_get_class_object(
        kClsidShockwaveFlash,
        IID_IClassFactory,
        reinterpret_cast<void**>(factory.Put()));
    if (FAILED(hr) || factory.Get() == nullptr) {
        factory.Reset();
        new_mod_guard.ReleaseNow();
        mod = nullptr;
        out_status.private_ocx_active = false;
        out_status.status_text =
            L"获取 Flash 类工厂失败（" + ocx_name + L"，HRESULT " +
            FormatHex32(static_cast<DWORD>(hr)) + L"）";
        commit_failure();
        return false;
    }

    bool hkcu_reg_ok = false;
    {
        CrossProcessRegLock reg_lock;
        if (reg_lock.locked) {
            if (AcquireSharedSessionLock(session_lock_file, L"flash_hkcu.lock")) {
                const bool has_other_live_instance = HasOtherLiveFlashHkcuInstance(session_lock_file);
                if (session_lock_file != INVALID_HANDLE_VALUE &&
                    RegisterSessionHkcuFlash(ocx_path, created_keys, has_other_live_instance)) {
                    hkcu_reg_ok = true;
                } else {
                    OutputDebugStringW(L"[Clean4399] RegisterSessionHkcuFlash: failed to write one or more core HKCU Flash subkeys\n");
                    // T-M14: Roll back within the same CrossProcessRegLock critical section.
                    if (ReleaseAndCheckIfLastProcess(session_lock_file)) {
                        for (size_t i = 0; i < 4; ++i) {
                            if (created_keys[i] &&
                                HasClean4399TempMarker(HKEY_CURRENT_USER, kHkcuSessionKeys[i], kFlashRegWow64Flag)) {
                                DeleteRegTreeWow64(HKEY_CURRENT_USER, kHkcuSessionKeys[i], kFlashRegWow64Flag);
                            }
                            created_keys[i] = false;
                        }
                    } else {
                        created_keys.fill(false);
                    }
                }
            } else {
                OutputDebugStringW(L"[Clean4399] AcquireSharedSessionLock(flash_hkcu.lock) failed\n");
            }
        } else {
            OutputDebugStringW(L"[Clean4399] CrossProcessRegLock timed out during Flash HKCU registration\n");
        }
    }
    if (!hkcu_reg_ok) {
        factory.Reset();
        new_mod_guard.ReleaseNow();
        mod = nullptr;
        out_status.private_ocx_active = false;
        out_status.status_text =
            L"私有 Flash 会话 HKCU 注册失败（" + ocx_name + L"）";
        commit_failure();
        return false;
    }

    DWORD reg_cookie = 0;
    ScopedComRegistration class_reg_guard;
    hr = CoRegisterClassObject(
        kClsidShockwaveFlash,
        factory.Get(),
        CLSCTX_INPROC_SERVER,
        REGCLS_MULTIPLEUSE,
        &reg_cookie);
    if (FAILED(hr)) {
        factory.Reset();
        UnregisterSessionHkcuFlash(session_lock_file, created_keys, ocx_path);
        new_mod_guard.ReleaseNow();
        mod = nullptr;
        out_status.private_ocx_active = false;
        out_status.status_text =
            L"进程内免注册 COM 注册失败（" + ocx_name + L"，HRESULT " +
            FormatHex32(static_cast<DWORD>(hr)) + L"）";
        commit_failure();
        return false;
    }
    class_reg_guard.Arm(reg_cookie);

    // Construct PrivateFlashFactory BEFORE releasing factory so its AddRef() sees a live COM object.
    ScopedComPtr<PrivateFlashFactory> proxy_factory(
        new (std::nothrow) PrivateFlashFactory(factory.Get()));
    factory.Reset();

    DWORD proxy_reg_cookie = 0;
    bool proxy_registered = false;
    ScopedComRegistration proxy_reg_guard;
    HRESULT hr_proxy = E_OUTOFMEMORY;
    if (proxy_factory.Get() != nullptr) {
        hr_proxy = CoRegisterClassObject(
            kClsidPrivateFlash,
            static_cast<IUnknown*>(proxy_factory.Get()),
            CLSCTX_INPROC_SERVER,
            REGCLS_MULTIPLEUSE,
            &proxy_reg_cookie);
        proxy_factory.Reset();
    }
    if (SUCCEEDED(hr_proxy)) {
        proxy_registered = true;
        proxy_reg_guard.Arm(proxy_reg_cookie);
    } else {
        proxy_reg_cookie = 0;
        proxy_registered = false;
        if (created_keys[2]) {
            RollbackProxyHkcuKey(session_lock_file, created_keys[2]);
        }
    }

    // Pre-allocate all strings/buffers needed for commit BEFORE disposing existing_mod.
    out_status.private_ocx_active = true;
    out_status.status_text =
        L"私有 Flash 已隔离激活（" + ocx_name + L"，进程内免注册 COM）";
    FlashStatus committed_status = out_status;
    std::wstring committed_ocx_path = ocx_path;
    if (existing_mod != nullptr && existing_mod != mod) {
        prior_retired.reserve(prior_retired.size() + 1);
    }

    if (reused_retired) {
        auto it = std::find(prior_retired.begin(), prior_retired.end(), mod);
        if (it != prior_retired.end()) {
            prior_retired.erase(it);
        }
    }
    if (existing_mod != nullptr && existing_mod != mod) {
        if (!TryUnloadOcxModule(existing_mod)) {
            prior_retired.push_back(existing_mod);
        }
        existing_mod = nullptr;
        existing_mod_path.clear();
    }

    {
        ScopedSrwLock lock(g_lock);
        g_status = std::move(committed_status);
        g_ocx_module = mod;
        g_ocx_module_path = std::move(committed_ocx_path);
        MergeRetiredModulesLocked(prior_retired);
        g_class_reg_cookie = reg_cookie;
        g_class_registered = true;
        g_proxy_reg_cookie = proxy_reg_cookie;
        g_proxy_registered = proxy_registered;
        g_com_reg_thread_id = tid;
        g_com_reg_thread_create_time = current_thread_create_time;
        g_com_reg_has_create_time = has_current_thread_create_time;
        g_flash_hkcu_lock_file = session_lock_file;
        g_created_hkcu_keys = created_keys;
        g_active_sessions = 1;
        if (launcher_lock_guard.IsActive()) {
            ++g_flash_launcher_lock_refs;
            launcher_lock_guard.Dismiss();
        }
        proxy_reg_guard.Dismiss();
        class_reg_guard.Dismiss();
        new_mod_guard.Dismiss();
        state_restore.Dismiss();
        busy_reset.ReleaseNowLocked();
    }
    if (pending_shutdown_drainer.DrainNow()) {
        ScopedSrwSharedLock lock(g_lock);
        out_status = g_status;
        return out_status.private_ocx_active;
    }
    return true;
}

void ShutdownPrivateFlash() {
    const DWORD tid = GetCurrentThreadId();
    FILETIME current_thread_create_time = {};
    const bool has_current_thread_create_time =
        GetThreadCreationTime(GetCurrentThread(), current_thread_create_time);
    HANDLE lock_file = INVALID_HANDLE_VALUE;
    std::array<bool, 4> created_keys = { false, false, false, false };
    HMODULE ocx_mod = nullptr;
    std::wstring ocx_mod_path;
    std::vector<HMODULE> retired_mods;
    ScopedRetiredComRevoker retired_com_to_revoke;
    std::wstring shutdown_status_text = L"正在卸载私有 Flash...";
    bool had_found = false;
    bool skip_full_shutdown = false;
    bool retry_unload_idle_retired = false;
    int release_launcher_lock_count = 0;

    {
        ScopedSrwLock lock(g_lock);
        while (g_state_busy) {
            if (g_state_busy_tid == tid) {
                ++g_pending_shutdowns;
                return;
            }
            SleepConditionVariableSRW(&g_state_cv, &g_lock, INFINITE, 0);
        }

        ExtractRetiredComRegsForThreadLocked(
            tid, has_current_thread_create_time, current_thread_create_time, retired_com_to_revoke.Regs());

        // P1-2: If no active session, return immediately without overwriting diagnostic status_text.
        if (g_active_sessions <= 0) {
            if (g_flash_launcher_lock_refs > 0) {
                release_launcher_lock_count = g_flash_launcher_lock_refs;
                g_flash_launcher_lock_refs = 0;
            }
            skip_full_shutdown = true;
            retry_unload_idle_retired = HasIdlePendingFlashCleanupLocked();
        } else if (g_active_sessions > 1) {
            --g_active_sessions;
            // L-03: Only release one lock ref when held refs exceed remaining active sessions,
            // preventing premature unlock after an earlier transient lock-acquire failure.
            if (g_flash_launcher_lock_refs > g_active_sessions) {
                --g_flash_launcher_lock_refs;
                release_launcher_lock_count = 1;
            }
            skip_full_shutdown = true;
        } else {
            if (g_class_registered || g_proxy_registered) {
                retired_com_to_revoke.Regs().reserve(retired_com_to_revoke.Regs().size() + 1);
                g_retired_com_regs.reserve(g_retired_com_regs.size() + 1);
            }

            // Strictly noexcept window from g_state_busy = true until RAII guards are constructed.
            --g_active_sessions;
            if (g_flash_launcher_lock_refs > 0) {
                release_launcher_lock_count = g_flash_launcher_lock_refs;
                g_flash_launcher_lock_refs = 0;
            }
            g_state_busy = true;
            g_state_busy_tid = tid;

            RetireActiveComRegsLocked(
                tid, has_current_thread_create_time, current_thread_create_time, retired_com_to_revoke.Regs());
            lock_file = g_flash_hkcu_lock_file;
            g_flash_hkcu_lock_file = INVALID_HANDLE_VALUE;
            created_keys = g_created_hkcu_keys;
            g_created_hkcu_keys.fill(false);
            ocx_mod = g_ocx_module;
            g_ocx_module = nullptr;
            ocx_mod_path = std::move(g_ocx_module_path);
            g_ocx_module_path.clear();
            retired_mods.swap(g_retired_modules);
            had_found = g_status.private_ocx_found;
            g_status.private_ocx_active = false;
            g_status.status_text = std::move(shutdown_status_text);
        }
    }

    // L-08: Release this session's .launcher.lock reference symmetrically across all
    // exit paths (including early-return branches and exceptions).
    ScopedLauncherSessionLockGuard launcher_lock_releaser(release_launcher_lock_count);

    if (skip_full_shutdown) {
        const bool revoked_retired_com = retired_com_to_revoke.RevokeNow();
        if (revoked_retired_com) {
            CoFreeUnusedLibraries();
        }
        if (revoked_retired_com || retry_unload_idle_retired) {
            RetryPendingFlashCleanupOutsideLock(tid, revoked_retired_com);
        }
        return;
    }

    ScopedPendingShutdownDrainer pending_shutdown_drainer;
    ScopedBusyReset busy_reset(g_lock, g_state_cv, g_state_busy, g_state_busy_tid);
    ScopedFlashStateRestore state_restore(
        ocx_mod, ocx_mod_path, lock_file, created_keys, retired_mods);

    // Perform all COM, registry, and DLL teardown OUTSIDE g_lock.
    RestoreFlashTimeScale();

    const bool revoked_com = retired_com_to_revoke.RevokeNow();

    UnregisterSessionHkcuFlash(lock_file, created_keys, ocx_mod_path);

    if (revoked_com || ocx_mod != nullptr || !retired_mods.empty()) {
        CoFreeUnusedLibraries();
    }
    if (ocx_mod != nullptr && TryUnloadOcxModule(ocx_mod)) {
        ocx_mod = nullptr;
        ocx_mod_path.clear();
    }
    TryUnloadModules(retired_mods);

    std::wstring final_status_text = had_found ? L"私有 Flash 已安全卸载" : L"";
    {
        ScopedSrwLock lock(g_lock);
        g_status.status_text = std::move(final_status_text);
        if (ocx_mod != nullptr) {
            g_ocx_module = ocx_mod;
            g_ocx_module_path = std::move(ocx_mod_path);
        }
        if (lock_file != INVALID_HANDLE_VALUE) {
            g_flash_hkcu_lock_file = lock_file;
            g_created_hkcu_keys = created_keys;
        }
        MergeRetiredModulesLocked(retired_mods);
        state_restore.Dismiss();
        busy_reset.ReleaseNowLocked();
    }
}

FlashStatus GetPrivateFlashStatus() {
    {
        ScopedSrwSharedLock lock(g_lock);
        if (g_status.private_ocx_active || !g_status.status_text.empty()) {
            return g_status;
        }
    }
    FlashStatus probe;
    std::wstring ocx_path = FindPrivateFlashOcx();
    if (!ocx_path.empty()) {
        probe.private_ocx_found = true;
        probe.ocx_path = ocx_path;
        probe.status_text = L"私有隔离 Flash 已就绪（免安装，进游戏按需加载）";
    } else {
        probe.status_text = L"未检测到私有 Flash.ocx，请放入 data\\flash\\ 目录";
    }
    return probe;
}

bool AcquirePrivateFlashModule(HMODULE* out_mod) {
    if (!out_mod) {
        return false;
    }
    *out_mod = nullptr;
    ScopedSrwSharedLock lock(g_lock);
    if (!g_status.private_ocx_active || g_ocx_module == nullptr) {
        return false;
    }
    HMODULE pinned = nullptr;
    if (!GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS,
                            reinterpret_cast<LPCWSTR>(g_ocx_module),
                            &pinned) ||
        pinned == nullptr) {
        return false;
    }
    *out_mod = pinned;
    return true;
}

bool OpenPrivateFlashFolder(std::wstring* out_error, bool* out_is_cold_session) {
    if (out_error) {
        out_error->clear();
    }
    if (out_is_cold_session) {
        *out_is_cold_session = false;
    }

    const std::wstring data_dir = GetPrivateDataDir();
    const std::wstring flash_dir = GetPrivateFlashDir();

    CreateDirectoryW(data_dir.c_str(), nullptr);
    CreateDirectoryW(flash_dir.c_str(), nullptr);

    const DWORD attrs = GetFileAttributesW(flash_dir.c_str());
    if (attrs == INVALID_FILE_ATTRIBUTES || (attrs & FILE_ATTRIBUTE_DIRECTORY) == 0) {
        if (out_error) {
            *out_error = L"未能创建或访问私有 Flash 目录（可能是当前目录无写入权限）：\n\n" + flash_dir;
        }
        return false;
    }

    bool opened = false;
    {
        struct ScopedComApartmentGuard {
            bool should_uninit = false;
            ScopedComApartmentGuard() noexcept {
                const HRESULT hr = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
                should_uninit = (hr == S_OK || hr == S_FALSE);
            }
            ~ScopedComApartmentGuard() noexcept {
                if (should_uninit) {
                    CoUninitialize();
                }
            }
            ScopedComApartmentGuard(const ScopedComApartmentGuard&) = delete;
            ScopedComApartmentGuard& operator=(const ScopedComApartmentGuard&) = delete;
        } com_guard;

        SHELLEXECUTEINFOW sei = {};
        sei.cbSize = sizeof(sei);
        sei.fMask = SEE_MASK_NOASYNC | SEE_MASK_FLAG_NO_UI;
        sei.lpVerb = L"open";
        sei.lpFile = flash_dir.c_str();
        sei.nShow = SW_SHOWNORMAL;
        if (ShellExecuteExW(&sei)) {
            opened = true;
        }
    }

    // Fallback: launch explorer.exe directly, breaking away from SafeLaunchGuard Job if permitted.
    if (!opened) {
        wchar_t win_dir[MAX_PATH] = {};
        UINT win_len = GetSystemWindowsDirectoryW(win_dir, MAX_PATH);
        if (win_len == 0) {
            win_len = GetWindowsDirectoryW(win_dir, MAX_PATH);
        }
        if (win_len > 0 && win_len < MAX_PATH) {
            std::wstring explorer_exe(win_dir, win_len);
            if (!explorer_exe.empty() && explorer_exe.back() != L'\\') {
                explorer_exe.push_back(L'\\');
            }
            explorer_exe += L"explorer.exe";
            std::wstring cmd = L"\"" + explorer_exe + L"\" \"" + flash_dir + L"\"";
            auto try_spawn = [&](DWORD flags, DWORD* out_err) -> bool {
                if (out_err) {
                    *out_err = ERROR_SUCCESS;
                }
                std::vector<wchar_t> cmd_buf(cmd.begin(), cmd.end());
                cmd_buf.push_back(L'\0');
                STARTUPINFOW si = {};
                si.cb = sizeof(si);
                PROCESS_INFORMATION pi = {};
                if (CreateProcessW(explorer_exe.c_str(), cmd_buf.data(), nullptr, nullptr,
                                   FALSE, flags, nullptr, nullptr, &si, &pi)) {
                    CloseHandle(pi.hThread);
                    CloseHandle(pi.hProcess);
                    return true;
                }
                const DWORD last_err = GetLastError();
                if (out_err) {
                    *out_err = last_err;
                }
                return false;
            };
            DWORD spawn_err = ERROR_SUCCESS;
            if (try_spawn(CREATE_BREAKAWAY_FROM_JOB, &spawn_err)) {
                opened = true;
            } else if (spawn_err == ERROR_ACCESS_DENIED && try_spawn(0, nullptr)) {
                opened = true;
            }
        }
    }

    if (opened) {
        // M-04 + M-05: Detect cold-storage session strictly via CLEAN4399_COLD_STORAGE=="1"
        // (with path fallback) and report to caller instead of popping MessageBoxW here.
        const bool is_cold_session =
            IsColdStorageEnvEnabled() ||
            !ExtractColdSessionRootDir(flash_dir).empty();
        if (out_is_cold_session && is_cold_session) {
            *out_is_cold_session = true;
        }
        return true;
    }

    if (out_error) {
        *out_error = L"未能自动打开私有 Flash 目录，请手动前往以下路径放置 Flash32_*.ocx：\n\n" + flash_dir;
    }
    return false;
}

bool InitSessionIeFeatures() {
    const DWORD tid = GetCurrentThreadId();
    HANDLE lock_file = INVALID_HANDLE_VALUE;
    bool reuse_ie_features = false;
    bool reuse_acquired_launcher_lock = false;

    {
        ScopedSrwLock lock(g_ie_lock);
        while (g_ie_busy) {
            if (g_ie_busy_tid == tid) {
                return false;
            }
            SleepConditionVariableSRW(&g_ie_cv, &g_ie_lock, INFINITE, 0);
        }
        if (g_ie_features_refcount > 0) {
            ++g_ie_features_refcount;
            if (TryAddRefLauncherSessionLock()) {
                ++g_ie_launcher_lock_refs;
                reuse_acquired_launcher_lock = true;
            }
            reuse_ie_features = true;
        } else {
            g_ie_busy = true;
            g_ie_busy_tid = tid;
            lock_file = g_ie_features_lock_file;
            g_ie_features_lock_file = INVALID_HANDLE_VALUE;
        }
    }

    if (reuse_ie_features) {
        if (!reuse_acquired_launcher_lock && EnsureLauncherSessionLock()) {
            bool keep_launcher_lock = false;
            {
                ScopedSrwLock lock(g_ie_lock);
                if (g_ie_features_refcount > 0) {
                    ++g_ie_launcher_lock_refs;
                    keep_launcher_lock = true;
                }
            }
            if (!keep_launcher_lock) {
                ReleaseLauncherSessionLock();
            }
        }
        return true;
    }

    ScopedBusyReset busy_reset(g_ie_lock, g_ie_cv, g_ie_busy, g_ie_busy_tid);
    ScopedIeLockFileRestore lock_file_restore(lock_file);
    ScopedLauncherSessionLockGuard launcher_lock_guard;
    launcher_lock_guard.Acquire();

    // 1. In-process zero-registry IE optimizations: disable navigation clicks & raise connection pool.
    HMODULE urlmon = LoadSystemDll(L"urlmon.dll");
    if (urlmon) {
        using CoInternetSetFeatureEnabledFn = HRESULT(WINAPI*)(DWORD, DWORD, BOOL);
        auto fn = reinterpret_cast<CoInternetSetFeatureEnabledFn>(
            reinterpret_cast<void*>(GetProcAddress(urlmon, "CoInternetSetFeatureEnabled")));
        if (fn) {
            constexpr DWORD kFeatureDisableNavSounds = 21; // FEATURE_DISABLE_NAVIGATION_SOUNDS
            constexpr DWORD kSetFeatureOnProcess = 0x00000002;
            fn(kFeatureDisableNavSounds, kSetFeatureOnProcess, TRUE);
        }
        FreeLibrary(urlmon);
    }

    DWORD max_conns = 8;
    InternetSetOptionW(nullptr, INTERNET_OPTION_MAX_CONNS_PER_SERVER, &max_conns, sizeof(max_conns));
    InternetSetOptionW(nullptr, INTERNET_OPTION_MAX_CONNS_PER_1_0_SERVER, &max_conns, sizeof(max_conns));

    // 2. Session-scoped HKCU IE11 emulation (11000 respects <!DOCTYPE>) and
    //    FEATURE_GPU_RENDERING=1 (restores IE D2D hardware composition pipeline for
    //    wmode="direct" and smooth OLECMDID_OPTICAL_ZOOM across games).
    bool ie_features_initialized = false;
    {
        CrossProcessRegLock reg_lock;
        if (reg_lock.locked) {
            const std::wstring exe_name = GetCurrentExeFileName();
            const std::wstring ie_lock_name = BuildIeFeaturesLockFileName(exe_name);
            if (AcquireSharedSessionLock(lock_file, ie_lock_name.c_str())) {
                const bool emu_ok = WriteSessionIeFeatureValue(kIeEmulationKey, exe_name, 11000);
                const bool gpu_ok = WriteSessionIeFeatureValue(kIeGpuKey, exe_name, 1);
                if (emu_ok && gpu_ok) {
                    ie_features_initialized = true;
                } else {
                    const std::wstring msg =
                        L"[Clean4399] InitSessionIeFeatures: failed to write core IE feature values (emulation=" +
                        std::wstring(emu_ok ? L"ok" : L"fail") + L", gpu=" +
                        std::wstring(gpu_ok ? L"ok" : L"fail") + L")\n";
                    OutputDebugStringW(msg.c_str());
                    const std::wstring marker_name = exe_name + L".Clean4399Temp";
                    if (ReleaseAndCheckIfLastProcess(lock_file)) {
                        if (emu_ok) {
                            CleanupSessionIeFeatureValue(kIeEmulationKey, exe_name.c_str(), marker_name.c_str());
                        }
                        if (gpu_ok) {
                            CleanupSessionIeFeatureValue(kIeGpuKey, exe_name.c_str(), marker_name.c_str());
                        }
                    }
                }
            }
        }
    }

    {
        ScopedSrwLock lock(g_ie_lock);
        g_ie_features_lock_file = lock_file;
        if (ie_features_initialized) {
            g_ie_features_refcount = 1;
            if (launcher_lock_guard.IsActive()) {
                ++g_ie_launcher_lock_refs;
                launcher_lock_guard.Dismiss();
            }
        }
        lock_file_restore.Dismiss();
        busy_reset.ReleaseNowLocked();
    }
    return ie_features_initialized;
}

void ShutdownSessionIeFeatures() {
    const DWORD tid = GetCurrentThreadId();
    HANDLE lock_file = INVALID_HANDLE_VALUE;
    bool early_return = false;
    int release_launcher_lock_count = 0;

    {
        ScopedSrwLock lock(g_ie_lock);
        while (g_ie_busy) {
            if (g_ie_busy_tid == tid) {
                return;
            }
            SleepConditionVariableSRW(&g_ie_cv, &g_ie_lock, INFINITE, 0);
        }
        if (g_ie_features_refcount <= 0) {
            if (g_ie_launcher_lock_refs > 0) {
                release_launcher_lock_count = g_ie_launcher_lock_refs;
                g_ie_launcher_lock_refs = 0;
            }
            if (g_ie_features_refcount < 0 || g_ie_features_lock_file == INVALID_HANDLE_VALUE) {
                early_return = true;
            }
            // Opt #10: Allow idle retry cleanup when a prior CrossProcessRegLock timeout
            // left g_ie_features_lock_file pending at g_ie_features_refcount == 0.
        } else {
            --g_ie_features_refcount;
            if (g_ie_features_refcount > 0) {
                // L-03: Only release one lock ref when held refs exceed remaining active sessions,
                // preventing premature unlock after an earlier transient lock-acquire failure.
                if (g_ie_launcher_lock_refs > g_ie_features_refcount) {
                    --g_ie_launcher_lock_refs;
                    release_launcher_lock_count = 1;
                }
                early_return = true;
            } else if (g_ie_launcher_lock_refs > 0) {
                release_launcher_lock_count = g_ie_launcher_lock_refs;
                g_ie_launcher_lock_refs = 0;
            }
        }
        if (!early_return) {
            g_ie_busy = true;
            g_ie_busy_tid = tid;
            lock_file = g_ie_features_lock_file;
            g_ie_features_lock_file = INVALID_HANDLE_VALUE;
        }
    }

    // L-08: Symmetrically release .launcher.lock reference on every exit path,
    // including early-return branches.
    ScopedLauncherSessionLockGuard launcher_lock_releaser(release_launcher_lock_count);
    if (early_return) {
        return;
    }

    ScopedBusyReset busy_reset(g_ie_lock, g_ie_cv, g_ie_busy, g_ie_busy_tid);
    ScopedIeLockFileRestore lock_file_restore(lock_file);

    launcher_lock_releaser.ReleaseNow();

    if (lock_file != INVALID_HANDLE_VALUE) {
        // Pre-fetch exe_name and marker_name BEFORE releasing the shared lock so post-unlock
        // HKCU cleanup performs zero heap allocations and cannot throw.
        const std::wstring exe_name = GetCurrentExeFileName();
        const std::wstring marker_name = exe_name + L".Clean4399Temp";
        CrossProcessRegLock reg_lock;
        if (reg_lock.locked) {
            if (ReleaseAndCheckIfLastProcess(lock_file)) {
                CleanupSessionIeFeatureValue(kIeEmulationKey, exe_name.c_str(), marker_name.c_str());
                // Symmetrically clean up Clean4399Temp-marked FEATURE_GPU_RENDERING entry for zero HKCU residue.
                CleanupSessionIeFeatureValue(kIeGpuKey, exe_name.c_str(), marker_name.c_str());
            }
        }
        // If !reg_lock.locked, lock_file remains intact and is restored below without deleting HKCU keys.
    }

    {
        ScopedSrwLock lock(g_ie_lock);
        if (lock_file != INVALID_HANDLE_VALUE) {
            g_ie_features_lock_file = lock_file;
        }
        lock_file_restore.Dismiss();
        busy_reset.ReleaseNowLocked();
    }
}

} // namespace clean4399
