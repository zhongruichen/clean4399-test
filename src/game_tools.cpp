#include "game_tools.h"
#include "config.h"
#include "url_4399_common.h"

#include <wininet.h>
#include <objbase.h>
#include <shellapi.h>
#include <shlobj.h>
#include <shlwapi.h>
#include <mmdeviceapi.h>
#include <audiopolicy.h>

#include <algorithm>
#include <atomic>
#include <cstdint>
#include <cstring>
#include <cwchar>
#include <limits>
#include <string>
#include <string_view>
#include <vector>

#ifndef PW_CLIENTONLY
#define PW_CLIENTONLY 0x00000001
#endif

#ifndef PW_RENDERFULLCONTENT
#define PW_RENDERFULLCONTENT 0x00000002
#endif

namespace clean4399 {

namespace {

// Standard WASAPI CLSID/IIDs defined locally to avoid MinGW link issues.
constexpr CLSID kClsidMMDeviceEnumerator = {
    0xBCDE0395, 0xE52F, 0x467C, { 0x8E, 0x3D, 0xC4, 0x57, 0x92, 0x91, 0x69, 0x2E }
};
constexpr IID kIidIMMDeviceEnumerator = {
    0xA95664D2, 0x9614, 0x4F35, { 0xA7, 0x46, 0xDE, 0x8D, 0xB6, 0x36, 0x17, 0xE6 }
};
constexpr IID kIidIAudioSessionManager = {
    0xBFA971F1, 0x4D5E, 0x40BB, { 0x93, 0x5E, 0x96, 0x70, 0x39, 0xBF, 0xBE, 0xE4 }
};
constexpr IID kIidIAudioSessionManager2 = {
    0x77AA99A0, 0x1BD6, 0x484F, { 0x8B, 0xC7, 0x2C, 0x65, 0x4C, 0x9A, 0x9B, 0x6F }
};
constexpr IID kIidIAudioSessionControl2 = {
    0xBFB7FF88, 0x7239, 0x4FC9, { 0x8F, 0xA2, 0x07, 0xC9, 0x50, 0xBE, 0x9C, 0x6D }
};
constexpr IID kIidISimpleAudioVolume = {
    0x87CE5498, 0x68D6, 0x44E5, { 0x92, 0x15, 0x6D, 0xA4, 0x7E, 0xF8, 0x83, 0xD8 }
};

constexpr size_t kMaxFileNameStemLen = 80;

class ScopedSrwLockExclusive {
public:
    explicit ScopedSrwLockExclusive(SRWLOCK& lock) noexcept : lock_(lock) {
        AcquireSRWLockExclusive(&lock_);
    }
    ~ScopedSrwLockExclusive() noexcept {
        ReleaseSRWLockExclusive(&lock_);
    }

    ScopedSrwLockExclusive(const ScopedSrwLockExclusive&) = delete;
    ScopedSrwLockExclusive& operator=(const ScopedSrwLockExclusive&) = delete;

private:
    SRWLOCK& lock_;
};

class ScopedSrwLockShared {
public:
    explicit ScopedSrwLockShared(SRWLOCK& lock) noexcept : lock_(lock) {
        AcquireSRWLockShared(&lock_);
    }
    ~ScopedSrwLockShared() noexcept {
        ReleaseSRWLockShared(&lock_);
    }

    ScopedSrwLockShared(const ScopedSrwLockShared&) = delete;
    ScopedSrwLockShared& operator=(const ScopedSrwLockShared&) = delete;

private:
    SRWLOCK& lock_;
};

template <typename T>
class ComPtr {
public:
    ComPtr() = default;
    ~ComPtr() { Reset(); }

    void Reset() {
        if (ptr_) {
            ptr_->Release();
            ptr_ = nullptr;
        }
    }

    T* Get() const { return ptr_; }
    T** Put() {
        Reset();
        return &ptr_;
    }
    T* operator->() const { return ptr_; }
    explicit operator bool() const { return ptr_ != nullptr; }

    ComPtr(ComPtr&& other) noexcept : ptr_(other.ptr_) {
        other.ptr_ = nullptr;
    }
    ComPtr& operator=(ComPtr&& other) noexcept {
        if (this != &other) {
            Reset();
            ptr_ = other.ptr_;
            other.ptr_ = nullptr;
        }
        return *this;
    }

    ComPtr(const ComPtr&) = delete;
    ComPtr& operator=(const ComPtr&) = delete;

private:
    T* ptr_ = nullptr;
};

template <typename T>
class CoTaskMemGuard {
public:
    CoTaskMemGuard() = default;
    explicit CoTaskMemGuard(T* ptr) : ptr_(ptr) {}
    ~CoTaskMemGuard() { Reset(); }

    void Reset() {
        if (ptr_) {
            CoTaskMemFree(ptr_);
            ptr_ = nullptr;
        }
    }

    T* Get() const { return ptr_; }
    T** Put() {
        Reset();
        return &ptr_;
    }
    explicit operator bool() const { return ptr_ != nullptr; }

    CoTaskMemGuard(const CoTaskMemGuard&) = delete;
    CoTaskMemGuard& operator=(const CoTaskMemGuard&) = delete;

private:
    T* ptr_ = nullptr;
};

class ScopedAtomicFlagGuard {
public:
    explicit ScopedAtomicFlagGuard(std::atomic<bool>& flag)
        : flag_(flag), acquired_(!flag.exchange(true, std::memory_order_acquire)) {}
    ~ScopedAtomicFlagGuard() {
        if (acquired_) {
            flag_.store(false, std::memory_order_release);
        }
    }

    bool Acquired() const { return acquired_; }

    ScopedAtomicFlagGuard(const ScopedAtomicFlagGuard&) = delete;
    ScopedAtomicFlagGuard& operator=(const ScopedAtomicFlagGuard&) = delete;

private:
    std::atomic<bool>& flag_;
    bool acquired_;
};

class UrlCacheEnumGuard {
public:
    explicit UrlCacheEnumGuard(HANDLE h = nullptr) : handle_(h) {}
    ~UrlCacheEnumGuard() { Close(); }

    void Close() {
        if (handle_) {
            FindCloseUrlCache(handle_);
            handle_ = nullptr;
        }
    }

    HANDLE Get() const { return handle_; }

    UrlCacheEnumGuard(const UrlCacheEnumGuard&) = delete;
    UrlCacheEnumGuard& operator=(const UrlCacheEnumGuard&) = delete;

private:
    HANDLE handle_;
};

SRWLOCK g_mute_lock = SRWLOCK_INIT;
bool g_process_muted = false;
bool g_process_mute_synced = false;
bool g_has_mute_probe_failed = false;
ULONGLONG g_last_mute_probe_fail_tick = 0;
constexpr ULONGLONG kMuteProbeRetryCooldownMs = 3000ULL;
std::atomic<bool> g_mute_toggle_in_progress{false};

std::wstring GetEnvVarWide(const wchar_t* name);

std::wstring GetDesktopDirectory() {
    wchar_t path_buf[MAX_PATH] = {};
    if (SUCCEEDED(SHGetFolderPathW(nullptr, CSIDL_DESKTOPDIRECTORY, nullptr, SHGFP_TYPE_CURRENT, path_buf)) &&
        path_buf[0] != L'\0') {
        return std::wstring(path_buf);
    }

    std::wstring result = GetEnvVarWide(L"USERPROFILE");
    if (!result.empty()) {
        if (result.back() != L'\\' && result.back() != L'/') {
            result.push_back(L'\\');
        }
        result += L"Desktop";
        return result;
    }

    return std::wstring();
}

bool IsReservedWindowsDeviceName(const std::wstring& upper_stem) {
    if (upper_stem == L"CON" || upper_stem == L"PRN" || upper_stem == L"AUX" || upper_stem == L"NUL") {
        return true;
    }
    if (upper_stem.size() == 4) {
        const wchar_t last = upper_stem[3];
        if (last >= L'1' && last <= L'9') {
            if (upper_stem.compare(0, 3, L"COM") == 0 || upper_stem.compare(0, 3, L"LPT") == 0) {
                return true;
            }
        }
    }
    return false;
}

std::wstring SanitizeFileName(const std::wstring& raw, const std::wstring& fallback) {
    std::wstring clean;
    clean.reserve(std::min(raw.size(), kMaxFileNameStemLen));
    for (wchar_t ch : raw) {
        if (ch < 0x20 || ch == 0x7F || ch == L'\\' || ch == L'/' || ch == L':' || ch == L'*' ||
            ch == L'?' || ch == L'"' || ch == L'<' || ch == L'>' || ch == L'|') {
            clean.push_back(L'_');
        } else {
            clean.push_back(ch);
        }
    }

    while (!clean.empty() && (clean.front() == L' ' || clean.front() == L'.')) {
        clean.erase(clean.begin());
    }
    while (!clean.empty() && (clean.back() == L' ' || clean.back() == L'.')) {
        clean.pop_back();
    }

    if (clean.size() > kMaxFileNameStemLen) {
        clean.resize(kMaxFileNameStemLen);
        // Avoid splitting a UTF-16 surrogate pair at the truncation boundary.
        if (!clean.empty() && clean.back() >= 0xD800 && clean.back() <= 0xDBFF) {
            clean.pop_back();
        }
        while (!clean.empty() && (clean.back() == L' ' || clean.back() == L'.')) {
            clean.pop_back();
        }
    }

    if (clean.empty()) {
        return fallback;
    }

    const size_t dot_pos = clean.find(L'.');
    std::wstring stem = (dot_pos == std::wstring::npos) ? clean : clean.substr(0, dot_pos);
    while (!stem.empty() && stem.back() == L' ') {
        stem.pop_back();
    }
    std::wstring upper_stem;
    upper_stem.reserve(stem.size());
    for (wchar_t ch : stem) {
        if (ch >= L'a' && ch <= L'z') {
            ch = static_cast<wchar_t>(ch - (L'a' - L'A'));
        }
        upper_stem.push_back(ch);
    }
    if (IsReservedWindowsDeviceName(upper_stem)) {
        clean.insert(clean.begin(), L'_');
    }

    return clean;
}

bool IsDib24AllBlack(const BYTE* bits, int width, int height, DWORD row_stride) {
    if (!bits || width <= 0 || height <= 0) {
        return true;
    }
    const size_t pixel_bytes = static_cast<size_t>(width) * 3u;
    const size_t chunk_bytes = pixel_bytes & ~static_cast<size_t>(sizeof(uint64_t) - 1);
    for (int y = 0; y < height; ++y) {
        const BYTE* p = bits + static_cast<size_t>(y) * row_stride;
        size_t x = 0;
        for (; x < chunk_bytes; x += sizeof(uint64_t)) {
            uint64_t chunk = 0;
            std::memcpy(&chunk, p + x, sizeof(chunk));
            if (chunk != 0) {
                return false;
            }
        }
        for (; x < pixel_bytes; ++x) {
            if (p[x] != 0) {
                return false;
            }
        }
    }
    return true;
}

bool WriteAllBytes(HANDLE file_handle, const void* data, DWORD size) {
    const BYTE* ptr = static_cast<const BYTE*>(data);
    DWORD remaining = size;
    while (remaining > 0) {
        DWORD written = 0;
        if (!WriteFile(file_handle, ptr, remaining, &written, nullptr) || written == 0) {
            return false;
        }
        ptr += written;
        remaining -= written;
    }
    return true;
}

class ComInitGuard {
public:
    ComInitGuard() : initialized_(false), ok_(false) {
        HRESULT hr = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
        if (hr == S_OK || hr == S_FALSE) {
            initialized_ = true;
            ok_ = true;
        } else if (hr == RPC_E_CHANGED_MODE) {
            initialized_ = false;
            ok_ = true;
        }
    }

    ~ComInitGuard() {
        if (initialized_) {
            CoUninitialize();
        }
    }

    bool Ok() const { return ok_; }

    ComInitGuard(const ComInitGuard&) = delete;
    ComInitGuard& operator=(const ComInitGuard&) = delete;

private:
    bool initialized_;
    bool ok_;
};

template <typename Fn>
void ForEachLiveProcessAudioSession(IMMDevice* device, DWORD target_pid, Fn&& fn) {
    if (!device) {
        return;
    }

    ComPtr<IAudioSessionManager2> session_mgr;
    HRESULT hr = device->Activate(
        kIidIAudioSessionManager2,
        CLSCTX_ALL,
        nullptr,
        reinterpret_cast<void**>(session_mgr.Put()));
    if (FAILED(hr) || !session_mgr) {
        return;
    }

    ComPtr<IAudioSessionEnumerator> session_enum;
    hr = session_mgr->GetSessionEnumerator(session_enum.Put());
    if (FAILED(hr) || !session_enum) {
        return;
    }

    int session_count = 0;
    hr = session_enum->GetCount(&session_count);
    if (FAILED(hr) || session_count <= 0) {
        return;
    }

    for (int i = 0; i < session_count; ++i) {
        ComPtr<IAudioSessionControl> control;
        if (FAILED(session_enum->GetSession(i, control.Put())) || !control) {
            continue;
        }

        ComPtr<IAudioSessionControl2> control2;
        if (FAILED(control->QueryInterface(kIidIAudioSessionControl2, reinterpret_cast<void**>(control2.Put()))) ||
            !control2) {
            continue;
        }

        DWORD session_pid = 0;
        if (FAILED(control2->GetProcessId(&session_pid)) || session_pid != target_pid) {
            continue;
        }

        AudioSessionState session_state = AudioSessionStateInactive;
        if (SUCCEEDED(control->GetState(&session_state)) &&
            session_state == AudioSessionStateExpired) {
            continue;
        }

        ComPtr<ISimpleAudioVolume> simple_vol;
        const HRESULT qi_hr = control->QueryInterface(
            kIidISimpleAudioVolume, reinterpret_cast<void**>(simple_vol.Put()));
        fn(SUCCEEDED(qi_hr) ? simple_vol.Get() : nullptr);
    }
}

void ProbeDeviceSessionsMuteState(IMMDevice* device, DWORD current_pid,
                                  int& queried_sessions, int& muted_sessions) {
    ForEachLiveProcessAudioSession(device, current_pid, [&](ISimpleAudioVolume* simple_vol) {
        if (!simple_vol) {
            return;
        }
        BOOL is_muted = FALSE;
        if (SUCCEEDED(simple_vol->GetMute(&is_muted))) {
            ++queried_sessions;
            if (is_muted != FALSE) {
                ++muted_sessions;
            }
        }
    });
}

std::vector<ComPtr<IMMDevice>> CollectUniqueDefaultRenderDevices(IMMDeviceEnumerator* enumerator) {
    std::vector<ComPtr<IMMDevice>> devices;
    if (!enumerator) {
        return devices;
    }

    const ERole roles[] = { eConsole, eMultimedia };
    std::vector<std::wstring> seen_ids;
    devices.reserve(2);
    seen_ids.reserve(2);

    for (ERole role : roles) {
        ComPtr<IMMDevice> device;
        if (FAILED(enumerator->GetDefaultAudioEndpoint(eRender, role, device.Put())) || !device) {
            continue;
        }

        CoTaskMemGuard<WCHAR> raw_id;
        if (SUCCEEDED(device->GetId(raw_id.Put())) && raw_id) {
            std::wstring cur_id(raw_id.Get());
            if (std::find(seen_ids.begin(), seen_ids.end(), cur_id) != seen_ids.end()) {
                continue;
            }
            seen_ids.push_back(std::move(cur_id));
        }

        devices.push_back(std::move(device));
    }

    return devices;
}

template <typename Fn>
void ForEachActiveRenderDevice(IMMDeviceEnumerator* enumerator, Fn&& fn) {
    if (!enumerator) {
        return;
    }

    ComPtr<IMMDeviceCollection> collection;
    HRESULT hr = enumerator->EnumAudioEndpoints(eRender, DEVICE_STATE_ACTIVE, collection.Put());
    if (SUCCEEDED(hr) && collection) {
        UINT device_count = 0;
        if (SUCCEEDED(collection->GetCount(&device_count))) {
            for (UINT i = 0; i < device_count; ++i) {
                ComPtr<IMMDevice> device;
                if (SUCCEEDED(collection->Item(i, device.Put())) && device) {
                    fn(device.Get());
                }
            }
            return;
        }
    }

    // Fallback to deduplicated default console + multimedia endpoints if full enumeration failed.
    const auto default_devices = CollectUniqueDefaultRenderDevices(enumerator);
    for (const auto& device : default_devices) {
        fn(device.Get());
    }
}

template <typename Fn>
void ForEachDefaultEndpointSimpleVolume(IMMDeviceEnumerator* enumerator, Fn&& fn) {
    if (!enumerator) {
        return;
    }

    const auto default_devices = CollectUniqueDefaultRenderDevices(enumerator);
    for (const auto& default_device : default_devices) {
        ComPtr<IAudioSessionManager> session_mgr;
        HRESULT hr = default_device->Activate(
            kIidIAudioSessionManager,
            CLSCTX_ALL,
            nullptr,
            reinterpret_cast<void**>(session_mgr.Put()));
        if (FAILED(hr) || !session_mgr) {
            continue;
        }

        ComPtr<ISimpleAudioVolume> simple_vol;
        hr = session_mgr->GetSimpleAudioVolume(nullptr, 0, simple_vol.Put());
        if (FAILED(hr) || !simple_vol) {
            continue;
        }

        fn(simple_vol.Get());
    }
}

bool ProbeDefaultEndpointProcessMute(IMMDeviceEnumerator* enumerator, bool& out_muted) {
    if (!enumerator) {
        return false;
    }

    int queried_endpoints = 0;
    int muted_endpoints = 0;
    ForEachDefaultEndpointSimpleVolume(enumerator, [&](ISimpleAudioVolume* simple_vol) {
        BOOL is_muted = FALSE;
        if (SUCCEEDED(simple_vol->GetMute(&is_muted))) {
            ++queried_endpoints;
            if (is_muted != FALSE) {
                ++muted_endpoints;
            }
        }
    });

    if (queried_endpoints == 0) {
        return false;
    }

    out_muted = (muted_endpoints > 0);
    return true;
}

bool ProbeProcessAudioMuteStateWithEnumerator(IMMDeviceEnumerator* enumerator,
                                              DWORD current_pid,
                                              bool allow_default_session_probe,
                                              bool& out_muted) {
    if (!enumerator) {
        return false;
    }

    int queried_sessions = 0;
    int muted_sessions = 0;
    ForEachActiveRenderDevice(enumerator, [&](IMMDevice* device) {
        ProbeDeviceSessionsMuteState(device, current_pid, queried_sessions, muted_sessions);
    });

    if (queried_sessions > 0) {
        out_muted = (muted_sessions > 0);
        return true;
    }

    if (allow_default_session_probe) {
        return ProbeDefaultEndpointProcessMute(enumerator, out_muted);
    }

    return false;
}

bool ProbeProcessAudioMuteStateWasapi(bool& out_muted) {
    ComInitGuard com_guard;
    if (!com_guard.Ok()) {
        return false;
    }

    ComPtr<IMMDeviceEnumerator> enumerator;
    HRESULT hr = CoCreateInstance(
        kClsidMMDeviceEnumerator,
        nullptr,
        CLSCTX_ALL,
        kIidIMMDeviceEnumerator,
        reinterpret_cast<void**>(enumerator.Put()));
    if (FAILED(hr) || !enumerator) {
        return false;
    }

    return ProbeProcessAudioMuteStateWithEnumerator(
        enumerator.Get(), GetCurrentProcessId(), true, out_muted);
}

bool PreMuteDefaultRenderEndpoints(IMMDeviceEnumerator* enumerator, bool mute) {
    if (!enumerator) {
        return false;
    }

    bool any_succeeded = false;
    ForEachDefaultEndpointSimpleVolume(enumerator, [&](ISimpleAudioVolume* simple_vol) {
        if (SUCCEEDED(simple_vol->SetMute(mute ? TRUE : FALSE, nullptr))) {
            any_succeeded = true;
        }
    });

    return any_succeeded;
}

void ApplyMuteToDeviceSessions(IMMDevice* device, DWORD current_pid, bool mute,
                               int& matched_sessions, int& succeeded_sessions, bool& any_failed) {
    ForEachLiveProcessAudioSession(device, current_pid, [&](ISimpleAudioVolume* simple_vol) {
        ++matched_sessions;
        if (simple_vol && SUCCEEDED(simple_vol->SetMute(mute ? TRUE : FALSE, nullptr))) {
            ++succeeded_sessions;
        } else {
            any_failed = true;
        }
    });
}

bool SetProcessAudioMuteWithEnumerator(IMMDeviceEnumerator* enumerator,
                                       DWORD current_pid,
                                       bool mute,
                                       bool& out_applied_muted) {
    if (!enumerator) {
        return false;
    }

    int matched_sessions = 0;
    int succeeded_sessions = 0;
    bool any_failed = false;
    ForEachActiveRenderDevice(enumerator, [&](IMMDevice* device) {
        ApplyMuteToDeviceSessions(
            device, current_pid, mute, matched_sessions, succeeded_sessions, any_failed);
    });

    if (matched_sessions == 0) {
        // Pre-mute/unmute our process default session on both default console and multimedia
        // render endpoints so audio starts muted immediately when Flash creates its stream.
        if (PreMuteDefaultRenderEndpoints(enumerator, mute)) {
            out_applied_muted = mute;
            return true;
        }
        // Never leave g_process_muted stuck at true when unmuting after audio sessions/devices closed.
        if (!mute) {
            out_applied_muted = false;
            return true;
        }
        out_applied_muted = false;
        return false;
    }

    if (!any_failed) {
        out_applied_muted = mute;
        return true;
    }

    // Partial or full failure across endpoints: synchronize with the real applied session mute state
    // so already-muted endpoints never get stuck unable to be unmuted.
    bool real_muted = false;
    if (ProbeProcessAudioMuteStateWithEnumerator(enumerator, current_pid, false, real_muted)) {
        out_applied_muted = real_muted;
    } else if (succeeded_sessions > 0) {
        out_applied_muted = mute;
    }

    return succeeded_sessions > 0;
}

bool IsValidExternalHttpUrl(const std::wstring& url) noexcept {
    constexpr size_t kMaxExternalUrlLen = 8192;
    if (url.empty() || url.size() > kMaxExternalUrlLen) {
        return false;
    }
    for (wchar_t ch : url) {
        if (ch <= 0x20 || ch == 0x7F || ch == L'"') {
            return false;
        }
    }

    size_t scheme_len = 0;
    if (url.size() > 7 &&
        c499::EqualsAsciiCaseInsensitive(std::wstring_view(url.data(), 7), L"http://")) {
        scheme_len = 7;
    } else if (url.size() > 8 &&
               c499::EqualsAsciiCaseInsensitive(std::wstring_view(url.data(), 8), L"https://")) {
        scheme_len = 8;
    } else {
        return false;
    }

    const wchar_t host_first = url[scheme_len];
    if (host_first == L'/' || host_first == L'\\' || host_first == L'?' ||
        host_first == L'#' || host_first == L' ') {
        return false;
    }

    return true;
}

std::wstring GetEnvVarWideRaw(const wchar_t* name) {
    if (!name || name[0] == L'\0') {
        return {};
    }
    const DWORD needed = GetEnvironmentVariableW(name, nullptr, 0);
    if (needed == 0 || needed > 32768) {
        return {};
    }
    std::wstring value(needed, L'\0');
    const DWORD written = GetEnvironmentVariableW(name, &value[0], needed);
    if (written == 0 || written >= needed) {
        return {};
    }
    value.resize(written);
    return value;
}

std::wstring GetEnvVarWide(const wchar_t* name) {
    std::wstring value = GetEnvVarWideRaw(name);
    while (value.size() > 3 && (value.back() == L'\\' || value.back() == L'/')) {
        value.pop_back();
    }
    return value;
}

bool IsRegularFilePath(const std::wstring& path) {
    if (path.empty()) {
        return false;
    }
    const DWORD attrs = GetFileAttributesW(path.c_str());
    return attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_DIRECTORY) == 0;
}

bool IsNonEmptyRegularFilePath(const std::wstring& path) {
    if (path.empty()) {
        return false;
    }
    WIN32_FILE_ATTRIBUTE_DATA data = {};
    if (GetFileAttributesExW(path.c_str(), GetFileExInfoStandard, &data) == FALSE) {
        return false;
    }
    if ((data.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) {
        return false;
    }
    return data.nFileSizeHigh > 0 || data.nFileSizeLow > 0;
}

bool IsDirectoryPath(const std::wstring& path) {
    if (path.empty()) {
        return false;
    }
    const DWORD attrs = GetFileAttributesW(path.c_str());
    return attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0;
}

std::wstring GetParentDirectory(const std::wstring& path) {
    const size_t pos = path.find_last_of(L"\\/");
    if (pos == std::wstring::npos || pos == 0) {
        return {};
    }
    if (pos == 2 && path[1] == L':') {
        return path.substr(0, 3);
    }
    return path.substr(0, pos);
}

std::wstring NormalizePathForPrefixCompare(const std::wstring& path) {
    if (path.empty()) {
        return {};
    }
    DWORD needed = GetFullPathNameW(path.c_str(), 0, nullptr, nullptr);
    std::wstring full;
    if (needed > 0 && needed <= 32768) {
        std::vector<wchar_t> buf(needed, L'\0');
        DWORD written = GetFullPathNameW(path.c_str(), needed, buf.data(), nullptr);
        if (written > 0 && written < needed) {
            full.assign(buf.data(), written);
        }
    }
    if (full.empty()) {
        full = path;
    }
    for (wchar_t& ch : full) {
        if (ch == L'/') {
            ch = L'\\';
        }
    }

    auto try_get_long_path = [](const std::wstring& candidate, std::wstring& out_long) -> bool {
        const DWORD long_needed = GetLongPathNameW(candidate.c_str(), nullptr, 0);
        if (long_needed == 0 || long_needed > 32768) {
            return false;
        }
        std::vector<wchar_t> long_buf(long_needed, L'\0');
        const DWORD long_written = GetLongPathNameW(candidate.c_str(), long_buf.data(), long_needed);
        if (long_written == 0 || long_written >= long_needed) {
            return false;
        }
        out_long.assign(long_buf.data(), long_written);
        return true;
    };

    std::wstring expanded;
    if (try_get_long_path(full, expanded)) {
        full = std::move(expanded);
    } else {
        // Compute minimum root length so upward probing never crosses drive roots (X:\),
        // extended-length roots (\\?\X:\ or \\?\UNC\server\share), or UNC share roots (\\server\share).
        size_t root_len = 0;
        bool root_includes_trailing_sep = false;
        if (full.size() >= 7 &&
            full[0] == L'\\' && full[1] == L'\\' &&
            (full[2] == L'?' || full[2] == L'.') && full[3] == L'\\' &&
            full[5] == L':' && full[6] == L'\\') {
            root_len = 7;
            root_includes_trailing_sep = true;
        } else if (full.size() >= 8 &&
                   CompareStringOrdinal(full.c_str(), 8, L"\\\\?\\UNC\\", 8, TRUE) == CSTR_EQUAL) {
            const size_t sep1 = full.find(L'\\', 8);
            if (sep1 == std::wstring::npos) {
                root_len = full.size();
            } else {
                const size_t sep2 = full.find(L'\\', sep1 + 1);
                root_len = (sep2 == std::wstring::npos) ? full.size() : sep2;
            }
        } else if (full.size() >= 2 && full[0] == L'\\' && full[1] == L'\\') {
            const size_t sep1 = full.find(L'\\', 2);
            if (sep1 == std::wstring::npos) {
                root_len = full.size();
            } else {
                const size_t sep2 = full.find(L'\\', sep1 + 1);
                root_len = (sep2 == std::wstring::npos) ? full.size() : sep2;
            }
        } else if (full.size() >= 3 && full[1] == L':' && full[2] == L'\\') {
            root_len = 3;
            root_includes_trailing_sep = true;
        } else if (!full.empty() && full[0] == L'\\') {
            root_len = 1;
            root_includes_trailing_sep = true;
        }

        std::wstring trimmed = full;
        while (trimmed.size() > root_len && trimmed.back() == L'\\') {
            trimmed.pop_back();
        }

        std::wstring probe = trimmed;
        while (probe.size() > root_len) {
            const size_t sep = probe.find_last_of(L'\\');
            if (sep == std::wstring::npos) {
                break;
            }
            size_t next_len = 0;
            if (sep < root_len) {
                if (!root_includes_trailing_sep) {
                    break;
                }
                next_len = root_len;
            } else if (sep == root_len) {
                next_len = root_len;
            } else {
                next_len = sep;
            }
            if (next_len == 0 || next_len >= probe.size()) {
                break;
            }
            probe.resize(next_len);
            while (probe.size() > root_len && probe.back() == L'\\') {
                probe.pop_back();
            }
            if (try_get_long_path(probe, expanded)) {
                std::wstring suffix = trimmed.substr(probe.size());
                while (!suffix.empty() && suffix.front() == L'\\') {
                    suffix.erase(suffix.begin());
                }
                if (!suffix.empty()) {
                    if (!expanded.empty() && expanded.back() != L'\\') {
                        expanded.push_back(L'\\');
                    }
                    expanded += suffix;
                }
                full = std::move(expanded);
                break;
            }
        }
    }

    for (wchar_t& ch : full) {
        if (ch == L'/') {
            ch = L'\\';
        }
    }
    while (full.size() > 3 && full.back() == L'\\') {
        full.pop_back();
    }
    return full;
}

bool IsPathUnderDirectory(const std::wstring& file_path,
                          const std::wstring& dir_path,
                          bool allow_equal = false) {
    const std::wstring norm_file = NormalizePathForPrefixCompare(file_path);
    const std::wstring norm_dir = NormalizePathForPrefixCompare(dir_path);
    if (norm_file.empty() || norm_dir.empty()) {
        return false;
    }
    if (norm_file.size() == norm_dir.size()) {
        if (!allow_equal) {
            return false;
        }
        return CompareStringOrdinal(norm_file.c_str(), static_cast<int>(norm_file.size()),
                                    norm_dir.c_str(), static_cast<int>(norm_dir.size()), TRUE) == CSTR_EQUAL;
    }
    if (norm_file.size() < norm_dir.size()) {
        return false;
    }
    if (CompareStringOrdinal(norm_file.c_str(), static_cast<int>(norm_dir.size()),
                             norm_dir.c_str(), static_cast<int>(norm_dir.size()), TRUE) != CSTR_EQUAL) {
        return false;
    }
    if (norm_dir.back() == L'\\') {
        return true;
    }
    return norm_file[norm_dir.size()] == L'\\';
}

bool IsPathUnderTempDirectory(const std::wstring& file_path) {
    if (file_path.empty()) {
        return false;
    }
    wchar_t temp_buf[MAX_PATH + 2] = {};
    const DWORD temp_len = GetTempPathW(MAX_PATH + 1, temp_buf);
    if (temp_len > 0 && temp_len <= MAX_PATH) {
        if (IsPathUnderDirectory(file_path, std::wstring(temp_buf, temp_len), /*allow_equal=*/true)) {
            return true;
        }
    }
    const wchar_t* kTempEnvNames[4] = {
        L"TEMP", L"TMP", L"CLEAN4399_ORIG_TEMP", L"CLEAN4399_ORIG_TMP"
    };
    for (const wchar_t* env_name : kTempEnvNames) {
        const std::wstring env_dir = GetEnvVarWideRaw(env_name);
        if (!env_dir.empty() && IsPathUnderDirectory(file_path, env_dir, /*allow_equal=*/true)) {
            return true;
        }
    }
    return false;
}

bool EnsureDirectoryRecursive(const std::wstring& dir_path) {
    if (dir_path.empty()) {
        return false;
    }
    std::wstring clean = dir_path;
    for (wchar_t& ch : clean) {
        if (ch == L'/') {
            ch = L'\\';
        }
    }
    while (clean.size() > 3 && clean.back() == L'\\') {
        clean.pop_back();
    }
    const DWORD attrs = GetFileAttributesW(clean.c_str());
    if (attrs != INVALID_FILE_ATTRIBUTES) {
        return (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0;
    }
    const std::wstring parent = GetParentDirectory(clean);
    if (!parent.empty() && parent != clean) {
        if (!EnsureDirectoryRecursive(parent)) {
            return false;
        }
    }
    if (CreateDirectoryW(clean.c_str(), nullptr) != FALSE) {
        return true;
    }
    const DWORD err = GetLastError();
    if (err == ERROR_ALREADY_EXISTS) {
        const DWORD retry_attrs = GetFileAttributesW(clean.c_str());
        return retry_attrs != INVALID_FILE_ATTRIBUTES &&
               (retry_attrs & FILE_ATTRIBUTE_DIRECTORY) != 0;
    }
    return false;
}

std::wstring QuoteCmdLineArg(const std::wstring& arg) {
    std::wstring out;
    out.reserve(arg.size() + 2);
    out.push_back(L'"');
    size_t backslashes = 0;
    for (wchar_t ch : arg) {
        if (ch == L'\\') {
            ++backslashes;
        } else if (ch == L'"') {
            out.append(backslashes * 2 + 1, L'\\');
            out.push_back(L'"');
            backslashes = 0;
        } else {
            if (backslashes > 0) {
                out.append(backslashes, L'\\');
                backslashes = 0;
            }
            out.push_back(ch);
        }
    }
    if (backslashes > 0) {
        out.append(backslashes * 2, L'\\');
    }
    out.push_back(L'"');
    return out;
}

struct ScopedEnvironmentStrings {
    LPWCH block = nullptr;

    ScopedEnvironmentStrings() = default;
    ScopedEnvironmentStrings(const ScopedEnvironmentStrings&) = delete;
    ScopedEnvironmentStrings& operator=(const ScopedEnvironmentStrings&) = delete;
    ~ScopedEnvironmentStrings() {
        if (block != nullptr) {
            FreeEnvironmentStringsW(block);
        }
    }
};

bool LaunchCommandLineWithBreakaway(const wchar_t* application_name,
                                    const std::wstring& cmd_line,
                                    DWORD& out_last_error,
                                    const std::wstring& browser_exe_hint = {}) {
    std::vector<wchar_t> env_block = BuildRestoredTempEnvironmentBlock();
    LPVOID env_ptr = env_block.empty() ? nullptr : static_cast<LPVOID>(env_block.data());
    const DWORD env_flag = env_block.empty() ? 0u : CREATE_UNICODE_ENVIRONMENT;
    const DWORD base_flags = CREATE_NEW_PROCESS_GROUP | env_flag;
    const DWORD flag_attempts[2] = { CREATE_BREAKAWAY_FROM_JOB | base_flags, base_flags };

    const std::wstring exe_hint =
        !browser_exe_hint.empty()
            ? browser_exe_hint
            : (application_name != nullptr ? std::wstring(application_name) : std::wstring());
    const std::wstring safe_cwd = ResolveSafeExternalWorkingDirectory(exe_hint);
    const wchar_t* cwd_ptr = safe_cwd.empty() ? nullptr : safe_cwd.c_str();

    for (int attempt = 0; attempt < 2; ++attempt) {
        std::vector<wchar_t> cmd_buf(cmd_line.begin(), cmd_line.end());
        cmd_buf.push_back(L'\0');

        STARTUPINFOW si = {};
        si.cb = sizeof(si);
        PROCESS_INFORMATION pi = {};

        SetLastError(ERROR_SUCCESS);
        if (CreateProcessW(
                application_name,
                cmd_buf.data(),
                nullptr,
                nullptr,
                FALSE,
                flag_attempts[attempt],
                env_ptr,
                cwd_ptr,
                &si,
                &pi) != FALSE) {
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
            out_last_error = ERROR_SUCCESS;
            return true;
        }

        out_last_error = GetLastError();
        if (attempt == 0 && out_last_error == ERROR_ACCESS_DENIED) {
            continue;
        }
        break;
    }

    return false;
}

bool LaunchBrowserProcessWithBreakaway(const std::wstring& browser_exe,
                                       const std::wstring& url,
                                       DWORD& out_last_error) {
    const std::wstring cmd_line = QuoteCmdLineArg(browser_exe) + L" " + QuoteCmdLineArg(url);
    return LaunchCommandLineWithBreakaway(browser_exe.c_str(), cmd_line, out_last_error, browser_exe);
}

void TrimWideSpaces(std::wstring& text) {
    while (!text.empty() &&
           (text.front() == L' ' || text.front() == L'\t' ||
            text.front() == L'\r' || text.front() == L'\n')) {
        text.erase(text.begin());
    }
    while (!text.empty() &&
           (text.back() == L' ' || text.back() == L'\t' ||
            text.back() == L'\r' || text.back() == L'\n')) {
        text.pop_back();
    }
}

struct ScopedRegKey {
    HKEY key = nullptr;

    ScopedRegKey() = default;
    ScopedRegKey(const ScopedRegKey&) = delete;
    ScopedRegKey& operator=(const ScopedRegKey&) = delete;
    ~ScopedRegKey() {
        if (key) {
            RegCloseKey(key);
        }
    }
};

bool IsLocalDriveAbsolutePath(const std::wstring& path) {
    if (path.size() < 3) {
        return false;
    }
    const wchar_t drive = path[0];
    const bool is_ascii_letter =
        (drive >= L'A' && drive <= L'Z') || (drive >= L'a' && drive <= L'z');
    return is_ascii_letter && path[1] == L':' &&
           (path[2] == L'\\' || path[2] == L'/');
}

std::wstring ReadRegistryStringValue(HKEY root_key,
                                     const std::wstring& subkey,
                                     const wchar_t* value_name,
                                     REGSAM sam_flags) {
    ScopedRegKey hkey;
    if (RegOpenKeyExW(root_key, subkey.c_str(), 0, sam_flags, &hkey.key) != ERROR_SUCCESS ||
        !hkey.key) {
        return {};
    }

    DWORD value_type = 0;
    DWORD byte_len = 0;
    if (RegQueryValueExW(hkey.key, value_name, nullptr, &value_type, nullptr, &byte_len) != ERROR_SUCCESS ||
        (value_type != REG_SZ && value_type != REG_EXPAND_SZ) ||
        byte_len == 0 || byte_len > 65536) {
        return {};
    }

    std::vector<wchar_t> buf(byte_len / sizeof(wchar_t) + 2, L'\0');
    DWORD read_bytes = byte_len;
    if (RegQueryValueExW(hkey.key, value_name, nullptr, &value_type,
                         reinterpret_cast<LPBYTE>(buf.data()), &read_bytes) != ERROR_SUCCESS ||
        (value_type != REG_SZ && value_type != REG_EXPAND_SZ)) {
        return {};
    }

    std::wstring resolved(buf.data());
    if (value_type == REG_EXPAND_SZ && resolved.find(L'%') != std::wstring::npos) {
        const DWORD needed = ExpandEnvironmentStringsW(resolved.c_str(), nullptr, 0);
        if (needed == 0 || needed > 32768) {
            return {};
        }
        std::vector<wchar_t> expanded(needed + 1, L'\0');
        const DWORD written = ExpandEnvironmentStringsW(resolved.c_str(), expanded.data(), needed);
        if (written == 0 || written > needed) {
            return {};
        }
        resolved.assign(expanded.data());
    }
    TrimWideSpaces(resolved);
    return resolved;
}


std::wstring QueryAppPathExecutable(HKEY root_key, const wchar_t* exe_name, REGSAM sam_flags) {
    if (!exe_name || exe_name[0] == L'\0') {
        return {};
    }

    std::wstring subkey = L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\App Paths\\";
    subkey += exe_name;

    std::wstring resolved = ReadRegistryStringValue(root_key, subkey, nullptr, sam_flags);
    if (resolved.empty()) {
        return {};
    }

    if (resolved.size() >= 2 && resolved.front() == L'"' && resolved.back() == L'"') {
        resolved = resolved.substr(1, resolved.size() - 2);
        TrimWideSpaces(resolved);
    }

    if (!IsLocalDriveAbsolutePath(resolved) ||
        !IsRegularFilePath(resolved) ||
        !IsAllowedBrowserExecutablePath(resolved)) {
        return {};
    }
    return resolved;
}

bool IsUrlPlaceholderChar(wchar_t ch) {
    return ch == L'1' || ch == L'l' || ch == L'L';
}

bool ContainsUrlPlaceholder(const std::wstring& text) {
    for (size_t i = 0; i + 1 < text.size(); ++i) {
        if (text[i] == L'%' && IsUrlPlaceholderChar(text[i + 1])) {
            const bool boundary_after =
                (i + 2 == text.size()) ||
                text[i + 2] == L' ' || text[i + 2] == L'\t' || text[i + 2] == L'"';
            if (boundary_after) {
                return true;
            }
        }
    }
    return false;
}

bool IsPrecededBySingleArgumentFlag(const std::wstring& cmd, size_t placeholder_pos) {
    size_t end = placeholder_pos;
    while (end > 0 && (cmd[end - 1] == L' ' || cmd[end - 1] == L'\t')) {
        --end;
    }
    if (end == placeholder_pos) {
        return false;
    }
    constexpr wchar_t kFlag[] = L"--single-argument";
    constexpr size_t kFlagLen = 17;
    if (end < kFlagLen) {
        return false;
    }
    const size_t start = end - kFlagLen;
    if (start > 0 && cmd[start - 1] != L' ' && cmd[start - 1] != L'\t' && cmd[start - 1] != L'"') {
        return false;
    }
    return CompareStringOrdinal(cmd.c_str() + start, static_cast<int>(kFlagLen),
                                kFlag, static_cast<int>(kFlagLen), TRUE) == CSTR_EQUAL;
}

bool IsUncAbsolutePath(const std::wstring& path) {
    return path.size() >= 3 &&
           path[0] == L'\\' && path[1] == L'\\' &&
           path[2] != L'\\' && path[2] != L'/';
}

bool HasCommandOptionOrQuoteInCandidate(const std::wstring& candidate) {
    if (candidate.find(L'"') != std::wstring::npos) {
        return true;
    }
    for (size_t i = 0; i + 1 < candidate.size(); ++i) {
        if ((candidate[i] == L' ' || candidate[i] == L'\t') &&
            (candidate[i + 1] == L'-' || candidate[i + 1] == L'/')) {
            return true;
        }
    }
    return false;
}

bool CanResolveExecutableViaSearchPath(const std::wstring& token) {
    if (token.empty() || token.find_first_of(L"\"*?<>|") != std::wstring::npos) {
        return false;
    }
    const size_t slash = token.find_last_of(L"\\/");
    const size_t dot = token.find_last_of(L'.');
    const bool has_ext_dot = (dot != std::wstring::npos && (slash == std::wstring::npos || dot > slash));
    const wchar_t* default_ext = has_ext_dot ? nullptr : L".exe";

    const DWORD needed = SearchPathW(nullptr, token.c_str(), default_ext, 0, nullptr, nullptr);
    if (needed == 0 || needed > 32768) {
        return false;
    }
    std::vector<wchar_t> buf(needed + 1, L'\0');
    const DWORD written = SearchPathW(nullptr, token.c_str(), default_ext, needed + 1, buf.data(), nullptr);
    if (written == 0 || written > needed) {
        return false;
    }
    return IsRegularFilePath(std::wstring(buf.data(), written));
}

bool IsDisallowedBrowserExecutableName(const std::wstring& exe_name) {
    if (exe_name.find(L':') != std::wstring::npos) {
        return true;
    }
    std::wstring normalized = exe_name;
    while (!normalized.empty() &&
           (normalized.back() == L'.' ||
            normalized.back() == L' ' || normalized.back() == L'\t' ||
            normalized.back() == L'\r' || normalized.back() == L'\n' ||
            normalized.back() == L'\v' || normalized.back() == L'\f')) {
        normalized.pop_back();
    }
    if (normalized.empty() || normalized.find(L':') != std::wstring::npos) {
        return true;
    }
    static constexpr const wchar_t* kBlockedNames[] = {
        L"rundll32", L"rundll32.exe",
        L"cmd", L"cmd.exe",
        L"powershell", L"powershell.exe",
        L"pwsh", L"pwsh.exe",
        L"wscript", L"wscript.exe",
        L"cscript", L"cscript.exe",
        L"mshta", L"mshta.exe",
    };
    for (const wchar_t* blocked : kBlockedNames) {
        if (CompareStringOrdinal(normalized.c_str(), -1, blocked, -1, TRUE) == CSTR_EQUAL) {
            return true;
        }
    }
    if (normalized.size() >= 4) {
        const wchar_t* ext = normalized.c_str() + (normalized.size() - 4);
        if (CompareStringOrdinal(ext, 4, L".bat", 4, TRUE) == CSTR_EQUAL ||
            CompareStringOrdinal(ext, 4, L".cmd", 4, TRUE) == CSTR_EQUAL) {
            return true;
        }
    }
    return false;
}

bool IsAllowedBrowserExecutablePathImpl(const std::wstring& exe_path) {
    if (exe_path.empty()) {
        return false;
    }

    const size_t orig_slash_pos = exe_path.find_last_of(L"\\/");
    const std::wstring orig_exe_name =
        (orig_slash_pos == std::wstring::npos) ? exe_path : exe_path.substr(orig_slash_pos + 1);
    if (IsDisallowedBrowserExecutableName(orig_exe_name)) {
        return false;
    }

    std::wstring exe_for_check = exe_path;
    bool long_path_resolved = false;
    const DWORD long_needed = GetLongPathNameW(exe_path.c_str(), nullptr, 0);
    if (long_needed > 0 && long_needed <= 32768) {
        std::vector<wchar_t> long_buf(long_needed, L'\0');
        const DWORD long_written = GetLongPathNameW(exe_path.c_str(), long_buf.data(), long_needed);
        if (long_written > 0 && long_written < long_needed) {
            exe_for_check.assign(long_buf.data(), long_written);
            long_path_resolved = true;
        }
    }

    const size_t slash_pos = exe_for_check.find_last_of(L"\\/");
    const std::wstring exe_name =
        (slash_pos == std::wstring::npos) ? exe_for_check : exe_for_check.substr(slash_pos + 1);
    if ((!long_path_resolved && exe_name.find(L'~') != std::wstring::npos) ||
        IsDisallowedBrowserExecutableName(exe_name)) {
        return false;
    }
    return true;
}

bool ExtractExecutableFromCommandTemplate(const std::wstring& cmd_template,
                                          std::wstring& out_exe_token,
                                          size_t& out_args_offset) {
    out_exe_token.clear();
    out_args_offset = 0;
    if (cmd_template.empty()) {
        return false;
    }

    if (cmd_template.front() == L'"') {
        const size_t close_quote = cmd_template.find(L'"', 1);
        if (close_quote == std::wstring::npos || close_quote <= 1) {
            return false;
        }
        out_exe_token = cmd_template.substr(1, close_quote - 1);
        TrimWideSpaces(out_exe_token);
        out_args_offset = close_quote + 1;
        return !out_exe_token.empty();
    }

    // First validate the leading whitespace-delimited token via direct file check or SearchPathW
    // so relative commands like "cmd /c C:\tools\foo.exe %1" or "browser --helper=foo.exe %1"
    // do not misclassify an argument's ".exe" as the executable.
    const size_t first_ws_pos = cmd_template.find_first_of(L" \t");
    const size_t first_end_pos = (first_ws_pos == std::wstring::npos) ? cmd_template.size() : first_ws_pos;
    std::wstring first_token = cmd_template.substr(0, first_end_pos);
    TrimWideSpaces(first_token);
    if (!first_token.empty() &&
        (IsRegularFilePath(first_token) ||
         IsRegularFilePath(first_token + L".exe") ||
         CanResolveExecutableViaSearchPath(first_token))) {
        out_exe_token = std::move(first_token);
        out_args_offset = first_end_pos;
        return true;
    }

    // Unquoted executable path (may contain spaces): scan ".exe" boundaries.
    std::wstring first_exe_candidate;
    size_t first_exe_offset = 0;
    for (size_t pos = 0; pos + 4 <= cmd_template.size(); ++pos) {
        if (CompareStringOrdinal(cmd_template.c_str() + pos, 4, L".exe", 4, TRUE) == CSTR_EQUAL) {
            const size_t end_pos = pos + 4;
            if (end_pos == cmd_template.size() ||
                cmd_template[end_pos] == L' ' || cmd_template[end_pos] == L'\t') {
                std::wstring candidate = cmd_template.substr(0, end_pos);
                TrimWideSpaces(candidate);
                if (!candidate.empty()) {
                    if (IsRegularFilePath(candidate)) {
                        out_exe_token = std::move(candidate);
                        out_args_offset = end_pos;
                        return true;
                    }
                    if (first_exe_candidate.empty() &&
                        (IsLocalDriveAbsolutePath(candidate) || IsUncAbsolutePath(candidate)) &&
                        !HasCommandOptionOrQuoteInCandidate(candidate)) {
                        first_exe_candidate = std::move(candidate);
                        first_exe_offset = end_pos;
                    }
                }
            }
        }
    }

    // Next, probe whitespace-delimited prefixes with GetFileAttributesW (CreateProcessW style).
    size_t scan = 0;
    while (scan < cmd_template.size()) {
        const size_t ws_pos = cmd_template.find_first_of(L" \t", scan);
        const size_t end_pos = (ws_pos == std::wstring::npos) ? cmd_template.size() : ws_pos;
        std::wstring candidate = cmd_template.substr(0, end_pos);
        TrimWideSpaces(candidate);
        if (!candidate.empty() &&
            (IsRegularFilePath(candidate) || IsRegularFilePath(candidate + L".exe"))) {
            out_exe_token = std::move(candidate);
            out_args_offset = end_pos;
            return true;
        }
        if (ws_pos == std::wstring::npos) {
            break;
        }
        scan = ws_pos + 1;
        while (scan < cmd_template.size() &&
               (cmd_template[scan] == L' ' || cmd_template[scan] == L'\t')) {
            ++scan;
        }
    }

    if (!first_exe_candidate.empty()) {
        out_exe_token = std::move(first_exe_candidate);
        out_args_offset = first_exe_offset;
        return true;
    }

    out_exe_token = std::move(first_token);
    out_args_offset = first_end_pos;
    return !out_exe_token.empty();
}

bool TryOpenUrlWithDefaultBrowserBreakaway(const std::wstring& url, DWORD* out_last_error = nullptr) {
    if (out_last_error != nullptr) {
        *out_last_error = ERROR_SUCCESS;
    }

    std::wstring scheme = L"https";
    if (url.size() >= 7 &&
        CompareStringOrdinal(url.c_str(), 7, L"http://", 7, TRUE) == CSTR_EQUAL) {
        scheme = L"http";
    } else if (url.size() >= 8 &&
               CompareStringOrdinal(url.c_str(), 8, L"https://", 8, TRUE) == CSTR_EQUAL) {
        scheme = L"https";
    }

    std::wstring cmd_template;
    DWORD assoc_len = 0;
    HRESULT assoc_hr = AssocQueryStringW(
        ASSOCF_NOTRUNCATE,
        ASSOCSTR_COMMAND,
        scheme.c_str(),
        L"open",
        nullptr,
        &assoc_len);
    if ((assoc_hr == S_FALSE || assoc_hr == S_OK) && assoc_len > 1 && assoc_len <= 32768) {
        std::vector<wchar_t> assoc_buf(assoc_len, L'\0');
        DWORD written_len = assoc_len;
        assoc_hr = AssocQueryStringW(
            ASSOCF_NOTRUNCATE,
            ASSOCSTR_COMMAND,
            scheme.c_str(),
            L"open",
            assoc_buf.data(),
            &written_len);
        if (SUCCEEDED(assoc_hr) && assoc_buf[0] != L'\0') {
            cmd_template.assign(assoc_buf.data());
            TrimWideSpaces(cmd_template);
        }
    }

    if (cmd_template.empty()) {
        const std::wstring user_choice_key =
            L"Software\\Microsoft\\Windows\\Shell\\Associations\\UrlAssociations\\" +
            scheme + L"\\UserChoice";
        const std::wstring prog_id = ReadRegistryStringValue(
            HKEY_CURRENT_USER,
            user_choice_key,
            L"ProgId",
            KEY_READ);

        const REGSAM kViewFlags[2] = { KEY_READ | KEY_WOW64_64KEY, KEY_READ | KEY_WOW64_32KEY };
        if (!prog_id.empty()) {
            const std::wstring prog_cmd_key = prog_id + L"\\shell\\open\\command";
            for (REGSAM view_flag : kViewFlags) {
                cmd_template = ReadRegistryStringValue(HKEY_CLASSES_ROOT, prog_cmd_key, nullptr, view_flag);
                if (!cmd_template.empty()) {
                    break;
                }
            }
        }
        if (cmd_template.empty()) {
            const std::wstring scheme_cmd_key = scheme + L"\\shell\\open\\command";
            for (REGSAM view_flag : kViewFlags) {
                cmd_template = ReadRegistryStringValue(
                    HKEY_CLASSES_ROOT, scheme_cmd_key, nullptr, view_flag);
                if (!cmd_template.empty()) {
                    break;
                }
            }
        }
    }

    TrimWideSpaces(cmd_template);
    if (cmd_template.empty()) {
        if (out_last_error != nullptr) {
            *out_last_error = ERROR_FILE_NOT_FOUND;
        }
        return false;
    }

    std::wstring exe_token;
    size_t args_offset = 0;
    if (!ExtractExecutableFromCommandTemplate(cmd_template, exe_token, args_offset) ||
        ContainsUrlPlaceholder(exe_token)) {
        if (out_last_error != nullptr) {
            *out_last_error = ERROR_BAD_FORMAT;
        }
        return false;
    }

    if (!IsAllowedBrowserExecutablePath(exe_token)) {
        if (out_last_error != nullptr) {
            *out_last_error = ERROR_NOT_SUPPORTED;
        }
        return false;
    }

    if (cmd_template.front() != L'"' && exe_token.find_first_of(L" \t") != std::wstring::npos) {
        const std::wstring quoted_exe = QuoteCmdLineArg(exe_token);
        cmd_template.replace(0, args_offset, quoted_exe);
        args_offset = quoted_exe.size();
    }

    const std::wstring quoted_url = QuoteCmdLineArg(url);
    bool replaced_placeholder = false;
    bool in_quotes = false;
    bool prev_opened_quote = false;
    size_t leading_backslashes = 0;
    for (size_t i = args_offset; i + 1 < cmd_template.size(); ++i) {
        if (cmd_template[i] == L'\\') {
            ++leading_backslashes;
            prev_opened_quote = false;
            continue;
        }
        if (cmd_template[i] == L'"') {
            if ((leading_backslashes % 2) == 0) {
                in_quotes = !in_quotes;
                prev_opened_quote = in_quotes;
            } else {
                prev_opened_quote = false;
            }
            leading_backslashes = 0;
            continue;
        }
        const bool opened_quote_immediately_before = prev_opened_quote;
        prev_opened_quote = false;
        leading_backslashes = 0;
        if (cmd_template[i] != L'%' || !IsUrlPlaceholderChar(cmd_template[i + 1])) {
            continue;
        }
        const bool next_is_quote = (i + 2 < cmd_template.size() && cmd_template[i + 2] == L'"');
        const bool is_quoted = (opened_quote_immediately_before && next_is_quote);
        if (is_quoted) {
            cmd_template.replace(i - 1, 4, quoted_url);
            replaced_placeholder = true;
            break;
        }
        const bool bare_boundary_after =
            (i + 2 == cmd_template.size()) ||
            cmd_template[i + 2] == L' ' || cmd_template[i + 2] == L'\t' || next_is_quote;
        if (bare_boundary_after) {
            if (next_is_quote) {
                cmd_template.replace(i, 2, quoted_url.substr(1, quoted_url.size() - 2));
            } else if (in_quotes || IsPrecededBySingleArgumentFlag(cmd_template, i)) {
                cmd_template.replace(i, 2, url);
            } else {
                cmd_template.replace(i, 2, quoted_url);
            }
            replaced_placeholder = true;
            break;
        }
    }
    if (!replaced_placeholder) {
        cmd_template.push_back(L' ');
        cmd_template += quoted_url;
    }

    DWORD proc_err = ERROR_SUCCESS;
    const wchar_t* app_name_ptr = IsRegularFilePath(exe_token) ? exe_token.c_str() : nullptr;
    const bool launched = LaunchCommandLineWithBreakaway(app_name_ptr, cmd_template, proc_err, exe_token);
    if (out_last_error != nullptr) {
        *out_last_error = proc_err;
    }
    return launched;
}

bool TryOpenUrlWithFallbackBrowsers(const std::wstring& url,
                                    bool& out_found_browser,
                                    DWORD& out_last_error) {
    out_found_browser = false;
    out_last_error = ERROR_SUCCESS;

    std::vector<std::wstring> candidates;
    candidates.reserve(12);
    auto add_candidate_path = [&candidates](std::wstring full_path) {
        if (full_path.empty()) {
            return;
        }
        for (const auto& existing : candidates) {
            if (CompareStringOrdinal(existing.c_str(), -1, full_path.c_str(), -1, TRUE) == CSTR_EQUAL) {
                return;
            }
        }
        candidates.push_back(std::move(full_path));
    };

    // Priority 1: Query Windows App Paths registry keys (64-bit view then 32-bit view)
    // across HKLM and HKCU to cover custom installation paths.
    const wchar_t* kBrowserNames[2] = { L"msedge.exe", L"chrome.exe" };
    const HKEY kRootKeys[2] = { HKEY_LOCAL_MACHINE, HKEY_CURRENT_USER };
    const REGSAM kViewFlags[2] = { KEY_READ | KEY_WOW64_64KEY, KEY_READ | KEY_WOW64_32KEY };
    for (const wchar_t* browser_name : kBrowserNames) {
        for (HKEY root_key : kRootKeys) {
            for (REGSAM view_flag : kViewFlags) {
                std::wstring reg_path = QueryAppPathExecutable(root_key, browser_name, view_flag);
                if (!reg_path.empty()) {
                    add_candidate_path(std::move(reg_path));
                }
            }
        }
    }

    // Priority 2: Fallback to standard environment-variable installation directories,
    // including ProgramW6432 so 32-bit WOW64 processes also find 64-bit Edge/Chrome.
    const std::wstring pf64 = GetEnvVarWide(L"ProgramW6432");
    const std::wstring pf86 = GetEnvVarWide(L"ProgramFiles(x86)");
    const std::wstring pf = GetEnvVarWide(L"ProgramFiles");
    const std::wstring local_app = GetEnvVarWide(L"LOCALAPPDATA");

    auto add_candidate = [&add_candidate_path](const std::wstring& base, const wchar_t* rel) {
        if (base.empty()) {
            return;
        }
        add_candidate_path(base + rel);
    };

    add_candidate(pf86, L"\\Microsoft\\Edge\\Application\\msedge.exe");
    add_candidate(pf64, L"\\Microsoft\\Edge\\Application\\msedge.exe");
    add_candidate(pf, L"\\Microsoft\\Edge\\Application\\msedge.exe");
    add_candidate(local_app, L"\\Microsoft\\Edge\\Application\\msedge.exe");
    add_candidate(pf64, L"\\Google\\Chrome\\Application\\chrome.exe");
    add_candidate(pf, L"\\Google\\Chrome\\Application\\chrome.exe");
    add_candidate(pf86, L"\\Google\\Chrome\\Application\\chrome.exe");
    add_candidate(local_app, L"\\Google\\Chrome\\Application\\chrome.exe");

    for (const auto& exe_path : candidates) {
        if (!IsRegularFilePath(exe_path)) {
            continue;
        }
        out_found_browser = true;
        DWORD proc_err = ERROR_SUCCESS;
        if (LaunchBrowserProcessWithBreakaway(exe_path, url, proc_err)) {
            return true;
        }
        out_last_error = proc_err;
    }

    return false;
}

} // namespace

// Constructs a double-null-terminated Unicode environment block restoring TEMP/TMP
// to CLEAN4399_ORIG_TEMP / CLEAN4399_ORIG_TMP (when set) and stripping any internal
// CLEAN4399_* vars. Returns an empty vector only if no TEMP restoration or stripping is needed.
std::vector<wchar_t> BuildRestoredTempEnvironmentBlock() {
    std::wstring orig_temp = GetEnvVarWideRaw(L"CLEAN4399_ORIG_TEMP");
    std::wstring orig_tmp = GetEnvVarWideRaw(L"CLEAN4399_ORIG_TMP");
    const bool has_orig_temp = !orig_temp.empty() || !orig_tmp.empty();
    if (has_orig_temp) {
        if (orig_temp.empty()) {
            orig_temp = orig_tmp;
        }
        if (orig_tmp.empty()) {
            orig_tmp = orig_temp;
        }
    }

    ScopedEnvironmentStrings env_strings;
    env_strings.block = GetEnvironmentStringsW();
    if (env_strings.block == nullptr) {
        return {};
    }

    bool stripped_internal_var = false;
    std::vector<std::wstring> entries;
    for (const wchar_t* cur = env_strings.block; *cur != L'\0'; cur += std::wcslen(cur) + 1) {
        const std::wstring_view entry(cur);
        if (entry.empty()) {
            continue;
        }
        if (entry.front() == L'=') {
            entries.emplace_back(entry);
            continue;
        }
        const size_t eq_pos = entry.find(L'=');
        if (eq_pos == std::wstring_view::npos || eq_pos == 0) {
            continue;
        }
        const std::wstring_view name = entry.substr(0, eq_pos);
        if (name.size() >= 10 &&
            CompareStringOrdinal(name.data(), 10, L"CLEAN4399_", 10, TRUE) == CSTR_EQUAL) {
            stripped_internal_var = true;
            continue;
        }
        if (has_orig_temp &&
            ((name.size() == 4 &&
              CompareStringOrdinal(name.data(), 4, L"TEMP", 4, TRUE) == CSTR_EQUAL) ||
             (name.size() == 3 &&
              CompareStringOrdinal(name.data(), 3, L"TMP", 3, TRUE) == CSTR_EQUAL))) {
            continue;
        }
        entries.emplace_back(entry);
    }

    if (!has_orig_temp && !stripped_internal_var) {
        return {};
    }

    if (has_orig_temp) {
        entries.push_back(L"TEMP=" + orig_temp);
        entries.push_back(L"TMP=" + orig_tmp);
    }
    if (entries.empty()) {
        return {};
    }

    auto get_key_len = [](const std::wstring& s) -> int {
        if (s.empty()) {
            return 0;
        }
        const size_t start = (s[0] == L'=') ? 1 : 0;
        const size_t eq = s.find(L'=', start);
        const size_t len = (eq == std::wstring::npos) ? s.size() : eq;
        return static_cast<int>(len);
    };

    std::sort(entries.begin(), entries.end(),
              [&get_key_len](const std::wstring& a, const std::wstring& b) {
                  return CompareStringOrdinal(a.c_str(), get_key_len(a),
                                              b.c_str(), get_key_len(b), TRUE) == CSTR_LESS_THAN;
              });

    std::vector<wchar_t> result;
    size_t total_chars = 1;
    for (const auto& entry : entries) {
        total_chars += entry.size() + 1;
    }
    result.reserve(total_chars);
    for (const auto& entry : entries) {
        result.insert(result.end(), entry.begin(), entry.end());
        result.push_back(L'\0');
    }
    result.push_back(L'\0');
    return result;
}

std::wstring ResolveSafeExternalWorkingDirectory(const std::wstring& browser_exe_path) {
    if (!browser_exe_path.empty()) {
        const std::wstring parent_dir = GetParentDirectory(browser_exe_path);
        if (!parent_dir.empty() &&
            (IsLocalDriveAbsolutePath(parent_dir) || IsUncAbsolutePath(parent_dir)) &&
            IsDirectoryPath(parent_dir)) {
            return parent_dir;
        }
    }
    wchar_t win_dir[MAX_PATH + 2] = {};
    const UINT win_len = GetWindowsDirectoryW(win_dir, MAX_PATH + 1);
    if (win_len > 0 && win_len <= MAX_PATH) {
        const std::wstring fallback_dir(win_dir, win_len);
        if (IsDirectoryPath(fallback_dir)) {
            return fallback_dir;
        }
    }
    const std::wstring system_root = GetEnvVarWide(L"SystemRoot");
    if (!system_root.empty() && IsDirectoryPath(system_root)) {
        return system_root;
    }
    const wchar_t* kOrigTempVars[2] = { L"CLEAN4399_ORIG_TEMP", L"CLEAN4399_ORIG_TMP" };
    for (const wchar_t* env_name : kOrigTempVars) {
        const std::wstring orig_temp = GetEnvVarWide(env_name);
        if (!orig_temp.empty() && IsDirectoryPath(orig_temp)) {
            return orig_temp;
        }
    }
    return {};
}

bool CaptureWindowToDesktopBmp(HWND target_hwnd, const std::wstring& game_name, std::wstring& out_saved_path) {
    out_saved_path.clear();

    if (!target_hwnd || !IsWindow(target_hwnd)) {
        return false;
    }

    RECT rc = {};
    if (!GetClientRect(target_hwnd, &rc)) {
        return false;
    }

    constexpr int kMaxCaptureDim = 16384;
    const int width = rc.right - rc.left;
    const int height = rc.bottom - rc.top;
    if (width <= 0 || height <= 0 || width > kMaxCaptureDim || height > kMaxCaptureDim) {
        return false;
    }

    const uint64_t row_stride64 = ((static_cast<uint64_t>(width) * 3ULL + 3ULL) & ~3ULL);
    const uint64_t image_size64 = row_stride64 * static_cast<uint64_t>(height);
    const uint64_t header_bytes = sizeof(BITMAPFILEHEADER) + sizeof(BITMAPINFOHEADER);
    if (row_stride64 > static_cast<uint64_t>(std::numeric_limits<DWORD>::max()) ||
        image_size64 == 0 ||
        image_size64 > static_cast<uint64_t>(std::numeric_limits<DWORD>::max()) - header_bytes) {
        return false;
    }
    const DWORD row_stride = static_cast<DWORD>(row_stride64);
    const DWORD image_size = static_cast<DWORD>(image_size64);

    const std::wstring desktop_dir = GetDesktopDirectory();
    if (desktop_dir.empty()) {
        return false;
    }

    SYSTEMTIME st = {};
    GetLocalTime(&st);
    wchar_t ts_buf[32] = {};
    std::swprintf(
        ts_buf,
        sizeof(ts_buf) / sizeof(ts_buf[0]),
        L"%04u%02u%02u_%02u%02u%02u",
        static_cast<unsigned>(st.wYear),
        static_cast<unsigned>(st.wMonth),
        static_cast<unsigned>(st.wDay),
        static_cast<unsigned>(st.wHour),
        static_cast<unsigned>(st.wMinute),
        static_cast<unsigned>(st.wSecond));

    const std::wstring safe_name = SanitizeFileName(game_name, L"4399Game");
    std::wstring base_path = desktop_dir;
    if (!base_path.empty() && base_path.back() != L'\\' && base_path.back() != L'/') {
        base_path.push_back(L'\\');
    }
    base_path += safe_name + L"_" + ts_buf;

    HDC wnd_dc = GetDC(target_hwnd);
    if (!wnd_dc) {
        return false;
    }

    HDC mem_dc = CreateCompatibleDC(wnd_dc);
    if (!mem_dc) {
        ReleaseDC(target_hwnd, wnd_dc);
        return false;
    }

    BITMAPINFO bmi = {};
    bmi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bmi.bmiHeader.biWidth = width;
    bmi.bmiHeader.biHeight = height; // bottom-up 24-bit DIB
    bmi.bmiHeader.biPlanes = 1;
    bmi.bmiHeader.biBitCount = 24;
    bmi.bmiHeader.biCompression = BI_RGB;
    bmi.bmiHeader.biSizeImage = image_size;

    void* dib_bits = nullptr;
    HBITMAP dib_bmp = CreateDIBSection(mem_dc, &bmi, DIB_RGB_COLORS, &dib_bits, nullptr, 0);
    if (!dib_bmp || !dib_bits) {
        if (dib_bmp) {
            DeleteObject(dib_bmp);
        }
        DeleteDC(mem_dc);
        ReleaseDC(target_hwnd, wnd_dc);
        return false;
    }

    HGDIOBJ old_bmp = SelectObject(mem_dc, dib_bmp);
    if (!old_bmp || old_bmp == HGDI_ERROR) {
        DeleteObject(dib_bmp);
        DeleteDC(mem_dc);
        ReleaseDC(target_hwnd, wnd_dc);
        return false;
    }

    BOOL captured = PrintWindow(target_hwnd, mem_dc, PW_CLIENTONLY | PW_RENDERFULLCONTENT);
    if (!captured) {
        captured = PrintWindow(target_hwnd, mem_dc, PW_CLIENTONLY);
    }
    GdiFlush();

    const BOOL print_window_ok = captured;
    if (!captured || IsDib24AllBlack(static_cast<const BYTE*>(dib_bits), width, height, row_stride)) {
        BOOL blt_ok = FALSE;
        POINT origin = { 0, 0 };
        if (ClientToScreen(target_hwnd, &origin)) {
            HDC screen_dc = GetDC(nullptr);
            if (screen_dc) {
                if (BitBlt(mem_dc, 0, 0, width, height, screen_dc, origin.x, origin.y, SRCCOPY | CAPTUREBLT)) {
                    blt_ok = TRUE;
                }
                ReleaseDC(nullptr, screen_dc);
            }
        }
        if (!blt_ok) {
            blt_ok = BitBlt(mem_dc, 0, 0, width, height, wnd_dc, 0, 0, SRCCOPY);
        }
        GdiFlush();
        captured = (blt_ok || print_window_ok) ? TRUE : FALSE;
    }

    bool saved = false;
    std::wstring file_path;
    if (captured) {
        BITMAPFILEHEADER bfh = {};
        bfh.bfType = 0x4D42; // "BM"
        bfh.bfOffBits = static_cast<DWORD>(header_bytes);
        bfh.bfSize = bfh.bfOffBits + image_size;

        HANDLE hfile = INVALID_HANDLE_VALUE;
        for (unsigned suffix = 0; suffix < 1000; ++suffix) {
            file_path = (suffix == 0)
                            ? (base_path + L".bmp")
                            : (base_path + L"_" + std::to_wstring(suffix) + L".bmp");
            hfile = CreateFileW(
                file_path.c_str(),
                GENERIC_WRITE,
                0,
                nullptr,
                CREATE_NEW,
                FILE_ATTRIBUTE_NORMAL,
                nullptr);
            if (hfile != INVALID_HANDLE_VALUE) {
                break;
            }
            if (GetLastError() != ERROR_FILE_EXISTS) {
                break;
            }
        }

        if (hfile != INVALID_HANDLE_VALUE) {
            saved = WriteAllBytes(hfile, &bfh, sizeof(bfh)) &&
                    WriteAllBytes(hfile, &bmi.bmiHeader, sizeof(bmi.bmiHeader)) &&
                    WriteAllBytes(hfile, dib_bits, image_size);
            CloseHandle(hfile);
            if (!saved) {
                DeleteFileW(file_path.c_str());
            }
        }
    }

    SelectObject(mem_dc, old_bmp);
    DeleteObject(dib_bmp);
    DeleteDC(mem_dc);
    ReleaseDC(target_hwnd, wnd_dc);

    if (saved) {
        out_saved_path = file_path;
    }
    return saved;
}

bool ToggleProcessMute() {
    ScopedAtomicFlagGuard reentrancy_guard(g_mute_toggle_in_progress);
    if (!reentrancy_guard.Acquired()) {
        return false;
    }

    bool current_muted = false;
    {
        ScopedSrwLockShared lock(g_mute_lock);
        current_muted = g_process_muted;
    }

    auto record_probe_failure = []() {
        ScopedSrwLockExclusive lock(g_mute_lock);
        g_process_mute_synced = false;
        g_has_mute_probe_failed = true;
        g_last_mute_probe_fail_tick = GetTickCount64();
    };

    ComInitGuard com_guard;
    if (!com_guard.Ok()) {
        record_probe_failure();
        return false;
    }

    ComPtr<IMMDeviceEnumerator> enumerator;
    HRESULT hr = CoCreateInstance(
        kClsidMMDeviceEnumerator,
        nullptr,
        CLSCTX_ALL,
        kIidIMMDeviceEnumerator,
        reinterpret_cast<void**>(enumerator.Put()));
    if (FAILED(hr) || !enumerator) {
        record_probe_failure();
        return false;
    }

    const DWORD current_pid = GetCurrentProcessId();
    bool probed_muted = false;
    const bool probed = ProbeProcessAudioMuteStateWithEnumerator(
        enumerator.Get(), current_pid, true, probed_muted);
    if (probed) {
        current_muted = probed_muted;
    }

    const bool next_muted = !current_muted;
    bool applied_muted = current_muted;
    const bool ok = SetProcessAudioMuteWithEnumerator(
        enumerator.Get(), current_pid, next_muted, applied_muted);

    {
        ScopedSrwLockExclusive lock(g_mute_lock);
        if (ok || probed) {
            g_process_muted = applied_muted;
            g_process_mute_synced = true;
            g_has_mute_probe_failed = false;
        } else {
            g_process_mute_synced = false;
            g_has_mute_probe_failed = true;
            g_last_mute_probe_fail_tick = GetTickCount64();
        }
    }
    return ok;
}

bool IsProcessMuted() {
    bool synced = false;
    bool cached = false;
    bool in_cooldown = false;
    {
        ScopedSrwLockShared lock(g_mute_lock);
        synced = g_process_mute_synced;
        cached = g_process_muted;
        if (!synced && g_has_mute_probe_failed) {
            const ULONGLONG now_tick = GetTickCount64();
            if (now_tick < g_last_mute_probe_fail_tick ||
                (now_tick - g_last_mute_probe_fail_tick) < kMuteProbeRetryCooldownMs) {
                in_cooldown = true;
            }
        }
    }
    if (synced || in_cooldown) {
        return cached;
    }

    bool probed_muted = false;
    const bool probed_ok = ProbeProcessAudioMuteStateWasapi(probed_muted);

    ScopedSrwLockExclusive lock(g_mute_lock);
    if (!g_process_mute_synced) {
        if (probed_ok) {
            g_process_muted = probed_muted;
            g_process_mute_synced = true;
            g_has_mute_probe_failed = false;
        } else {
            g_has_mute_probe_failed = true;
            g_last_mute_probe_fail_tick = GetTickCount64();
        }
    }
    return g_process_muted;
}

bool TrimProcessMemory() {
    HeapCompact(GetProcessHeap(), 0);
    return SetProcessWorkingSetSize(
               GetCurrentProcess(),
               static_cast<SIZE_T>(-1),
               static_cast<SIZE_T>(-1)) != FALSE;
}

bool ClearSessionCacheSafe(HWND parent_hwnd) {
    (void)parent_hwnd;

    constexpr DWORD kMaxCacheEntryBufBytes = 2u * 1024u * 1024u; // 2 MiB OOM cap
    DWORD buf_size = 4096;
    std::vector<BYTE> buffer(buf_size);
    auto* entry = reinterpret_cast<LPINTERNET_CACHE_ENTRY_INFOW>(buffer.data());

    // Filter strictly to NORMAL_CACHE_ENTRY at the WinINet layer to skip cookies/history
    // and avoid hitting the enumeration cap before reaching 4399 cache files.
    HANDLE h_enum = FindFirstUrlCacheEntryExW(
        nullptr, 0, NORMAL_CACHE_ENTRY, 0, entry, &buf_size, nullptr, nullptr, nullptr);
    if (!h_enum) {
        const DWORD err = GetLastError();
        if (err == ERROR_NO_MORE_ITEMS) {
            return true;
        }
        if (err == ERROR_INSUFFICIENT_BUFFER && buf_size > 0 && buf_size <= kMaxCacheEntryBufBytes) {
            buffer.resize(buf_size);
            entry = reinterpret_cast<LPINTERNET_CACHE_ENTRY_INFOW>(buffer.data());
            h_enum = FindFirstUrlCacheEntryExW(
                nullptr, 0, NORMAL_CACHE_ENTRY, 0, entry, &buf_size, nullptr, nullptr, nullptr);
            if (!h_enum) {
                return GetLastError() == ERROR_NO_MORE_ITEMS;
            }
        } else {
            return false;
        }
    }

    UrlCacheEnumGuard enum_guard(h_enum);

    std::vector<std::wstring> targets;
    constexpr size_t kMaxCacheEntries = 50000;
    bool enum_ok = true;

    for (size_t scanned = 0; scanned < kMaxCacheEntries; ++scanned) {
        entry = reinterpret_cast<LPINTERNET_CACHE_ENTRY_INFOW>(buffer.data());
        const bool is_cookie_or_history =
            (entry->CacheEntryType & (COOKIE_CACHE_ENTRY | URLHISTORY_CACHE_ENTRY)) != 0;

        if (!is_cookie_or_history && entry->lpszSourceUrlName != nullptr) {
            if (c499::Is4399CacheUrl(entry->lpszSourceUrlName)) {
                targets.emplace_back(entry->lpszSourceUrlName);
            }
        }

        if (scanned + 1 >= kMaxCacheEntries) {
            break;
        }

        buf_size = static_cast<DWORD>(buffer.size());
        if (!FindNextUrlCacheEntryExW(
                enum_guard.Get(), entry, &buf_size, nullptr, nullptr, nullptr)) {
            const DWORD err = GetLastError();
            if (err == ERROR_NO_MORE_ITEMS) {
                break;
            }
            if (err == ERROR_INSUFFICIENT_BUFFER && buf_size > 0 && buf_size <= kMaxCacheEntryBufBytes) {
                buffer.resize(buf_size);
                entry = reinterpret_cast<LPINTERNET_CACHE_ENTRY_INFOW>(buffer.data());
                if (!FindNextUrlCacheEntryExW(
                        enum_guard.Get(), entry, &buf_size, nullptr, nullptr, nullptr)) {
                    if (GetLastError() != ERROR_NO_MORE_ITEMS) {
                        enum_ok = false;
                    }
                    break;
                }
            } else {
                enum_ok = false;
                break;
            }
        }
    }

    // Close the URL cache enumeration handle before deleting entries.
    enum_guard.Close();

    for (const auto& url : targets) {
        DeleteUrlCacheEntryW(url.c_str());
    }

    return enum_ok;
}

bool CreateDesktopShortcut(const GameEntry& game, std::wstring& out_lnk_path) {
    out_lnk_path.clear();

    const std::wstring desktop_dir = GetDesktopDirectory();
    if (desktop_dir.empty()) {
        return false;
    }

    ComInitGuard com_guard;
    if (!com_guard.Ok()) {
        return false;
    }

    std::wstring exe_path;
    {
        constexpr DWORD kMaxModulePathLen = 32768;
        DWORD buf_len = MAX_PATH;
        while (buf_len <= kMaxModulePathLen) {
            std::vector<wchar_t> module_buf(buf_len, L'\0');
            SetLastError(ERROR_SUCCESS);
            const DWORD module_len = GetModuleFileNameW(nullptr, module_buf.data(), buf_len);
            if (module_len == 0) {
                break;
            }
            if (module_len < buf_len && GetLastError() != ERROR_INSUFFICIENT_BUFFER) {
                exe_path.assign(module_buf.data(), module_len);
                break;
            }
            if (buf_len >= kMaxModulePathLen) {
                break;
            }
            buf_len = (buf_len <= kMaxModulePathLen / 2) ? (buf_len * 2) : kMaxModulePathLen;
        }
    }
    if (exe_path.empty()) {
        exe_path = GetExeDir();
        if (!exe_path.empty() && exe_path.back() != L'\\' && exe_path.back() != L'/') {
            exe_path.push_back(L'\\');
        }
        exe_path += L"Clean4399Launcher.exe";
    }

    const std::wstring guard_exe = GetEnvVarWideRaw(L"CLEAN4399_GUARD_EXE");
    const std::wstring guard_dir = GetEnvVarWide(L"CLEAN4399_GUARD_DIR");
    const std::wstring cold_storage_flag = GetEnvVarWideRaw(L"CLEAN4399_COLD_STORAGE");

    std::wstring target_exe = exe_path;
    std::wstring work_dir = GetExeDir();
    if (!guard_exe.empty() && IsRegularFilePath(guard_exe)) {
        target_exe = guard_exe;
        work_dir = (!guard_dir.empty() && IsDirectoryPath(guard_dir))
                       ? guard_dir
                       : GetParentDirectory(guard_exe);
    }

    const std::wstring arguments = L"--play " + std::to_wstring(game.id);
    const std::wstring description = game.name.empty() ? std::wstring(APP_NAME) : game.name;
    const std::wstring safe_name = SanitizeFileName(game.name, L"4399Game_" + std::to_wstring(game.id));

    std::wstring lnk_path = desktop_dir;
    if (!lnk_path.empty() && lnk_path.back() != L'\\' && lnk_path.back() != L'/') {
        lnk_path.push_back(L'\\');
    }
    lnk_path += safe_name + L".lnk";

    const bool lnk_existed_before = IsRegularFilePath(lnk_path);

    ComPtr<IShellLinkW> shell_link;
    HRESULT hr = CoCreateInstance(
        CLSID_ShellLink,
        nullptr,
        CLSCTX_INPROC_SERVER,
        IID_IShellLinkW,
        reinterpret_cast<void**>(shell_link.Put()));
    if (FAILED(hr) || !shell_link) {
        return false;
    }

    bool ok = false;
    if (SUCCEEDED(shell_link->SetPath(target_exe.c_str())) &&
        SUCCEEDED(shell_link->SetArguments(arguments.c_str())) &&
        SUCCEEDED(shell_link->SetDescription(description.c_str()))) {

        if (!work_dir.empty()) {
            shell_link->SetWorkingDirectory(work_dir.c_str());
        }

        const std::wstring icon_path = GetIconPathForGame(game);
        const bool has_valid_icon = IsRegularFilePath(icon_path);
        const bool is_cold_storage = (cold_storage_flag == L"1");
        const bool need_persist_icon =
            is_cold_storage || (has_valid_icon && IsPathUnderTempDirectory(icon_path));

        std::wstring final_icon_path = target_exe;
        if (has_valid_icon) {
            if (need_persist_icon) {
                const std::wstring app_data_dir = GetAppDataDir();
                if (!app_data_dir.empty()) {
                    std::wstring persist_dir = app_data_dir;
                    if (persist_dir.back() != L'\\' && persist_dir.back() != L'/') {
                        persist_dir.push_back(L'\\');
                    }
                    persist_dir += L"shortcut_icons";
                    if (!IsPathUnderTempDirectory(app_data_dir) &&
                        !IsPathUnderTempDirectory(persist_dir) &&
                        EnsureDirectoryRecursive(persist_dir)) {
                        const size_t slash_pos = icon_path.find_last_of(L"\\/");
                        std::wstring icon_file_name = (slash_pos == std::wstring::npos)
                                                          ? icon_path
                                                          : icon_path.substr(slash_pos + 1);
                        if (icon_file_name.size() < 4 ||
                            CompareStringOrdinal(icon_file_name.c_str() + icon_file_name.size() - 4, 4,
                                                 L".ico", 4, TRUE) != CSTR_EQUAL) {
                            icon_file_name = L"game_" + std::to_wstring(game.id) + L".ico";
                        }
                        const std::wstring persistent_ico = persist_dir + L"\\" + icon_file_name;
                        const bool same_path =
                            CompareStringOrdinal(icon_path.c_str(), -1, persistent_ico.c_str(), -1, TRUE) == CSTR_EQUAL;
                        if (!same_path) {
                            static_cast<void>(CopyFileW(icon_path.c_str(), persistent_ico.c_str(), FALSE));
                        }
                        if (IsNonEmptyRegularFilePath(persistent_ico)) {
                            final_icon_path = persistent_ico;
                        }
                    }
                }
            } else {
                final_icon_path = icon_path;
            }
        }
        shell_link->SetIconLocation(final_icon_path.c_str(), 0);

        ComPtr<IPersistFile> persist_file;
        hr = shell_link->QueryInterface(IID_IPersistFile, reinterpret_cast<void**>(persist_file.Put()));
        if (SUCCEEDED(hr) && persist_file) {
            if (SUCCEEDED(persist_file->Save(lnk_path.c_str(), TRUE))) {
                ok = true;
            }
        }
    }

    if (ok) {
        if (!lnk_existed_before) {
            SHChangeNotify(SHCNE_CREATE, SHCNF_PATHW | SHCNF_FLUSHNOWAIT, lnk_path.c_str(), nullptr);
        }
        SHChangeNotify(SHCNE_UPDATEITEM, SHCNF_PATHW | SHCNF_FLUSHNOWAIT, lnk_path.c_str(), nullptr);
        out_lnk_path = lnk_path;
    }
    return ok;
}

bool OpenExternalUrl(HWND owner, const std::wstring& url, std::wstring* out_error) {
    if (out_error != nullptr) {
        out_error->clear();
    }

    if (!IsValidExternalHttpUrl(url)) {
        if (out_error != nullptr) {
            *out_error = L"无效的外部网址，仅支持 http:// 或 https:// 链接。";
        }
        return false;
    }

    ComInitGuard com_guard;

    struct ShellExecuteFailureInfo {
        DWORD win32_error = ERROR_SUCCESS;
        INT_PTR hinst_app = 0;
        bool has_exit_code = false;
        DWORD exit_code = 0;
    };

    auto format_shell_failure = [](const ShellExecuteFailureInfo& info) -> std::wstring {
        if (info.has_exit_code) {
            return L"子进程异常退出，退出码 " + std::to_wstring(info.exit_code);
        }
        if (info.win32_error != ERROR_SUCCESS) {
            return L"错误码 " + std::to_wstring(info.win32_error);
        }
        if (info.hinst_app > 0 && info.hinst_app <= 32) {
            switch (static_cast<int>(info.hinst_app)) {
                case SE_ERR_FNF:
                    return L"未找到关联程序（Shell 状态码 2）";
                case SE_ERR_PNF:
                    return L"路径无效（Shell 状态码 3）";
                case SE_ERR_ACCESSDENIED:
                    return L"拒绝访问（Shell 状态码 5）";
                case SE_ERR_OOM:
                    return L"内存不足（Shell 状态码 8）";
                case SE_ERR_SHARE:
                    return L"共享冲突（Shell 状态码 26）";
                case SE_ERR_ASSOCINCOMPLETE:
                    return L"默认浏览器关联不完整（Shell 状态码 27）";
                case SE_ERR_DDETIMEOUT:
                    return L"DDE 请求超时（Shell 状态码 28）";
                case SE_ERR_DDEFAIL:
                    return L"DDE 通信失败（Shell 状态码 29）";
                case SE_ERR_DDEBUSY:
                    return L"DDE 正忙（Shell 状态码 30）";
                case SE_ERR_NOASSOC:
                    return L"未配置默认浏览器关联（Shell 状态码 31）";
                case SE_ERR_DLLNOTFOUND:
                    return L"缺少关联组件 DLL（Shell 状态码 32）";
                default:
                    return L"Shell 状态码 " + std::to_wstring(static_cast<long long>(info.hinst_app));
            }
        }
        return L"未知错误（错误码 0，Shell 状态码 " +
               std::to_wstring(static_cast<long long>(info.hinst_app)) + L"）";
    };

    auto try_shell_execute = [owner, &url](bool check_immediate_exit,
                                           ShellExecuteFailureInfo& out_fail) -> bool {
        out_fail = {};
        const std::wstring safe_cwd = ResolveSafeExternalWorkingDirectory(L"");

        SHELLEXECUTEINFOW sei = {};
        sei.cbSize = sizeof(sei);
        sei.fMask = SEE_MASK_NOASYNC | SEE_MASK_FLAG_NO_UI |
                    (check_immediate_exit ? SEE_MASK_NOCLOSEPROCESS : 0u);
        sei.hwnd = owner;
        sei.lpVerb = L"open";
        sei.lpFile = url.c_str();
        sei.lpDirectory = safe_cwd.empty() ? nullptr : safe_cwd.c_str();
        sei.nShow = SW_SHOWNORMAL;

        SetLastError(ERROR_SUCCESS);
        const BOOL exec_ok = ShellExecuteExW(&sei);
        const DWORD last_err = GetLastError();
        const INT_PTR hinst_val = reinterpret_cast<INT_PTR>(sei.hInstApp);
        if (exec_ok == FALSE || hinst_val <= 32) {
            if (sei.hProcess != nullptr) {
                CloseHandle(sei.hProcess);
            }
            out_fail.win32_error = last_err;
            out_fail.hinst_app = hinst_val;
            return false;
        }
        if (sei.hProcess != nullptr) {
            bool abnormal_exit = false;
            DWORD exit_code = 0;
            if (check_immediate_exit) {
                const DWORD wait_res = WaitForSingleObject(sei.hProcess, 80);
                if (wait_res == WAIT_OBJECT_0 &&
                    GetExitCodeProcess(sei.hProcess, &exit_code) != FALSE &&
                    exit_code != 0) {
                    abnormal_exit = true;
                }
            }
            CloseHandle(sei.hProcess);
            if (abnormal_exit) {
                out_fail.has_exit_code = true;
                out_fail.exit_code = exit_code;
                return false;
            }
        }
        return true;
    };

    BOOL in_job = FALSE;
    const bool process_in_job =
        (IsProcessInJob(GetCurrentProcess(), nullptr, &in_job) != FALSE && in_job != FALSE);
    const bool has_guard_env =
        !GetEnvVarWideRaw(L"CLEAN4399_GUARD_EXE").empty() ||
        !GetEnvVarWideRaw(L"CLEAN4399_ORIG_TEMP").empty();
    const bool is_in_guard_sandbox = process_in_job && has_guard_env;

    DWORD default_browser_err = ERROR_SUCCESS;
    ShellExecuteFailureInfo shell_fail = {};
    bool found_fallback_browser = false;
    DWORD fallback_err = ERROR_SUCCESS;

    if (is_in_guard_sandbox) {
        if (TryOpenUrlWithDefaultBrowserBreakaway(url, &default_browser_err)) {
            return true;
        }
        if (TryOpenUrlWithFallbackBrowsers(url, found_fallback_browser, fallback_err)) {
            return true;
        }
        if (try_shell_execute(true, shell_fail)) {
            return true;
        }
    } else {
        if (try_shell_execute(false, shell_fail)) {
            return true;
        }
        if (TryOpenUrlWithFallbackBrowsers(url, found_fallback_browser, fallback_err)) {
            return true;
        }
    }

    std::wstring msg = L"无法自动打开外部浏览器，请手动复制以下网址到浏览器中打开：\n\n";
    msg += url;
    if (is_in_guard_sandbox) {
        msg += L"\n\n失败详情：Job 沙箱内默认浏览器 Breakaway 启动失败（错误码 ";
        msg += std::to_wstring(default_browser_err);
        msg += L"）";
        if (found_fallback_browser) {
            msg += L"，回退启动 Edge / Chrome 未成功（错误码 ";
            msg += std::to_wstring(fallback_err);
            msg += L"）";
        } else {
            msg += L"，未在注册表或常见目录找到 Edge / Chrome";
        }
        msg += L"，末级 ShellExecuteExW 兜底亦失败（";
        msg += format_shell_failure(shell_fail);
        msg += L"）。";
    } else {
        msg += L"\n\n失败详情：系统默认浏览器启动失败（";
        msg += format_shell_failure(shell_fail);
        msg += L"）";
        if (found_fallback_browser) {
            msg += L"，回退启动 Edge / Chrome 也未成功（错误码 ";
            msg += std::to_wstring(fallback_err);
            msg += L"）。";
        } else {
            msg += L"，且未在系统注册表或常见安装目录找到 Microsoft Edge 或 Google Chrome。";
        }
    }

    if (out_error != nullptr) {
        *out_error = msg;
    }
    if (owner != nullptr) {
        MessageBoxW(owner, msg.c_str(), APP_NAME, MB_OK | MB_ICONWARNING);
    }

    return false;
}


bool IsAllowedBrowserExecutablePath(const std::wstring& exe_path) {
    return IsAllowedBrowserExecutablePathImpl(exe_path);
}

} // namespace clean4399
