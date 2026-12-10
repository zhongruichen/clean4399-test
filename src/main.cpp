#include "common.h"
#include "config.h"
#include "credential_store.h"
#include "flash_isolator.h"
#include "game_window.h"
#include "launcher_ui.h"
#include "resource.h"
#include "url_4399_common.h"

#include <commctrl.h>
#include <ole2.h>
#include <shellapi.h>

#include <cerrno>
#include <climits>
#include <cwchar>
#include <exception>
#include <string_view>

#ifndef LOAD_LIBRARY_SEARCH_SYSTEM32
#define LOAD_LIBRARY_SEARCH_SYSTEM32 0x00000800
#endif

namespace {

constexpr const wchar_t* kLauncherSingleInstanceMutex =
    L"Local\\Clean4399_LauncherUiSingleInstance";
constexpr size_t kMaxCommandLineUrlLen = 2048;

// Crash-safe SEH fallback: zero heap allocations, skips Win32 APIs on stack overflow,
// and wipes tracked clipboard secrets even after the Account Manager dialog has closed.
LONG WINAPI UnhandledExceptionClipboardFilter(EXCEPTION_POINTERS* ep) {
    if (ep && ep->ExceptionRecord &&
        ep->ExceptionRecord->ExceptionCode == EXCEPTION_STACK_OVERFLOW) {
        return EXCEPTION_CONTINUE_SEARCH;
    }
    clean4399::EmergencyClearClipboardIfOursNoAlloc();
    HWND owner = GetClipboardOwner();
    if (owner != nullptr) {
        DWORD owner_pid = 0;
        GetWindowThreadProcessId(owner, &owner_pid);
        if (owner_pid == GetCurrentProcessId()) {
            if (OpenClipboard(nullptr)) {
                EmptyClipboard();
                CloseClipboard();
            }
        }
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

template <typename Fn>
Fn LoadProc(HMODULE mod, const char* name) {
    return reinterpret_cast<Fn>(reinterpret_cast<void*>(GetProcAddress(mod, name)));
}

// Hardens default DLL search order against sideloading from the current/application directory.
void HardenDllSearchOrder() {
    HMODULE kernel32 = GetModuleHandleW(L"kernel32.dll");
    if (!kernel32) {
        return;
    }
    using SetDefaultDllDirectoriesFn = BOOL(WINAPI*)(DWORD);
    auto set_dirs = LoadProc<SetDefaultDllDirectoriesFn>(
        kernel32, "SetDefaultDllDirectories");
    if (set_dirs && set_dirs(LOAD_LIBRARY_SEARCH_SYSTEM32)) {
        return;
    }
    // Fallback for older Windows 7 builds without SetDefaultDllDirectories (KB2533623).
    using SetDllDirectoryWFn = BOOL(WINAPI*)(LPCWSTR);
    auto set_dll_dir = LoadProc<SetDllDirectoryWFn>(
        kernel32, "SetDllDirectoryW");
    if (set_dll_dir) {
        set_dll_dir(L"");
    }
}

// Dynamically enables the highest supported DPI awareness without requiring
// newer Windows DLL imports at link/load time.
void EnableDpiAwareness() {
    HMODULE user32 = GetModuleHandleW(L"user32.dll");
    if (user32) {
        using SetProcessDpiAwarenessContextFn = BOOL(WINAPI*)(HANDLE);
        auto set_ctx = LoadProc<SetProcessDpiAwarenessContextFn>(
            user32, "SetProcessDpiAwarenessContext");
        if (set_ctx) {
            // DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2 == (HANDLE)-4
            // ERROR_ACCESS_DENIED means the process DPI awareness is already set (e.g. via manifest).
            SetLastError(ERROR_SUCCESS);
            if (set_ctx(reinterpret_cast<HANDLE>(-4)) ||
                GetLastError() == ERROR_ACCESS_DENIED) {
                return;
            }
            // Fallback to DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE == (HANDLE)-3
            SetLastError(ERROR_SUCCESS);
            if (set_ctx(reinterpret_cast<HANDLE>(-3)) ||
                GetLastError() == ERROR_ACCESS_DENIED) {
                return;
            }
        }
    }

    HMODULE shcore = LoadLibraryExW(L"shcore.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
    if (shcore) {
        using SetProcessDpiAwarenessFn = HRESULT(WINAPI*)(int);
        auto set_awareness = LoadProc<SetProcessDpiAwarenessFn>(
            shcore, "SetProcessDpiAwareness");
        if (set_awareness) {
            // PROCESS_PER_MONITOR_DPI_AWARE == 2
            HRESULT hr = set_awareness(2);
            if (SUCCEEDED(hr) || hr == E_ACCESSDENIED) {
                FreeLibrary(shcore);
                return;
            }
        }
        FreeLibrary(shcore);
    }

    if (user32) {
        using SetProcessDPIAwareFn = BOOL(WINAPI*)();
        auto set_legacy = LoadProc<SetProcessDPIAwareFn>(
            user32, "SetProcessDPIAware");
        if (set_legacy) {
            set_legacy();
        }
    }
}

class ScopedHandle {
public:
    explicit ScopedHandle(HANDLE h = nullptr) noexcept
        : handle_(IsValidHandle(h) ? h : nullptr) {}
    ~ScopedHandle() noexcept { Reset(); }

    ScopedHandle(const ScopedHandle&) = delete;
    ScopedHandle& operator=(const ScopedHandle&) = delete;

    void Reset(HANDLE h = nullptr) noexcept {
        if (handle_ == h) {
            return;
        }
        if (IsValidHandle(handle_)) {
            CloseHandle(handle_);
        }
        handle_ = IsValidHandle(h) ? h : nullptr;
    }

    HANDLE Get() const noexcept { return handle_; }
    bool IsValid() const noexcept { return IsValidHandle(handle_); }

private:
    static bool IsValidHandle(HANDLE h) noexcept {
        return h != nullptr && h != INVALID_HANDLE_VALUE;
    }

    HANDLE handle_ = nullptr;
};

template <typename T>
class ScopedLocalPtr {
public:
    explicit ScopedLocalPtr(T* ptr = nullptr) noexcept : ptr_(ptr) {}
    ~ScopedLocalPtr() noexcept {
        if (ptr_) {
            LocalFree(ptr_);
        }
    }

    ScopedLocalPtr(const ScopedLocalPtr&) = delete;
    ScopedLocalPtr& operator=(const ScopedLocalPtr&) = delete;

    T* Get() const noexcept { return ptr_; }

private:
    T* ptr_ = nullptr;
};

// RAII guard to guarantee pending clipboard secret cleanup always executes on exit.
class ClipboardCleanupGuard {
public:
    ClipboardCleanupGuard() = default;
    ~ClipboardCleanupGuard() {
        try {
            clean4399::FlushPendingClipboardClear();
        } catch (...) {
        }
    }

    ClipboardCleanupGuard(const ClipboardCleanupGuard&) = delete;
    ClipboardCleanupGuard& operator=(const ClipboardCleanupGuard&) = delete;
};

// RAII guard to guarantee OleUninitialize() is called symmetrically on exit.
class OleInitializer {
public:
    OleInitializer() {
        HRESULT hr = OleInitialize(nullptr);
        initialized_ = SUCCEEDED(hr);
    }

    ~OleInitializer() {
        if (initialized_) {
            OleUninitialize();
        }
    }

    OleInitializer(const OleInitializer&) = delete;
    OleInitializer& operator=(const OleInitializer&) = delete;

    bool IsInitialized() const { return initialized_; }

private:
    bool initialized_ = false;
};

// RAII guard to activate process-private Flash ActiveX registration + session IE features
// strictly when entering game window mode, and tear them down cleanly before OleUninitialize().
class PrivateFlashGuard {
public:
    PrivateFlashGuard() {
        clean4399::InitSessionIeFeatures();
        clean4399::InitPrivateFlash(status_);
    }

    ~PrivateFlashGuard() {
        try {
            clean4399::ShutdownPrivateFlash();
        } catch (...) {
        }
        try {
            clean4399::ShutdownSessionIeFeatures();
        } catch (...) {
        }
    }

    PrivateFlashGuard(const PrivateFlashGuard&) = delete;
    PrivateFlashGuard& operator=(const PrivateFlashGuard&) = delete;

    const clean4399::FlashStatus& Status() const { return status_; }

private:
    clean4399::FlashStatus status_;
};

void BringExistingLauncherToFront() {
    // Primary lookup by exact main window class name (matches regardless of versioned window title).
    HWND existing = FindWindowW(clean4399::kLauncherMainWindowClass, nullptr);
    if (!existing) {
        std::wstring versioned_title =
            std::wstring(clean4399::APP_NAME) + L" v" + clean4399::APP_VERSION;
        existing = FindWindowW(nullptr, versioned_title.c_str());
    }
    if (existing) {
        HWND target = GetLastActivePopup(existing);
        if (!target) {
            target = existing;
        }
        if (IsIconic(existing)) {
            ShowWindow(existing, SW_RESTORE);
        } else {
            ShowWindow(existing, SW_SHOW);
        }
        if (target != existing && IsIconic(target)) {
            ShowWindow(target, SW_RESTORE);
        }
        SetForegroundWindow(target);
    }
}

bool AcquireLauncherSingleInstance(ScopedHandle& out_mutex) {
    SetLastError(ERROR_SUCCESS);
    HANDLE mutex = CreateMutexW(nullptr, FALSE, kLauncherSingleInstanceMutex);
    DWORD err = GetLastError();
    if (mutex) {
        out_mutex.Reset(mutex);
        if (err == ERROR_ALREADY_EXISTS) {
            BringExistingLauncherToFront();
            return false;
        }
    } else if (err == ERROR_ACCESS_DENIED) {
        // Another instance (e.g. elevated) already owns the named mutex.
        BringExistingLauncherToFront();
        return false;
    }
    return true;
}

bool ParsePositiveInt(const wchar_t* text, int& out_value) {
    if (!text || *text == L'\0') {
        return false;
    }
    // Strictly require ASCII digits only (reject leading whitespace, signs, or non-ASCII digits).
    for (const wchar_t* p = text; *p != L'\0'; ++p) {
        if (*p < L'0' || *p > L'9') {
            return false;
        }
    }
    errno = 0;
    wchar_t* end_ptr = nullptr;
    unsigned long val = wcstoul(text, &end_ptr, 10);
    if (errno == ERANGE || end_ptr == text || *end_ptr != L'\0' || val == 0) {
        return false;
    }
    if (val > static_cast<unsigned long>(INT_MAX)) {
        return false;
    }
    out_value = static_cast<int>(val);
    return true;
}

bool IsAsciiAlphaNum(wchar_t ch) {
    return (ch >= L'0' && ch <= L'9') ||
           (ch >= L'A' && ch <= L'Z') ||
           (ch >= L'a' && ch <= L'z');
}

bool ExtractValidatedHttpUrlHost(const wchar_t* url, std::wstring_view& out_host) {
    out_host = {};
    if (!url || url[0] == L'\0') {
        return false;
    }

    size_t prefix_len = 0;
    if (_wcsnicmp(url, L"http://", 7) == 0) {
        prefix_len = 7;
    } else if (_wcsnicmp(url, L"https://", 8) == 0) {
        prefix_len = 8;
    } else {
        return false;
    }

    // Reject control characters, whitespace, and excessively long URLs.
    size_t len = 0;
    for (const wchar_t* p = url; *p != L'\0'; ++p) {
        ++len;
        if (len > kMaxCommandLineUrlLen) {
            return false;
        }
        if (*p <= 0x20 || *p == 0x7F) {
            return false;
        }
    }

    // Validate authority/host section up to '/', '?', '#', or end-of-string.
    const wchar_t* auth_start = url + prefix_len;
    const wchar_t* auth_end = auth_start;
    while (*auth_end != L'\0' && *auth_end != L'/' && *auth_end != L'?' && *auth_end != L'#') {
        if (*auth_end == L'@' || *auth_end == L'\\') {
            return false;
        }
        ++auth_end;
    }
    if (auth_end == auth_start) {
        return false;
    }

    const wchar_t* host_end = auth_end;
    const wchar_t* colon = nullptr;
    for (const wchar_t* p = auth_start; p < auth_end; ++p) {
        if (*p == L':') {
            if (colon != nullptr) {
                return false;
            }
            colon = p;
        }
    }
    if (colon != nullptr) {
        host_end = colon;
        const wchar_t* port_start = colon + 1;
        if (port_start == auth_end) {
            return false;
        }
        unsigned long port = 0;
        for (const wchar_t* p = port_start; p < auth_end; ++p) {
            if (*p < L'0' || *p > L'9') {
                return false;
            }
            port = port * 10 + static_cast<unsigned long>(*p - L'0');
            if (port > 65535UL) {
                return false;
            }
        }
        if (port == 0) {
            return false;
        }
    }

    const size_t host_len = static_cast<size_t>(host_end - auth_start);
    if (host_len == 0 || host_len > 253) {
        return false;
    }
    size_t label_len = 0;
    wchar_t prev_ch = L'\0';
    for (const wchar_t* p = auth_start; p < host_end; ++p) {
        const wchar_t ch = *p;
        if (ch == L'.') {
            if (label_len == 0 || label_len > 63 || prev_ch == L'-') {
                return false;
            }
            label_len = 0;
        } else if (IsAsciiAlphaNum(ch)) {
            ++label_len;
            if (label_len > 63) {
                return false;
            }
        } else if (ch == L'-') {
            if (label_len == 0) {
                return false;
            }
            ++label_len;
            if (label_len > 63) {
                return false;
            }
        } else {
            return false;
        }
        prev_ch = ch;
    }
    if (label_len == 0 || label_len > 63 || prev_ch == L'-') {
        return false;
    }
    out_host = std::wstring_view(auth_start, host_len);
    return true;
}

bool IsValidHttpUrl(const wchar_t* url) {
    std::wstring_view host;
    return ExtractValidatedHttpUrlHost(url, host);
}

bool IsInitialUrlAllowedForGame(const clean4399::GameEntry& target,
                                const std::wstring& initial_url) {
    if (initial_url.empty()) {
        return true;
    }
    std::wstring_view initial_host;
    if (!ExtractValidatedHttpUrlHost(initial_url.c_str(), initial_host)) {
        return false;
    }

    if (target.type == 1) {
        return c499::Is4399DomainHost(initial_host) &&
               c499::Is4399CacheUrl(initial_url.c_str());
    }
    if (target.type == 3) {
        const std::wstring* configured_urls[] = {
            &target.url,
            &target.real_url,
            &target.src,
        };
        for (const std::wstring* cfg_url : configured_urls) {
            if (!cfg_url || cfg_url->empty()) {
                continue;
            }
            std::wstring_view cfg_host;
            if (ExtractValidatedHttpUrlHost(cfg_url->c_str(), cfg_host) &&
                c499::EqualsAsciiCaseInsensitive(initial_host, cfg_host)) {
                return true;
            }
        }
        return false;
    }
    return false;
}

// Parses command line for "--play <id>" / "--play=<id>" and optional "--url <url>" / "--url=<url>".
bool ParsePlayArgsFromCommandLine(int& out_game_id, std::wstring& out_initial_url) {
    out_initial_url.clear();
    int argc = 0;
    ScopedLocalPtr<LPWSTR> argv_guard(CommandLineToArgvW(GetCommandLineW(), &argc));
    LPWSTR* argv = argv_guard.Get();
    if (!argv) {
        return false;
    }

    bool found = false;
    for (int i = 1; i < argc; ++i) {
        if (!argv[i]) {
            continue;
        }
        if (_wcsicmp(argv[i], L"--play") == 0) {
            if (i + 1 < argc && ParsePositiveInt(argv[i + 1], out_game_id)) {
                found = true;
                ++i;
            }
        } else if (_wcsnicmp(argv[i], L"--play=", 7) == 0) {
            if (ParsePositiveInt(argv[i] + 7, out_game_id)) {
                found = true;
            }
        } else if (_wcsicmp(argv[i], L"--url") == 0) {
            if (i + 1 < argc && argv[i + 1]) {
                const wchar_t* next_arg = argv[i + 1];
                // Never swallow a subsequent switch starting with "--".
                if (!(next_arg[0] == L'-' && next_arg[1] == L'-')) {
                    if (IsValidHttpUrl(next_arg)) {
                        out_initial_url = next_arg;
                    }
                    ++i;
                }
            }
        } else if (_wcsnicmp(argv[i], L"--url=", 6) == 0) {
            const wchar_t* val = argv[i] + 6;
            if (IsValidHttpUrl(val)) {
                out_initial_url = val;
            }
        }
    }

    return found;
}

} // namespace

int WINAPI wWinMain(HINSTANCE hInstance, HINSTANCE /*hPrevInstance*/,
                    LPWSTR /*lpCmdLine*/, int /*nCmdShow*/) {
    // 0. Harden DLL search order against sideloading before loading any optional system DLLs.
    HardenDllSearchOrder();

    // Register crash-safe SEH clipboard cleaner (zero heap allocations).
    SetUnhandledExceptionFilter(UnhandledExceptionClipboardFilter);

    // 1. Enable DPI awareness before creating any UI or controls.
    EnableDpiAwareness();

    ClipboardCleanupGuard clipboard_guard;
    int exit_code = 0;

    try {
        // 2. Determine launch mode early so duplicate Launcher UI instances exit before touching data.json.
        int play_id = 0;
        std::wstring initial_url;
        const bool has_play_arg = ParsePlayArgsFromCommandLine(play_id, initial_url);

        ScopedHandle launcher_ui_mutex;
        if (!has_play_arg) {
            if (!AcquireLauncherSingleInstance(launcher_ui_mutex)) {
                return 0;
            }
        }

        // 3. Initialize OLE (required for ActiveX / IWebBrowser2 hosting and shell dialogs).
        OleInitializer ole_guard;
        if (!ole_guard.IsInitialized()) {
            MessageBoxW(nullptr,
                        L"OLE 初始化失败，无法启动程序。",
                        clean4399::APP_NAME,
                        MB_OK | MB_ICONERROR);
            return 1;
        }

        // 4. Initialize Common Controls v6.
        INITCOMMONCONTROLSEX icc = {};
        icc.dwSize = sizeof(icc);
        icc.dwICC = ICC_WIN95_CLASSES | ICC_LISTVIEW_CLASSES |
                    ICC_BAR_CLASSES | ICC_STANDARD_CLASSES;
        InitCommonControlsEx(&icc);

        // 5. Load application settings and game catalog.
        const std::wstring data_dir = clean4399::GetDataDir();
        const std::wstring app_data_dir = clean4399::GetAppDataDir();
        if (!app_data_dir.empty()) {
            CreateDirectoryW(app_data_dir.c_str(), nullptr);
        }

        const std::wstring data_json_path = data_dir + L"\\data.json";
        const std::wstring recovery_json_path = clean4399::FindRecoveryJsonPath(data_dir);
        const std::wstring settings_ini_path = app_data_dir + L"\\settings.ini";

        clean4399::AppSettings settings;
        bool settings_lock_timeout = false;
        const bool settings_loaded_ok =
            clean4399::LoadAppSettings(settings_ini_path, settings, &settings_lock_timeout);
        const bool settings_has_baseline = settings_loaded_ok && !settings_lock_timeout;

        clean4399::GameCatalog catalog;
        bool catalog_lock_timeout = false;
        bool catalog_loaded = false;
        for (;;) {
            catalog = clean4399::GameCatalog{};
            catalog_lock_timeout = false;
            catalog_loaded =
                clean4399::LoadGameCatalog(data_json_path, catalog, &catalog_lock_timeout);
            if (!catalog_lock_timeout) {
                break;
            }
            const int retry_choice = MessageBoxW(
                nullptr,
                L"暂时无法加载游戏列表配置（data.json），可能原因包括：其他实例正在读写、杀毒软件短暂占用、文件权限不足或文件读取异常。\n\n"
                L"请稍候或检查文件权限后点击「重试」重新加载配置，或点击「取消」安全退出程序。",
                clean4399::APP_NAME,
                MB_RETRYCANCEL | MB_ICONWARNING);
            if (retry_choice != IDRETRY) {
                return 1;
            }
        }
        if (!catalog_loaded || catalog.games.empty()) {
            if (!recovery_json_path.empty()) {
                clean4399::RestoreGameCatalog(recovery_json_path, data_json_path, catalog);
            }
        }

        // 6. Route directly to RunGameWindow when "--play <id>" hits a known game;
        //    only initialize private Flash OCX + IE FeatureControl in game mode.
        if (has_play_arg) {
            auto it = catalog.games.find(play_id);
            if (it != catalog.games.end()) {
                if (!initial_url.empty() && !IsInitialUrlAllowedForGame(it->second, initial_url)) {
                    initial_url.clear();
                }
                PrivateFlashGuard flash_guard;
                exit_code = clean4399::RunGameWindow(hInstance, it->second, settings, initial_url);
            } else {
                if (!AcquireLauncherSingleInstance(launcher_ui_mutex)) {
                    return 0;
                }
                exit_code = clean4399::RunLauncherWindow(hInstance, catalog, settings);
            }
        } else {
            exit_code = clean4399::RunLauncherWindow(hInstance, catalog, settings);
        }

        // 7. Persist settings only if modified and loaded with a valid baseline.
        //    Skip automatic writeback when initial load failed or timed out on the
        //    cross-process lock so in-memory defaults do not overwrite settings.ini.
        if (settings.dirty && settings_has_baseline) {
            clean4399::SaveAppSettings(settings_ini_path, settings);
        }
    } catch (const std::exception&) {
        try {
            clean4399::FlushPendingClipboardClear();
        } catch (...) {
        }
        MessageBoxW(nullptr,
                    L"程序运行遇到未预期的异常，已安全退出。",
                    clean4399::APP_NAME,
                    MB_OK | MB_ICONERROR);
        exit_code = 1;
    } catch (...) {
        try {
            clean4399::FlushPendingClipboardClear();
        } catch (...) {
        }
        MessageBoxW(nullptr,
                    L"程序运行遇到严重异常，已安全退出。",
                    clean4399::APP_NAME,
                    MB_OK | MB_ICONERROR);
        exit_code = 1;
    }

    return exit_code;
}
