#include "game_window.h"
#include "flash_isolator.h"
#include "time_scale.h"

#include <commctrl.h>
#include <cmath>
#include "resource.h"
#include "browser_host.h"
#include "config.h"
#include "game_resolver.h"
#include "credential_store.h"
#include "game_tools.h"

#include <shellapi.h>
#include <algorithm>
#include <cwchar>
#include <cwctype>
#include <iterator>
#include <memory>
#include <string>

#ifndef WM_DPICHANGED
#define WM_DPICHANGED 0x02E0
#endif

namespace clean4399 {

namespace {

constexpr const wchar_t* kGameWindowClassName = L"Clean4399GameWindowClass";
constexpr const wchar_t* kTitleDialogClassName = L"Clean4399TitleInputDialogClass";

constexpr int kDefaultClientWidth = 950;
constexpr int kDefaultClientHeight = 600;
constexpr int kMinClientWidth = 480;
constexpr int kMinClientHeight = 360;

constexpr UINT_PTR kTimerFitAndProxy = 9001;
constexpr UINT_PTR kTimerResizeDebounce = 9002;

constexpr int kIdTitleEdit = 3001;
constexpr int kIdTitleOk = 3002;
constexpr int kIdTitleReset = 3003;
constexpr int kIdTitleCancel = 3004;

constexpr UINT WM_APP_DOCUMENT_COMPLETE = WM_APP + 2;
constexpr UINT WM_APP_LAUNCH_URL_RESOLVED = WM_APP + 101;
constexpr const wchar_t* kSpeedPanelClassName = L"Clean4399SpeedPanelClass";

constexpr int kIdSpdTrack    = 3101;
constexpr int kIdSpdEdit     = 3102;
constexpr int kIdSpdSpin     = 3103;
constexpr int kIdSpdApply    = 3104;
constexpr int kIdSpdPin      = 3105;
constexpr int kIdSpdHint     = 3106;
constexpr int kIdSpdPreset0  = 3110; // 7 built-in presets: 3110..3116
constexpr int kIdSpdFav0     = 3120; // up to 4 favorites: 3120..3123

struct AsyncResolveSharedState {
    CRITICAL_SECTION cs = {};
    uint64_t generation = 0;
    uint64_t active_gen = 0;
    std::wstring resolved_url;
    bool resolved_degraded = false;
    bool bypass_cache_after = false;
    bool ready = false;
    bool cancelled = false;
    int in_flight_count = 0;

    AsyncResolveSharedState() {
        InitializeCriticalSection(&cs);
    }
    ~AsyncResolveSharedState() {
        DeleteCriticalSection(&cs);
    }
    AsyncResolveSharedState(const AsyncResolveSharedState&) = delete;
    AsyncResolveSharedState& operator=(const AsyncResolveSharedState&) = delete;
};

struct GameWindowState {
    HINSTANCE hInstance = nullptr;
    HWND hwnd = nullptr;
    HMENU hMenu = nullptr;
    HICON hIconBig = nullptr;
    HICON hIconSmall = nullptr;
    bool ownsIconBig = false;
    bool ownsIconSmall = false;

    GameEntry game;
    AppSettings* settings = nullptr;
    std::wstring launch_url;
    bool launch_url_degraded = false;

    BrowserHost browser;
    bool browser_ready = false;
    int proxy_check_ticks = 0;
    int proxy_replace_resets = 0;
    int nav_cancel_retry_count = 0;
    int nav_cancel_retry_cooldown = 0;
    bool is_fullscreen = false;
    bool in_fullscreen_transition = false;
    bool fit_zoom_active = false;
    bool pending_zoom_resize = false;
    bool is_on_game_page = true;
    bool is_closing = false;
    bool is_sizing = false;
    bool entered_main_loop = false;
    bool resolve_in_flight = false;
    bool force_resolve_in_flight = false;
    uint64_t resolve_gen = 0;
    std::shared_ptr<AsyncResolveSharedState> resolve_state;
    int speed_tenths = 10; // 1..150 (0.1x..15.0x)
    HWND speed_panel = nullptr;
    HFONT speed_panel_font = nullptr;
    bool speed_panel_syncing = false;
    DWORD saved_style = 0;
    DWORD saved_ex_style = 0;
    WINDOWPLACEMENT saved_placement = {};

    ~GameWindowState() {
        if (speed_panel_font) {
            DeleteObject(speed_panel_font);
            speed_panel_font = nullptr;
        }
        if (ownsIconBig && hIconBig) {
            DestroyIcon(hIconBig);
            hIconBig = nullptr;
            ownsIconBig = false;
        }
        if (ownsIconSmall && hIconSmall) {
            DestroyIcon(hIconSmall);
            hIconSmall = nullptr;
            ownsIconSmall = false;
        }
    }
};

UINT GetWindowDpiSafe(HWND hwnd) {
    using GetDpiForWindowFn = UINT(WINAPI*)(HWND);
    static GetDpiForWindowFn pGetDpiForWindow = []() -> GetDpiForWindowFn {
        HMODULE hUser32 = GetModuleHandleW(L"user32.dll");
        if (!hUser32) {
            return nullptr;
        }
        return reinterpret_cast<GetDpiForWindowFn>(
            reinterpret_cast<void*>(GetProcAddress(hUser32, "GetDpiForWindow")));
    }();

    if (pGetDpiForWindow && hwnd) {
        UINT dpi = pGetDpiForWindow(hwnd);
        if (dpi >= 96) {
            return dpi;
        }
    }

    HDC hdc = GetDC(hwnd);
    if (hdc) {
        int dpi = GetDeviceCaps(hdc, LOGPIXELSX);
        ReleaseDC(hwnd, hdc);
        if (dpi >= 96) {
            return static_cast<UINT>(dpi);
        }
    }
    return 96;
}

BOOL AdjustWindowRectExForDpiSafe(RECT* lpRect, DWORD dwStyle, BOOL bMenu, DWORD dwExStyle, UINT dpi) {
    using AdjustWindowRectExForDpiFn = BOOL(WINAPI*)(LPRECT, DWORD, BOOL, DWORD, UINT);
    static AdjustWindowRectExForDpiFn pAdjustWindowRectExForDpi = []() -> AdjustWindowRectExForDpiFn {
        HMODULE hUser32 = GetModuleHandleW(L"user32.dll");
        if (!hUser32) {
            return nullptr;
        }
        return reinterpret_cast<AdjustWindowRectExForDpiFn>(
            reinterpret_cast<void*>(GetProcAddress(hUser32, "AdjustWindowRectExForDpi")));
    }();

    if (pAdjustWindowRectExForDpi && dpi >= 96) {
        return pAdjustWindowRectExForDpi(lpRect, dwStyle, bMenu, dwExStyle, dpi);
    }
    return AdjustWindowRectEx(lpRect, dwStyle, bMenu, dwExStyle);
}

std::wstring JoinPath(const std::wstring& dir, const std::wstring& file) {
    if (dir.empty()) {
        return file;
    }
    if (dir.back() == L'\\' || dir.back() == L'/') {
        return dir + file;
    }
    return dir + L"\\" + file;
}

std::wstring GetSettingsIniPath() {
    return JoinPath(GetAppDataDir(), L"settings.ini");
}

void SaveSettingsQuietly(AppSettings& settings) {
    settings.dirty = !SaveAppSettings(GetSettingsIniPath(), settings);
}

std::wstring BuildGameReferer(const GameEntry& game) {
    std::wstring ref = NormalizeGameUrl(game.url);
    if (ref.empty()) {
        ref = L"https://www.4399.com/";
    }
    return ref;
}

std::wstring BuildWindowTitle(const GameEntry& game, const AppSettings& settings) {
    std::wstring base;
    if (!settings.custom_title.empty()) {
        base = settings.custom_title;
    } else if (!game.name.empty()) {
        base = game.name + L" - " + APP_NAME;
    } else {
        base = APP_NAME;
    }
    const double spd = GetFlashTimeScale();
    if (spd < 0.99 || spd > 1.01) {
        wchar_t badge[32] = {};
        swprintf(badge, 32, L" [%.1fx]", spd);
        base += badge;
    }
    return base;
}

void UpdateGameWindowTitle(const GameWindowState* state) {
    if (!state || !state->hwnd || !state->settings || state->is_closing) {
        return;
    }
    std::wstring title = BuildWindowTitle(state->game, *state->settings);
    if (state->resolve_in_flight) {
        title += L" [正在解析游戏地址...]";
    } else if (state->launch_url_degraded) {
        title += L" [解析失败，按 F5 重试]";
    }
    SetWindowTextW(state->hwnd, title.c_str());
}

bool IsIeNavCancelUrl(const std::wstring& url) {
    if (url.empty()) {
        return false;
    }
    std::wstring lower = url;
    for (wchar_t& ch : lower) {
        ch = static_cast<wchar_t>(std::towlower(static_cast<wint_t>(ch)));
    }
    return lower.find(L"res://ieframe.dll/navcancl.htm") != std::wstring::npos ||
           lower.find(L"navcancl.htm") != std::wstring::npos;
}

bool IsIeErrorPageUrl(const std::wstring& url) {
    if (url.empty()) {
        return false;
    }
    std::wstring lower = url;
    for (wchar_t& ch : lower) {
        ch = static_cast<wchar_t>(std::towlower(static_cast<wint_t>(ch)));
    }
    return lower.find(L"res://ieframe.dll/") != std::wstring::npos ||
           lower.find(L"navcancl.htm") != std::wstring::npos;
}

// ---- Piecewise Trackbar <-> Tenths Mapping (0..65 <-> 1..150 = 0.1x..15.0x) ----
int SliderPosToTenths(int pos) {
    if (pos < 0) pos = 0;
    if (pos > 65) pos = 65;
    if (pos <= 29) return pos + 1;              // 0..29 -> 0.1..3.0 (step 0.1)
    if (pos <= 49) return 30 + (pos - 29) * 2;  // 30..49 -> 3.2..7.0 (step 0.2)
    return 70 + (pos - 49) * 5;                 // 50..65 -> 7.5..15.0 (step 0.5)
}

int TenthsToSliderPos(int tenths) {
    if (tenths < 1) tenths = 1;
    if (tenths > 150) tenths = 150;
    if (tenths <= 30) return tenths - 1;
    if (tenths <= 70) return 29 + (tenths - 30 + 1) / 2;
    return 49 + (tenths - 70 + 2) / 5;
}

BOOL CALLBACK FindFlashChildProc(HWND child, LPARAM lParam) {
    wchar_t cls[96] = {};
    if (GetClassNameW(child, cls, 96) > 0) {
        if (_wcsicmp(cls, L"MacromediaFlashPlayerActiveX") == 0) {
            *reinterpret_cast<HWND*>(lParam) = child;
            return FALSE;
        }
        if (_wcsicmp(cls, L"Internet Explorer_Server") == 0) {
            HWND* out = reinterpret_cast<HWND*>(lParam);
            if (*out == nullptr) *out = child;
        }
    }
    return TRUE;
}

void RestoreFocusToFlash(GameWindowState* state) {
    if (!state || !state->hwnd || !IsWindow(state->hwnd) || IsIconic(state->hwnd)) return;
    if (!IsWindowEnabled(state->hwnd)) return;
    HWND target = nullptr;
    HWND browser_hwnd = state->browser.GetBrowserHwnd();
    if (browser_hwnd && IsWindow(browser_hwnd)) {
        EnumChildWindows(browser_hwnd, FindFlashChildProc, reinterpret_cast<LPARAM>(&target));
        if (!target) target = browser_hwnd;
    }
    SetForegroundWindow(state->hwnd);
    if (target && IsWindow(target)) {
        SetFocus(target);
    } else {
        SetFocus(state->hwnd);
    }
}

void SyncSpeedPanelUi(GameWindowState* state, bool force_edit = false);
void SyncMenuStates(GameWindowState* state);

class ScopedBoolFlag {
public:
    explicit ScopedBoolFlag(bool& flag) : flag_(flag), prev_(flag) {
        flag_ = true;
    }
    ~ScopedBoolFlag() {
        flag_ = prev_;
    }
    ScopedBoolFlag(const ScopedBoolFlag&) = delete;
    ScopedBoolFlag& operator=(const ScopedBoolFlag&) = delete;
private:
    bool& flag_;
    bool prev_;
};

class ScopedDisableSpeedPanel {
public:
    explicit ScopedDisableSpeedPanel(GameWindowState* state) {
        if (state && state->speed_panel && IsWindow(state->speed_panel)) {
            panel_ = state->speed_panel;
            was_enabled_ = IsWindowEnabled(panel_) != FALSE;
            if (was_enabled_) {
                ScopedBoolFlag sync_guard(state->speed_panel_syncing);
                EnableWindow(panel_, FALSE);
            }
        }
    }
    ~ScopedDisableSpeedPanel() {
        if (panel_ && was_enabled_ && IsWindow(panel_)) {
            EnableWindow(panel_, TRUE);
        }
    }
    void Release() {
        panel_ = nullptr;
    }
    ScopedDisableSpeedPanel(const ScopedDisableSpeedPanel&) = delete;
    ScopedDisableSpeedPanel& operator=(const ScopedDisableSpeedPanel&) = delete;
private:
    HWND panel_ = nullptr;
    bool was_enabled_ = false;
};

int ShowModalSafeMessageBox(GameWindowState* state,
                            HWND hwnd,
                            const wchar_t* text,
                            const wchar_t* caption,
                            UINT type) {
    const BOOL was_enabled = hwnd ? IsWindowEnabled(hwnd) : TRUE;
    HWND popup_owner = hwnd;
    if (!was_enabled && hwnd) {
        const HWND speed_panel = state ? state->speed_panel : nullptr;
        HWND candidate = GetLastActivePopup(hwnd);
        if (candidate &&
            candidate != hwnd &&
            candidate != speed_panel &&
            IsWindow(candidate) &&
            IsWindowVisible(candidate)) {
            popup_owner = candidate;
        }
    }
    const int result = MessageBoxW(popup_owner, text, caption, type);
    if (!was_enabled &&
        IsWindow(hwnd) &&
        popup_owner != hwnd &&
        IsWindow(popup_owner) &&
        IsWindowVisible(popup_owner)) {
        EnableWindow(hwnd, FALSE);
    }
    return result;
}

class ScopedModuleHandle {
public:
    explicit ScopedModuleHandle(HMODULE mod = nullptr) : mod_(mod) {}
    ~ScopedModuleHandle() {
        if (mod_) {
            FreeLibrary(mod_);
            mod_ = nullptr;
        }
    }
    HMODULE Get() const { return mod_; }
    ScopedModuleHandle(const ScopedModuleHandle&) = delete;
    ScopedModuleHandle& operator=(const ScopedModuleHandle&) = delete;
private:
    HMODULE mod_ = nullptr;
};

bool ApplySpeedTenths(GameWindowState* state, int tenths) {
    if (!state || !state->hwnd || state->is_closing) return false;
    if (tenths < 1) tenths = 1;
    if (tenths > 150) tenths = 150;

    const double target_scale = static_cast<double>(tenths) / 10.0;
    bool speed_ok = false;
    {
        HMODULE pinned_flash_mod = nullptr;
        if (!AcquirePrivateFlashModule(&pinned_flash_mod)) {
            pinned_flash_mod = nullptr;
        }
        ScopedModuleHandle flash_mod_guard(pinned_flash_mod);
        speed_ok = SetFlashTimeScale(flash_mod_guard.Get(), target_scale);
    }
    if (!speed_ok) {
        const int actual_tenths = std::clamp(
            static_cast<int>(std::lround(GetFlashTimeScale() * 10.0)), 1, 150);
        state->speed_tenths = actual_tenths;
        UpdateGameWindowTitle(state);
        SyncMenuStates(state);
        SyncSpeedPanelUi(state, true);
        MessageBeep(MB_ICONEXCLAMATION);
        return false;
    }

    state->speed_tenths = tenths;
    UpdateGameWindowTitle(state);
    SyncMenuStates(state);
    SyncSpeedPanelUi(state);
    return true;
}

void ResetFlashTimeScaleSmoothly() {
    HMODULE pinned_flash_mod = nullptr;
    if (!AcquirePrivateFlashModule(&pinned_flash_mod)) {
        pinned_flash_mod = nullptr;
    }
    ScopedModuleHandle flash_mod_guard(pinned_flash_mod);
    if (flash_mod_guard.Get()) {
        SetFlashTimeScale(flash_mod_guard.Get(), 1.0);
    }
}

struct AsyncResolveArgs {
    HWND target_hwnd = nullptr;
    GameEntry game;
    uint64_t gen = 0;
    bool bypass_cache_after = false;
    std::shared_ptr<AsyncResolveSharedState> shared;
};

void InvalidatePendingResolve(GameWindowState* state, bool cancel = false) {
    if (!state) return;
    ++state->resolve_gen;
    const bool was_resolving = state->resolve_in_flight;
    state->resolve_in_flight = false;
    state->force_resolve_in_flight = false;
    if (state->resolve_state) {
        EnterCriticalSection(&state->resolve_state->cs);
        state->resolve_state->generation = state->resolve_gen;
        state->resolve_state->active_gen = 0;
        state->resolve_state->ready = false;
        state->resolve_state->resolved_url.clear();
        state->resolve_state->resolved_degraded = false;
        if (cancel) {
            state->resolve_state->cancelled = true;
        }
        LeaveCriticalSection(&state->resolve_state->cs);
    }
    if (!cancel && was_resolving) {
        UpdateGameWindowTitle(state);
    }
}

DWORD WINAPI AsyncResolveThreadProc(LPVOID param) {
    std::unique_ptr<AsyncResolveArgs> args(reinterpret_cast<AsyncResolveArgs*>(param));
    if (!args || !args->shared) return 0;

    bool degraded = false;
    std::wstring fresh = ResolveLaunchUrl(args->game, &degraded);

    EnterCriticalSection(&args->shared->cs);
    if (args->shared->in_flight_count > 0) {
        --args->shared->in_flight_count;
    }
    if (args->shared->active_gen == args->gen) {
        args->shared->active_gen = 0;
    }
    if (!args->shared->cancelled &&
        args->gen == args->shared->generation &&
        args->target_hwnd && IsWindow(args->target_hwnd)) {
        args->shared->resolved_url = std::move(fresh);
        args->shared->resolved_degraded = degraded;
        args->shared->bypass_cache_after = args->shared->bypass_cache_after || args->bypass_cache_after;
        args->shared->ready = true;
        PostMessageW(args->target_hwnd, WM_APP_LAUNCH_URL_RESOLVED, 0, 0);
    }
    LeaveCriticalSection(&args->shared->cs);
    return 0;
}

void DispatchAsyncResolveLaunchUrl(GameWindowState* state, bool bypass_cache_after, bool force_fresh = false) {
    if (!state || !state->hwnd || state->is_closing) return;
    if (!state->resolve_state) {
        state->resolve_state = std::make_shared<AsyncResolveSharedState>();
    }

    constexpr int kMaxConcurrentResolves = 3;
    uint64_t gen = 0;
    EnterCriticalSection(&state->resolve_state->cs);
    if (!force_fresh &&
        !state->resolve_state->cancelled &&
        ((state->resolve_state->in_flight_count > 0 &&
          state->resolve_state->active_gen == state->resolve_gen &&
          !state->resolve_state->ready) ||
         (state->resolve_state->ready &&
          state->resolve_state->generation == state->resolve_gen))) {
        if (bypass_cache_after) {
            state->resolve_state->bypass_cache_after = true;
        }
        const bool already_ready = state->resolve_state->ready &&
                                   state->resolve_state->generation == state->resolve_gen;
        LeaveCriticalSection(&state->resolve_state->cs);
        if (already_ready) {
            PostMessageW(state->hwnd, WM_APP_LAUNCH_URL_RESOLVED, 0, 0);
        } else {
            state->resolve_in_flight = true;
            UpdateGameWindowTitle(state);
        }
        return;
    }
    if (state->resolve_state->in_flight_count >= kMaxConcurrentResolves) {
        LeaveCriticalSection(&state->resolve_state->cs);
        MessageBeep(MB_ICONEXCLAMATION);
        return;
    }
    gen = ++state->resolve_gen;
    state->resolve_state->generation = gen;
    state->resolve_state->active_gen = gen;
    state->resolve_state->ready = false;
    state->resolve_state->resolved_url.clear();
    state->resolve_state->resolved_degraded = false;
    state->resolve_state->bypass_cache_after = bypass_cache_after;
    ++state->resolve_state->in_flight_count;
    LeaveCriticalSection(&state->resolve_state->cs);

    auto* args = new AsyncResolveArgs();
    args->target_hwnd = state->hwnd;
    args->game = state->game;
    args->gen = gen;
    args->bypass_cache_after = bypass_cache_after;
    args->shared = state->resolve_state;

    HANDLE hThread = CreateThread(nullptr, 0, AsyncResolveThreadProc, args, 0, nullptr);
    if (hThread) {
        CloseHandle(hThread);
        state->resolve_in_flight = true;
        if (force_fresh) {
            state->force_resolve_in_flight = true;
        }
        UpdateGameWindowTitle(state);
    } else {
        EnterCriticalSection(&state->resolve_state->cs);
        if (state->resolve_state->in_flight_count > 0) {
            --state->resolve_state->in_flight_count;
        }
        if (state->resolve_state->active_gen == gen) {
            state->resolve_state->active_gen = 0;
        }
        LeaveCriticalSection(&state->resolve_state->cs);
        state->resolve_in_flight = false;
        state->force_resolve_in_flight = false;
        UpdateGameWindowTitle(state);
        delete args;
    }
}

HMENU BuildGameMenuBar() {
    HMENU hMenuBar = CreateMenu();
    if (!hMenuBar) {
        return nullptr;
    }

    // 游戏
    HMENU hGameMenu = CreatePopupMenu();
    AppendMenuW(hGameMenu, MF_STRING, IDM_GAME_REFRESH, L"游戏刷新(&R)\tF5");
    AppendMenuW(hGameMenu, MF_STRING, IDM_GAME_PAGE_REFRESH, L"强制刷新(&F)\tCtrl+F5");
    AppendMenuW(hGameMenu, MF_STRING, IDM_GAME_RETURN, L"返回游戏(&B)");
    AppendMenuW(hGameMenu, MF_SEPARATOR, 0, nullptr);
    AppendMenuW(hGameMenu, MF_STRING, IDM_GAME_TOPMOST, L"窗口置顶(&T)");
    AppendMenuW(hGameMenu, MF_STRING, IDM_GAME_FULLSCREEN, L"全屏切换(&U)\tF11");
    AppendMenuW(hGameMenu, MF_STRING, IDM_GAME_CUSTOM_TITLE, L"自定义标题(&N)...");
    AppendMenuW(hGameMenu, MF_SEPARATOR, 0, nullptr);
    AppendMenuW(hGameMenu, MF_STRING, IDM_GAME_SCREENSHOT, L"截图到桌面(&S)");
    AppendMenuW(hGameMenu, MF_STRING, IDM_GAME_MUTE, L"静音切换(&M)");
    AppendMenuW(hGameMenu, MF_STRING, IDM_GAME_TRIM_MEM, L"内存优化(&O)");
    AppendMenuW(hGameMenu, MF_STRING, IDM_GAME_CLEAR_CACHE, L"安全清理缓存(&C)");
    AppendMenuW(hGameMenu, MF_SEPARATOR, 0, nullptr);
    AppendMenuW(hGameMenu, MF_STRING, IDM_GAME_OPEN_EDGE, L"用Edge应用模式打开(&E)");
    AppendMenuW(hGameMenu, MF_SEPARATOR, 0, nullptr);
    AppendMenuW(hGameMenu, MF_STRING, IDM_GAME_EXIT, L"退出(&X)\tAlt+F4");
    AppendMenuW(hMenuBar, MF_POPUP, reinterpret_cast<UINT_PTR>(hGameMenu), L"游戏(&G)");

    // 缩放
    HMENU hZoomMenu = CreatePopupMenu();
    AppendMenuW(hZoomMenu, MF_STRING, IDM_ZOOM_75, L"75%");
    AppendMenuW(hZoomMenu, MF_STRING, IDM_ZOOM_100, L"100%");
    AppendMenuW(hZoomMenu, MF_STRING, IDM_ZOOM_125, L"125%");
    AppendMenuW(hZoomMenu, MF_STRING, IDM_ZOOM_150, L"150%");
    AppendMenuW(hZoomMenu, MF_SEPARATOR, 0, nullptr);
    AppendMenuW(hZoomMenu, MF_STRING, IDM_ZOOM_FIT, L"适应窗口(&A)");
    AppendMenuW(hZoomMenu, MF_SEPARATOR, 0, nullptr);
    AppendMenuW(hZoomMenu, MF_STRING, IDM_ZOOM_FIX_STAGE, L"修复画面错位（不刷新）(&R)\tCtrl+Shift+R");
    AppendMenuW(hMenuBar, MF_POPUP, reinterpret_cast<UINT_PTR>(hZoomMenu), L"缩放(&Z)");

    // 变速（仅限本进程 Flash 模块，默认 1.0x 原速）
    HMENU hSpeedMenu = CreatePopupMenu();
    AppendMenuW(hSpeedMenu, MF_STRING, IDM_SPEED_05, L"0.5x 慢速");
    AppendMenuW(hSpeedMenu, MF_STRING, IDM_SPEED_10, L"1.0x 原速 (默认)\tCtrl+0");
    AppendMenuW(hSpeedMenu, MF_SEPARATOR, 0, nullptr);
    AppendMenuW(hSpeedMenu, MF_STRING, IDM_SPEED_15, L"1.5x 流畅加速");
    AppendMenuW(hSpeedMenu, MF_STRING, IDM_SPEED_20, L"2.0x 推荐加速\tCtrl+2");
    AppendMenuW(hSpeedMenu, MF_STRING, IDM_SPEED_30, L"3.0x 快速刷图\tCtrl+3");
    AppendMenuW(hSpeedMenu, MF_STRING, IDM_SPEED_50, L"5.0x 极速");
    AppendMenuW(hSpeedMenu, MF_STRING, IDM_SPEED_100, L"10.0x 超速 (慎用)");
    AppendMenuW(hSpeedMenu, MF_SEPARATOR, 0, nullptr);
    AppendMenuW(hSpeedMenu, MF_STRING, IDM_SPEED_PANEL, L"微调倍速面板 (0.1x~15.0x)...\tCtrl+Shift+V");
    AppendMenuW(hSpeedMenu, MF_STRING, IDM_SPEED_STEP_UP, L"微调加速 +0.1x\tCtrl+↑");
    AppendMenuW(hSpeedMenu, MF_STRING, IDM_SPEED_STEP_DOWN, L"微调减速 -0.1x\tCtrl+↓");
    AppendMenuW(hMenuBar, MF_POPUP, reinterpret_cast<UINT_PTR>(hSpeedMenu), L"变速(&V)");

    // 账号与社区
    HMENU hAccountMenu = CreatePopupMenu();
    AppendMenuW(hAccountMenu, MF_STRING, IDM_LOGIN_4399, L"4399登录");
    AppendMenuW(hAccountMenu, MF_STRING, IDM_LOGIN_QQ, L"QQ登录");
    AppendMenuW(hAccountMenu, MF_STRING, IDM_LOGIN_WECHAT, L"微信登录");
    AppendMenuW(hAccountMenu, MF_STRING, IDM_LOGIN_LOGOUT, L"退出登录");
    AppendMenuW(hAccountMenu, MF_STRING, IDM_GAME_RETURN, L"返回游戏(&B)");
    AppendMenuW(hAccountMenu, MF_SEPARATOR, 0, nullptr);
    AppendMenuW(hAccountMenu, MF_STRING, IDM_LOGIN_VAULT, L"DPAPI安全账号箱...");
    AppendMenuW(hAccountMenu, MF_STRING, IDM_LOGIN_FORUM, L"打开游戏论坛");
    AppendMenuW(hMenuBar, MF_POPUP, reinterpret_cast<UINT_PTR>(hAccountMenu), L"账号与社区(&A)");

    // 设置
    HMENU hOptMenu = CreatePopupMenu();
    AppendMenuW(hOptMenu, MF_STRING, IDM_OPT_CONFIRM_EXIT, L"关闭前确认");
    AppendMenuW(hOptMenu, MF_STRING, IDM_OPT_ESC_EXIT, L"ESC退出");
    AppendMenuW(hOptMenu, MF_SEPARATOR, 0, nullptr);
    AppendMenuW(hOptMenu, MF_STRING, IDM_OPT_ABOUT, L"关于(&A)...");
    AppendMenuW(hMenuBar, MF_POPUP, reinterpret_cast<UINT_PTR>(hOptMenu), L"设置(&S)");

    return hMenuBar;
}

void SyncMenuStates(GameWindowState* state) {
    if (!state || !state->hMenu || !state->settings) {
        return;
    }

    auto setCheck = [&](UINT id, bool checked) {
        CheckMenuItem(state->hMenu, id, MF_BYCOMMAND | (checked ? MF_CHECKED : MF_UNCHECKED));
    };

    setCheck(IDM_GAME_TOPMOST, state->settings->always_on_top);
    setCheck(IDM_GAME_FULLSCREEN, state->is_fullscreen);
    setCheck(IDM_GAME_MUTE, IsProcessMuted());
    setCheck(IDM_OPT_CONFIRM_EXIT, state->settings->confirm_exit);
    setCheck(IDM_OPT_ESC_EXIT, state->settings->esc_to_exit);

    UINT zoom_id = IDM_ZOOM_100;
    if (state->fit_zoom_active) {
        zoom_id = IDM_ZOOM_FIT;
    } else {
        switch (state->settings->default_zoom) {
            case 75:  zoom_id = IDM_ZOOM_75; break;
            case 100: zoom_id = IDM_ZOOM_100; break;
            case 125: zoom_id = IDM_ZOOM_125; break;
            case 150: zoom_id = IDM_ZOOM_150; break;
            default:  zoom_id = IDM_ZOOM_100; break;
        }
    }
    CheckMenuRadioItem(state->hMenu, IDM_ZOOM_75, IDM_ZOOM_FIT, zoom_id, MF_BYCOMMAND);

    const int cur_tenths = static_cast<int>(std::lround(GetFlashTimeScale() * 10.0));
    UINT speed_id = 0;
    if (cur_tenths == 5)        speed_id = IDM_SPEED_05;
    else if (cur_tenths == 10)  speed_id = IDM_SPEED_10;
    else if (cur_tenths == 15)  speed_id = IDM_SPEED_15;
    else if (cur_tenths == 20)  speed_id = IDM_SPEED_20;
    else if (cur_tenths == 30)  speed_id = IDM_SPEED_30;
    else if (cur_tenths == 50)  speed_id = IDM_SPEED_50;
    else if (cur_tenths == 100) speed_id = IDM_SPEED_100;

    if (speed_id != 0) {
        CheckMenuRadioItem(state->hMenu, IDM_SPEED_05, IDM_SPEED_100, speed_id, MF_BYCOMMAND);
    } else {
        for (UINT id = IDM_SPEED_05; id <= IDM_SPEED_100; ++id) {
            CheckMenuItem(state->hMenu, id, MF_BYCOMMAND | MF_UNCHECKED);
        }
    }
    setCheck(IDM_SPEED_PANEL, state->speed_panel != nullptr && IsWindowVisible(state->speed_panel));
}

void ResizeAndFitBrowser(GameWindowState* state, bool force_zoom = false) {
    if (!state || state->is_closing || !state->hwnd || !state->browser_ready || IsIconic(state->hwnd)) {
        return;
    }
    RECT crc = {};
    GetClientRect(state->hwnd, &crc);
    state->browser.Resize(crc);
    if (state->is_on_game_page) {
        const std::wstring cur_url = state->browser.GetCurrentUrl();
        if (IsIeErrorPageUrl(cur_url)) {
            return;
        }
        state->browser.FitGameToViewport(
            crc.right - crc.left,
            crc.bottom - crc.top,
            state->game.width,
            state->game.height,
            force_zoom);
    }
}

void ForceFixFlashStageLayout(GameWindowState* state) {
    if (!state || !state->browser_ready || state->is_closing || !state->is_on_game_page ||
        !state->hwnd || IsIconic(state->hwnd)) {
        return;
    }
    state->browser.ResetFlashStageScale();
    if (state->is_closing || !state->browser_ready || !state->hwnd || IsIconic(state->hwnd)) {
        return;
    }
    RECT crc = {};
    GetClientRect(state->hwnd, &crc);
    state->browser.Resize(crc, true);
    ResizeAndFitBrowser(state, /*force_zoom=*/true);
}

void ApplyZoomPercent(GameWindowState* state, int percent) {
    if (!state || !state->settings) {
        return;
    }
    const int clamped = std::clamp(percent, 50, 200);
    state->fit_zoom_active = false;
    state->settings->default_zoom = clamped;

    if (state->browser_ready && state->hwnd) {
        if (IsIconic(state->hwnd)) {
            state->pending_zoom_resize = true;
        } else {
            state->pending_zoom_resize = false;
            bool need_manual_resize = true;
            if (!state->is_fullscreen && !IsZoomed(state->hwnd)) {
                const int base_w = (state->game.width > 0) ? state->game.width : kDefaultClientWidth;
                const int base_h = (state->game.height > 0) ? state->game.height : kDefaultClientHeight;
                const int target_cw = std::max(kMinClientWidth, (base_w * clamped) / 100);
                const int target_ch = std::max(kMinClientHeight, (base_h * clamped) / 100);
                RECT wr = { 0, 0, target_cw, target_ch };
                const DWORD style = static_cast<DWORD>(GetWindowLongPtrW(state->hwnd, GWL_STYLE));
                const DWORD ex_style = static_cast<DWORD>(GetWindowLongPtrW(state->hwnd, GWL_EXSTYLE));
                AdjustWindowRectExForDpiSafe(&wr, style, state->hMenu != nullptr ? TRUE : FALSE, ex_style,
                                             GetWindowDpiSafe(state->hwnd));
                int win_w = wr.right - wr.left;
                int win_h = wr.bottom - wr.top;

                MONITORINFO mi = {};
                mi.cbSize = sizeof(mi);
                RECT work_rc = { 0, 0, GetSystemMetrics(SM_CXSCREEN), GetSystemMetrics(SM_CYSCREEN) };
                HMONITOR hMon = MonitorFromWindow(state->hwnd, MONITOR_DEFAULTTONEAREST);
                if (hMon && GetMonitorInfoW(hMon, &mi)) {
                    work_rc = mi.rcWork;
                } else {
                    SystemParametersInfoW(SPI_GETWORKAREA, 0, &work_rc, 0);
                }

                const int work_w = std::max(1, static_cast<int>(work_rc.right - work_rc.left));
                const int work_h = std::max(1, static_cast<int>(work_rc.bottom - work_rc.top));
                if (win_w > work_w) win_w = work_w;
                if (win_h > work_h) win_h = work_h;

                int pos_x = static_cast<int>(work_rc.left) + (work_w - win_w) / 2;
                int pos_y = static_cast<int>(work_rc.top) + (work_h - win_h) / 2;
                if (IsWindowVisible(state->hwnd)) {
                    RECT cur_rc = {};
                    if (GetWindowRect(state->hwnd, &cur_rc)) {
                        const int min_x = static_cast<int>(work_rc.left);
                        const int max_x = static_cast<int>(work_rc.right) - win_w;
                        const int min_y = static_cast<int>(work_rc.top);
                        const int max_y = static_cast<int>(work_rc.bottom) - win_h;
                        pos_x = (max_x >= min_x) ? std::clamp(static_cast<int>(cur_rc.left), min_x, max_x) : min_x;
                        pos_y = (max_y >= min_y) ? std::clamp(static_cast<int>(cur_rc.top), min_y, max_y) : min_y;
                    }
                }
                RECT before_client = {};
                GetClientRect(state->hwnd, &before_client);
                if (state->is_on_game_page) {
                    state->browser.ResetFlashStageScale();
                }
                if (state->is_closing || !state->browser_ready || !state->hwnd) {
                    return;
                }
                if (IsIconic(state->hwnd)) {
                    state->pending_zoom_resize = true;
                    SyncMenuStates(state);
                    return;
                }
                if (!state->is_fullscreen && !IsZoomed(state->hwnd)) {
                    SetWindowPos(state->hwnd, nullptr, pos_x, pos_y, win_w, win_h,
                                 SWP_NOZORDER | SWP_NOACTIVATE);
                    RECT after_client = {};
                    GetClientRect(state->hwnd, &after_client);
                    const bool client_changed =
                        (after_client.right - after_client.left) != (before_client.right - before_client.left) ||
                        (after_client.bottom - after_client.top) != (before_client.bottom - before_client.top);
                    if (client_changed && !state->is_sizing) {
                        need_manual_resize = false;
                    }
                } else {
                    state->pending_zoom_resize = true;
                }
            } else {
                state->pending_zoom_resize = true;
            }
            if (need_manual_resize) {
                ForceFixFlashStageLayout(state);
            }
        }
    }

    SyncMenuStates(state);
}

void RestartGameFitTimer(GameWindowState* state) {
    if (!state || !state->hwnd) {
        return;
    }
    KillTimer(state->hwnd, kTimerFitAndProxy);
    state->proxy_check_ticks = 0;
    state->proxy_replace_resets = 0;
    SetTimer(state->hwnd, kTimerFitAndProxy, 600, nullptr);
}

void NavigateToGameUrl(GameWindowState* state, bool bypass_cache) {
    if (!state || !state->browser_ready || state->launch_url.empty()) {
        return;
    }
    state->is_on_game_page = true;
    state->nav_cancel_retry_count = 0;
    state->nav_cancel_retry_cooldown = 0;
    state->browser.Navigate(state->launch_url, BuildGameReferer(state->game), bypass_cache);
    RestartGameFitTimer(state);
}

void ToggleFullscreen(GameWindowState* state) {
    if (!state || !state->hwnd || !state->settings || state->is_closing || state->in_fullscreen_transition) {
        return;
    }

    HWND hwnd = state->hwnd;
    bool applied_pending_zoom = false;
    if (!state->is_fullscreen) {
        if (IsIconic(hwnd)) {
            return;
        }
        state->saved_style = static_cast<DWORD>(GetWindowLongPtrW(hwnd, GWL_STYLE));
        state->saved_ex_style = static_cast<DWORD>(GetWindowLongPtrW(hwnd, GWL_EXSTYLE));
        state->saved_placement.length = sizeof(WINDOWPLACEMENT);
        GetWindowPlacement(hwnd, &state->saved_placement);

        MONITORINFO mi = {};
        mi.cbSize = sizeof(MONITORINFO);
        HMONITOR hMon = MonitorFromWindow(hwnd, MONITOR_DEFAULTTONEAREST);
        RECT fs_rect = { 0, 0, GetSystemMetrics(SM_CXSCREEN), GetSystemMetrics(SM_CYSCREEN) };
        if (GetMonitorInfoW(hMon, &mi)) {
            fs_rect = mi.rcMonitor;
        }

        {
            ScopedBoolFlag transition_guard(state->in_fullscreen_transition);
            state->is_fullscreen = true;
            SetMenu(hwnd, nullptr);
            const DWORD fs_style =
                (state->saved_style & ~(WS_OVERLAPPEDWINDOW | WS_MAXIMIZE)) | WS_POPUP | WS_VISIBLE | WS_CLIPCHILDREN;
            SetWindowLongPtrW(hwnd, GWL_STYLE, fs_style);
            HWND insert_after = state->settings->always_on_top ? HWND_TOPMOST : HWND_TOP;
            SetWindowPos(
                hwnd,
                insert_after,
                fs_rect.left,
                fs_rect.top,
                fs_rect.right - fs_rect.left,
                fs_rect.bottom - fs_rect.top,
                SWP_NOOWNERZORDER | SWP_FRAMECHANGED);
        }
    } else {
        const bool had_pending_zoom = state->pending_zoom_resize;
        state->pending_zoom_resize = false;
        {
            ScopedBoolFlag transition_guard(state->in_fullscreen_transition);
            state->is_fullscreen = false;
            SetWindowLongPtrW(hwnd, GWL_STYLE, state->saved_style & ~WS_MAXIMIZE);
            SetWindowLongPtrW(hwnd, GWL_EXSTYLE, state->saved_ex_style & ~WS_EX_TOPMOST);
            if (state->hMenu) {
                SetMenu(hwnd, state->hMenu);
            }
            SetWindowPlacement(hwnd, &state->saved_placement);
            HWND insert_after = state->settings->always_on_top ? HWND_TOPMOST : HWND_NOTOPMOST;
            SetWindowPos(
                hwnd,
                insert_after,
                0, 0, 0, 0,
                SWP_NOMOVE | SWP_NOSIZE | SWP_NOOWNERZORDER | SWP_FRAMECHANGED);
        }
        if (had_pending_zoom && !state->is_closing) {
            if (!IsIconic(hwnd) && !IsZoomed(hwnd)) {
                ApplyZoomPercent(state, state->settings->default_zoom);
                applied_pending_zoom = true;
            } else {
                state->pending_zoom_resize = true;
            }
        }
    }

    if (!applied_pending_zoom && !state->is_closing && state->browser_ready && !IsIconic(hwnd)) {
        ResizeAndFitBrowser(state, true);
        if (!state->is_closing && state->browser_ready && !IsIconic(hwnd) && !state->is_sizing) {
            SetTimer(hwnd, kTimerResizeDebounce, 150, nullptr);
        }
    }

    SyncMenuStates(state);
}

// Native modal Win32 input dialog for custom window title
struct TitleDialogState {
    HWND parent_hwnd = nullptr;
    HWND edit_hwnd = nullptr;
    std::wstring result_title;
    bool accepted = false;
    bool done = false;
};

void CloseTitleDialog(HWND hwnd, TitleDialogState* dlg) {
    if (dlg) {
        dlg->done = true;
        if (dlg->parent_hwnd && IsWindow(dlg->parent_hwnd)) {
            EnableWindow(dlg->parent_hwnd, TRUE);
        }
    }
    DestroyWindow(hwnd);
}

LRESULT CALLBACK TitleDialogProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    TitleDialogState* dlg = reinterpret_cast<TitleDialogState*>(GetWindowLongPtrW(hwnd, GWLP_USERDATA));
    switch (msg) {
        case WM_NCCREATE: {
            auto* cs = reinterpret_cast<CREATESTRUCTW*>(lParam);
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(cs->lpCreateParams));
            return TRUE;
        }
        case DM_GETDEFID: {
            return MAKELRESULT(kIdTitleOk, DC_HASDEFID);
        }
        case WM_COMMAND: {
            const UINT id = LOWORD(wParam);
            const UINT code = HIWORD(wParam);
            if (!dlg) {
                break;
            }
            if ((id == kIdTitleOk || id == IDOK) && code == BN_CLICKED) {
                int len = GetWindowTextLengthW(dlg->edit_hwnd);
                std::wstring text;
                if (len > 0) {
                    text.resize(static_cast<size_t>(len));
                    GetWindowTextW(dlg->edit_hwnd, &text[0], len + 1);
                }
                dlg->result_title = text;
                dlg->accepted = true;
                CloseTitleDialog(hwnd, dlg);
                return 0;
            }
            if (id == kIdTitleReset && code == BN_CLICKED) {
                dlg->result_title.clear();
                dlg->accepted = true;
                CloseTitleDialog(hwnd, dlg);
                return 0;
            }
            if ((id == kIdTitleCancel || id == IDCANCEL) && code == BN_CLICKED) {
                dlg->accepted = false;
                CloseTitleDialog(hwnd, dlg);
                return 0;
            }
            break;
        }
        case WM_CLOSE: {
            if (dlg) {
                dlg->accepted = false;
            }
            CloseTitleDialog(hwnd, dlg);
            return 0;
        }
        case WM_DESTROY: {
            if (dlg) {
                dlg->done = true;
                if (dlg->parent_hwnd && IsWindow(dlg->parent_hwnd)) {
                    EnableWindow(dlg->parent_hwnd, TRUE);
                }
            }
            return 0;
        }
        case WM_NCDESTROY: {
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
            break;
        }
        default:
            break;
    }
    return DefWindowProcW(hwnd, msg, wParam, lParam);
}

bool PromptCustomTitleDialog(HWND parent, HINSTANCE hInstance, std::wstring& inout_title) {
    WNDCLASSEXW existing = {};
    if (!GetClassInfoExW(hInstance, kTitleDialogClassName, &existing)) {
        WNDCLASSEXW wc = {};
        wc.cbSize = sizeof(WNDCLASSEXW);
        wc.lpfnWndProc = TitleDialogProc;
        wc.hInstance = hInstance;
        wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
        wc.hbrBackground = reinterpret_cast<HBRUSH>(COLOR_BTNFACE + 1);
        wc.lpszClassName = kTitleDialogClassName;
        RegisterClassExW(&wc);
    }

    const UINT dpi = GetWindowDpiSafe(parent);
    auto S = [dpi](int px) { return MulDiv(px, static_cast<int>(dpi), 96); };

    const DWORD dlg_style = WS_POPUP | WS_CAPTION | WS_SYSMENU | WS_CLIPCHILDREN;
    const DWORD dlg_ex_style = WS_EX_DLGMODALFRAME;
    RECT dlg_rc = { 0, 0, S(388), S(124) };
    AdjustWindowRectExForDpiSafe(&dlg_rc, dlg_style, FALSE, dlg_ex_style, dpi);
    const int dlg_w = dlg_rc.right - dlg_rc.left;
    const int dlg_h = dlg_rc.bottom - dlg_rc.top;

    MONITORINFO mi = {};
    mi.cbSize = sizeof(mi);
    const bool has_mon = GetMonitorInfoW(MonitorFromWindow(parent, MONITOR_DEFAULTTONEAREST), &mi) != FALSE;
    int pos_x = 0;
    int pos_y = 0;
    if (parent && IsWindow(parent) && !IsIconic(parent)) {
        RECT parent_rc = {};
        GetWindowRect(parent, &parent_rc);
        pos_x = parent_rc.left + ((parent_rc.right - parent_rc.left) - dlg_w) / 2;
        pos_y = parent_rc.top + ((parent_rc.bottom - parent_rc.top) - dlg_h) / 2;
    } else if (has_mon) {
        pos_x = mi.rcWork.left + ((mi.rcWork.right - mi.rcWork.left) - dlg_w) / 2;
        pos_y = mi.rcWork.top + ((mi.rcWork.bottom - mi.rcWork.top) - dlg_h) / 2;
    }
    if (has_mon) {
        const int min_x = static_cast<int>(mi.rcWork.left);
        const int max_x = static_cast<int>(mi.rcWork.right) - dlg_w;
        const int min_y = static_cast<int>(mi.rcWork.top);
        const int max_y = static_cast<int>(mi.rcWork.bottom) - dlg_h;
        pos_x = (max_x >= min_x) ? std::clamp(pos_x, min_x, max_x) : min_x;
        pos_y = (max_y >= min_y) ? std::clamp(pos_y, min_y, max_y) : min_y;
    }

    TitleDialogState dlg;
    dlg.parent_hwnd = parent;
    dlg.result_title = inout_title;

    HWND dlg_hwnd = CreateWindowExW(
        dlg_ex_style,
        kTitleDialogClassName,
        L"自定义窗口标题",
        dlg_style,
        pos_x, pos_y, dlg_w, dlg_h,
        parent,
        nullptr,
        hInstance,
        &dlg);

    if (!dlg_hwnd) {
        return false;
    }

    LOGFONTW lf = {};
    lf.lfHeight = -MulDiv(9, static_cast<int>(dpi), 72);
    lf.lfWeight = FW_NORMAL;
    wcscpy_s(lf.lfFaceName, L"Microsoft YaHei UI");
    HFONT owned_font = CreateFontIndirectW(&lf);
    HFONT hFont = owned_font ? owned_font : static_cast<HFONT>(GetStockObject(DEFAULT_GUI_FONT));

    HWND lbl = CreateWindowExW(
        0, L"STATIC", L"请输入自定义窗口标题（留空则恢复默认标题）：",
        WS_CHILD | WS_VISIBLE,
        S(16), S(16), S(356), S(20),
        dlg_hwnd, nullptr, hInstance, nullptr);
    SendMessageW(lbl, WM_SETFONT, reinterpret_cast<WPARAM>(hFont), TRUE);

    dlg.edit_hwnd = CreateWindowExW(
        WS_EX_CLIENTEDGE, L"EDIT", inout_title.c_str(),
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | ES_AUTOHSCROLL,
        S(16), S(42), S(356), S(26),
        dlg_hwnd, reinterpret_cast<HMENU>(static_cast<UINT_PTR>(kIdTitleEdit)), hInstance, nullptr);
    SendMessageW(dlg.edit_hwnd, WM_SETFONT, reinterpret_cast<WPARAM>(hFont), TRUE);
    SendMessageW(dlg.edit_hwnd, EM_SETLIMITTEXT, 128, 0);

    HWND btn_reset = CreateWindowExW(
        0, L"BUTTON", L"恢复默认",
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON,
        S(16), S(82), S(88), S(28),
        dlg_hwnd, reinterpret_cast<HMENU>(static_cast<UINT_PTR>(kIdTitleReset)), hInstance, nullptr);
    SendMessageW(btn_reset, WM_SETFONT, reinterpret_cast<WPARAM>(hFont), TRUE);

    HWND btn_ok = CreateWindowExW(
        0, L"BUTTON", L"确定",
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_DEFPUSHBUTTON,
        S(196), S(82), S(82), S(28),
        dlg_hwnd, reinterpret_cast<HMENU>(static_cast<UINT_PTR>(kIdTitleOk)), hInstance, nullptr);
    SendMessageW(btn_ok, WM_SETFONT, reinterpret_cast<WPARAM>(hFont), TRUE);

    HWND btn_cancel = CreateWindowExW(
        0, L"BUTTON", L"取消",
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON,
        S(290), S(82), S(82), S(28),
        dlg_hwnd, reinterpret_cast<HMENU>(static_cast<UINT_PTR>(kIdTitleCancel)), hInstance, nullptr);
    SendMessageW(btn_cancel, WM_SETFONT, reinterpret_cast<WPARAM>(hFont), TRUE);

    if (parent && IsWindow(parent)) {
        EnableWindow(parent, FALSE);
    }
    ShowWindow(dlg_hwnd, SW_SHOW);
    SetFocus(dlg.edit_hwnd);
    SendMessageW(dlg.edit_hwnd, EM_SETSEL, 0, -1);

    MSG msg = {};
    bool got_quit = false;
    int quit_code = 0;
    while (!dlg.done) {
        const BOOL gm = GetMessageW(&msg, nullptr, 0, 0);
        if (gm == 0) {
            got_quit = true;
            quit_code = static_cast<int>(msg.wParam);
            break;
        }
        if (gm < 0) {
            break;
        }
        if (!IsDialogMessageW(dlg_hwnd, &msg)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }

    if (parent && IsWindow(parent)) {
        EnableWindow(parent, TRUE);
    }
    if (IsWindow(dlg_hwnd)) {
        DestroyWindow(dlg_hwnd);
    }
    if (owned_font) {
        DeleteObject(owned_font);
    }
    if (got_quit) {
        PostQuitMessage(quit_code);
        return false;
    }
    if (parent && IsWindow(parent)) {
        SetForegroundWindow(parent);
    }

    if (dlg.accepted) {
        inout_title = dlg.result_title;
        return true;
    }
    return false;
}


static constexpr int kBuiltInPresets[7] = { 5, 10, 15, 20, 30, 50, 100 };

void RebuildFavoriteButtons(GameWindowState* state) {
    if (!state || !state->speed_panel || !state->settings) return;
    const auto& favs = state->settings->favorite_speed_tenths;
    for (int i = 0; i < 4; ++i) {
        HWND btn = GetDlgItem(state->speed_panel, kIdSpdFav0 + i);
        if (!btn) continue;
        if (i < static_cast<int>(favs.size())) {
            wchar_t txt[24] = {};
            swprintf(txt, 24, L"★%.1fx", favs[i] / 10.0);
            SetWindowTextW(btn, txt);
            ShowWindow(btn, SW_SHOW);
        } else {
            ShowWindow(btn, SW_HIDE);
        }
    }
}

void SyncSpeedPanelUi(GameWindowState* state, bool force_edit) {
    if (!state || !state->speed_panel || !IsWindow(state->speed_panel)) return;
    ScopedBoolFlag sync_guard(state->speed_panel_syncing);
    const int tenths = std::clamp(state->speed_tenths, 1, 150);

    HWND hTrack = GetDlgItem(state->speed_panel, kIdSpdTrack);
    if (hTrack) {
        const int target_pos = TenthsToSliderPos(tenths);
        if (static_cast<int>(SendMessageW(hTrack, TBM_GETPOS, 0, 0)) != target_pos) {
            SendMessageW(hTrack, TBM_SETPOS, TRUE, target_pos);
        }
    }
    HWND hSpin = GetDlgItem(state->speed_panel, kIdSpdSpin);
    if (hSpin) {
        SendMessageW(hSpin, UDM_SETPOS32, 0, tenths);
    }
    HWND hEdit = GetDlgItem(state->speed_panel, kIdSpdEdit);
    if (hEdit && (force_edit || GetFocus() != hEdit)) {
        wchar_t buf[16] = {};
        swprintf(buf, 16, L"%.1f", tenths / 10.0);
        wchar_t cur[32] = {};
        GetWindowTextW(hEdit, cur, static_cast<int>(std::size(cur)));
        if (wcscmp(cur, buf) != 0) {
            SetWindowTextW(hEdit, buf);
        }
    }
    HWND hHint = GetDlgItem(state->speed_panel, kIdSpdHint);
    if (hHint) {
        const wchar_t* target_hint = nullptr;
        if (tenths > 50) {
            target_hint = L"提示：>5.0x 可能导致部分动作判帧跳过或音画略微不同步";
        } else if (tenths < 10) {
            target_hint = L"慢速模式：Ctrl+0 一键还原 1.0x 原速";
        } else {
            target_hint = L"快捷键：Ctrl+↑/↓ ±0.1x | Ctrl+PgUp/PgDn ±1.0x | Ctrl+0 还原";
        }
        wchar_t cur_hint[128] = {};
        GetWindowTextW(hHint, cur_hint, static_cast<int>(std::size(cur_hint)));
        if (wcscmp(cur_hint, target_hint) != 0) {
            SetWindowTextW(hHint, target_hint);
        }
    }
}

bool ParseEditSpeedTenths(HWND hEdit, int& out_tenths) {
    wchar_t buf[64] = {};
    if (GetWindowTextLengthW(hEdit) >= static_cast<int>(std::size(buf))) {
        return false;
    }
    GetWindowTextW(hEdit, buf, static_cast<int>(std::size(buf)));
    const wchar_t* p = buf;
    while (*p != L'\0' && std::iswspace(static_cast<wint_t>(*p))) {
        ++p;
    }
    const wchar_t* num = p;
    if (*num == L'+' || *num == L'-') {
        ++num;
    }
    if (num[0] == L'0' && (num[1] == L'x' || num[1] == L'X')) {
        return false;
    }
    wchar_t* endptr = nullptr;
    double v = wcstod(p, &endptr);
    if (endptr == p || !std::isfinite(v)) return false;
    while (*endptr != L'\0' && std::iswspace(static_cast<wint_t>(*endptr))) {
        ++endptr;
    }
    if (*endptr == L'x' || *endptr == L'X') {
        ++endptr;
        while (*endptr != L'\0' && std::iswspace(static_cast<wint_t>(*endptr))) {
            ++endptr;
        }
    }
    if (*endptr != L'\0') return false;
    v = std::clamp(v, 0.1, 15.0);
    int t = static_cast<int>(std::lround(v * 10.0));
    out_tenths = std::clamp(t, 1, 150);
    return true;
}

void LayoutSpeedPanelControls(HWND panel, GameWindowState* state, UINT dpi) {
    if (!panel || !state) return;
    auto S = [dpi](int px) { return MulDiv(px, static_cast<int>(dpi), 96); };

    LOGFONTW lf = {};
    lf.lfHeight = -MulDiv(9, static_cast<int>(dpi), 72);
    lf.lfWeight = FW_NORMAL;
    wcscpy_s(lf.lfFaceName, L"Microsoft YaHei UI");
    HFONT new_font = CreateFontIndirectW(&lf);
    HFONT hFont = new_font ? new_font : static_cast<HFONT>(GetStockObject(DEFAULT_GUI_FONT));

    auto applyCtrl = [panel, hFont](int id, int x, int y, int w, int h, bool set_font) {
        HWND c = GetDlgItem(panel, id);
        if (!c) return;
        if (set_font) {
            SendMessageW(c, WM_SETFONT, reinterpret_cast<WPARAM>(hFont), FALSE);
        }
        MoveWindow(c, x, y, w, h, TRUE);
    };

    applyCtrl(kIdSpdTrack, S(10), S(12), S(200), S(26), false);
    applyCtrl(kIdSpdEdit,  S(216), S(13), S(54), S(24), true);
    if (HWND hSpin = GetDlgItem(panel, kIdSpdSpin)) {
        SetWindowPos(hSpin, nullptr, 0, 0, S(17), S(24), SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE);
        if (HWND hEdit = GetDlgItem(panel, kIdSpdEdit)) {
            SendMessageW(hSpin, UDM_SETBUDDY, reinterpret_cast<WPARAM>(hEdit), 0);
        }
    }
    applyCtrl(kIdSpdApply, S(276), S(13), S(46), S(24), true);
    applyCtrl(kIdSpdPin,   S(328), S(13), S(56), S(24), true);
    for (int i = 0; i < 7; ++i) {
        applyCtrl(kIdSpdPreset0 + i, S(10 + i * 54), S(48), S(50), S(26), true);
    }
    for (int i = 0; i < 4; ++i) {
        applyCtrl(kIdSpdFav0 + i, S(10 + i * 94), S(82), S(88), S(24), true);
    }
    applyCtrl(kIdSpdHint, S(10), S(118), S(376), S(24), true);

    if (new_font) {
        if (state->speed_panel_font) {
            DeleteObject(state->speed_panel_font);
        }
        state->speed_panel_font = new_font;
    }
    InvalidateRect(panel, nullptr, TRUE);
}

LRESULT CALLBACK SpeedPanelProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    auto* state = reinterpret_cast<GameWindowState*>(GetWindowLongPtrW(hwnd, GWLP_USERDATA));
    switch (msg) {
        case WM_NCCREATE: {
            auto* cs = reinterpret_cast<CREATESTRUCTW*>(lParam);
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(cs->lpCreateParams));
            return TRUE;
        }
        case WM_DPICHANGED: {
            if (!state || state->is_closing || IsIconic(hwnd)) return 0;
            ScopedBoolFlag sync_guard(state->speed_panel_syncing);
            const UINT new_dpi = HIWORD(wParam) ? static_cast<UINT>(HIWORD(wParam)) : GetWindowDpiSafe(hwnd);
            auto S = [new_dpi](int px) { return MulDiv(px, static_cast<int>(new_dpi), 96); };
            RECT wr = { 0, 0, S(396), S(154) };
            const DWORD style = static_cast<DWORD>(GetWindowLongPtrW(hwnd, GWL_STYLE));
            const DWORD ex_style = static_cast<DWORD>(GetWindowLongPtrW(hwnd, GWL_EXSTYLE));
            AdjustWindowRectExForDpiSafe(&wr, style, FALSE, ex_style, new_dpi);
            const int target_w = wr.right - wr.left;
            const int target_h = wr.bottom - wr.top;
            if (lParam != 0) {
                const auto* suggested = reinterpret_cast<const RECT*>(lParam);
                SetWindowPos(
                    hwnd,
                    nullptr,
                    suggested->left,
                    suggested->top,
                    target_w,
                    target_h,
                    SWP_NOZORDER | SWP_NOACTIVATE);
            } else {
                SetWindowPos(
                    hwnd,
                    nullptr,
                    0,
                    0,
                    target_w,
                    target_h,
                    SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE);
            }
            LayoutSpeedPanelControls(hwnd, state, new_dpi);
            return 0;
        }
        case WM_MOUSEACTIVATE: {
            // Let preset buttons click without stealing Flash keyboard focus if outside EDIT.
            POINT pt = {};
            GetCursorPos(&pt);
            ScreenToClient(hwnd, &pt);
            HWND child = ChildWindowFromPointEx(hwnd, pt, CWP_SKIPINVISIBLE);
            if (child && GetDlgCtrlID(child) != kIdSpdEdit) {
                return MA_NOACTIVATE;
            }
            return MA_ACTIVATE;
        }
        case WM_HSCROLL: {
            if (!state || state->is_closing || state->speed_panel_syncing) return 0;
            HWND hTrack = GetDlgItem(hwnd, kIdSpdTrack);
            if (reinterpret_cast<HWND>(lParam) == hTrack) {
                int pos = static_cast<int>(SendMessageW(hTrack, TBM_GETPOS, 0, 0));
                const int target_tenths = SliderPosToTenths(pos);
                if (target_tenths != state->speed_tenths) {
                    ApplySpeedTenths(state, target_tenths);
                }
                if (LOWORD(wParam) == TB_ENDTRACK) {
                    SyncSpeedPanelUi(state, true);
                    ScopedBoolFlag sync_guard(state->speed_panel_syncing);
                    RestoreFocusToFlash(state);
                }
            }
            return 0;
        }
        case WM_NOTIFY: {
            if (!state || state->is_closing || state->speed_panel_syncing) return 0;
            auto* hdr = reinterpret_cast<NMHDR*>(lParam);
            if (hdr && hdr->idFrom == kIdSpdSpin && hdr->code == UDN_DELTAPOS) {
                auto* ud = reinterpret_cast<NMUPDOWN*>(lParam);
                const int step = ((GetKeyState(VK_SHIFT) & 0x8000) != 0) ? 10 : 1;
                // With UDM_SETRANGE32(1, 150) (min < max), Up sends iDelta > 0 and Down sends iDelta < 0.
                const int delta = (ud->iDelta > 0) ? step : (ud->iDelta < 0 ? -step : 0);
                if (delta != 0) {
                    ApplySpeedTenths(state, state->speed_tenths + delta);
                }
                SyncSpeedPanelUi(state, true);
                HWND hEdit = GetDlgItem(hwnd, kIdSpdEdit);
                if (!hEdit || GetFocus() != hEdit) {
                    ScopedBoolFlag sync_guard(state->speed_panel_syncing);
                    RestoreFocusToFlash(state);
                }
                return 1;
            }
            return 0;
        }
        case WM_COMMAND: {
            if (!state || state->is_closing) return 0;
            const int id = LOWORD(wParam);
            const int code = HIWORD(wParam);
            if ((id == kIdSpdApply && code == BN_CLICKED) || (id == kIdSpdEdit && code == EN_KILLFOCUS)) {
                if (id == kIdSpdEdit && state->speed_panel_syncing) {
                    return 0;
                }
                HWND hEdit = GetDlgItem(hwnd, kIdSpdEdit);
                int t = state->speed_tenths;
                if (hEdit && ParseEditSpeedTenths(hEdit, t)) {
                    if (t != state->speed_tenths) {
                        ApplySpeedTenths(state, t);
                    }
                }
                SyncSpeedPanelUi(state, true);
                if (id == kIdSpdApply) {
                    ScopedBoolFlag sync_guard(state->speed_panel_syncing);
                    RestoreFocusToFlash(state);
                }
                return 0;
            }
            if (id == kIdSpdPin && code == BN_CLICKED && state->settings) {
                auto& favs = state->settings->favorite_speed_tenths;
                const int cur = state->speed_tenths;
                if (std::find(favs.begin(), favs.end(), cur) == favs.end()) {
                    if (favs.size() >= 4) {
                        favs.erase(favs.begin());
                    }
                    favs.push_back(cur);
                    SaveSettingsQuietly(*state->settings);
                    RebuildFavoriteButtons(state);
                }
                ScopedBoolFlag sync_guard(state->speed_panel_syncing);
                RestoreFocusToFlash(state);
                return 0;
            }
            if (code == BN_CLICKED && id >= kIdSpdPreset0 && id < kIdSpdPreset0 + 7) {
                ApplySpeedTenths(state, kBuiltInPresets[id - kIdSpdPreset0]);
                SyncSpeedPanelUi(state, true);
                ScopedBoolFlag sync_guard(state->speed_panel_syncing);
                RestoreFocusToFlash(state);
                return 0;
            }
            if (code == BN_CLICKED && id >= kIdSpdFav0 && id < kIdSpdFav0 + 4 && state->settings) {
                const size_t idx = static_cast<size_t>(id - kIdSpdFav0);
                if (idx < state->settings->favorite_speed_tenths.size()) {
                    ApplySpeedTenths(state, state->settings->favorite_speed_tenths[idx]);
                }
                SyncSpeedPanelUi(state, true);
                ScopedBoolFlag sync_guard(state->speed_panel_syncing);
                RestoreFocusToFlash(state);
                return 0;
            }
            if (id == IDCANCEL && code == BN_CLICKED) {
                ScopedBoolFlag sync_guard(state->speed_panel_syncing);
                ShowWindow(hwnd, SW_HIDE);
                SyncMenuStates(state);
                RestoreFocusToFlash(state);
                return 0;
            }
            return 0;
        }
        case WM_CLOSE: {
            if (state) {
                ScopedBoolFlag sync_guard(state->speed_panel_syncing);
                ShowWindow(hwnd, SW_HIDE);
                if (!state->is_closing) {
                    SyncMenuStates(state);
                    RestoreFocusToFlash(state);
                }
            } else {
                ShowWindow(hwnd, SW_HIDE);
            }
            return 0;
        }
        case WM_DESTROY: {
            if (state && state->speed_panel == hwnd) {
                state->speed_panel = nullptr;
            }
            return 0;
        }
        case WM_NCDESTROY: {
            if (state) {
                if (state->speed_panel == hwnd) {
                    state->speed_panel = nullptr;
                }
                if (state->speed_panel_font) {
                    DeleteObject(state->speed_panel_font);
                    state->speed_panel_font = nullptr;
                }
            }
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
            break;
        }
        default:
            break;
    }
    return DefWindowProcW(hwnd, msg, wParam, lParam);
}

void ToggleSpeedPanel(GameWindowState* state) {
    if (!state || !state->hwnd || state->is_closing) return;
    if (state->speed_panel && IsWindow(state->speed_panel)) {
        const bool vis = IsWindowVisible(state->speed_panel) != FALSE;
        if (vis) {
            ScopedBoolFlag sync_guard(state->speed_panel_syncing);
            ShowWindow(state->speed_panel, SW_HIDE);
            SyncMenuStates(state);
            RestoreFocusToFlash(state);
        } else {
            RECT work_rc = {};
            bool has_work = false;
            auto clamp_panel_to_work = [&]() {
                if (!has_work || work_rc.right <= work_rc.left || work_rc.bottom <= work_rc.top) {
                    return;
                }
                RECT cur_rc = {};
                if (!GetWindowRect(state->speed_panel, &cur_rc)) {
                    return;
                }
                const int ww = cur_rc.right - cur_rc.left;
                const int wh = cur_rc.bottom - cur_rc.top;
                const int min_x = static_cast<int>(work_rc.left);
                const int max_x = static_cast<int>(work_rc.right) - ww;
                const int min_y = static_cast<int>(work_rc.top);
                const int max_y = static_cast<int>(work_rc.bottom) - wh;
                const int clamped_x = (max_x >= min_x) ? std::clamp(static_cast<int>(cur_rc.left), min_x, max_x) : min_x;
                const int clamped_y = (max_y >= min_y) ? std::clamp(static_cast<int>(cur_rc.top), min_y, max_y) : min_y;
                if (clamped_x != cur_rc.left || clamped_y != cur_rc.top) {
                    SetWindowPos(state->speed_panel, nullptr, clamped_x, clamped_y, 0, 0,
                                 SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE);
                }
            };
            RECT pr = {};
            if (GetWindowRect(state->speed_panel, &pr)) {
                MONITORINFO mi = {};
                mi.cbSize = sizeof(mi);
                HMONITOR hMon = MonitorFromWindow(state->speed_panel, MONITOR_DEFAULTTONULL);
                if (!hMon) {
                    hMon = MonitorFromWindow(state->hwnd, MONITOR_DEFAULTTONEAREST);
                }
                if (hMon && GetMonitorInfoW(hMon, &mi)) {
                    work_rc = mi.rcWork;
                    has_work = true;
                } else if (SystemParametersInfoW(SPI_GETWORKAREA, 0, &work_rc, 0)) {
                    has_work = true;
                }
                clamp_panel_to_work();
            }
            SyncSpeedPanelUi(state);
            ShowWindow(state->speed_panel, SW_SHOWNOACTIVATE);
            // Re-clamp in case positioning/showing across monitors triggered WM_DPICHANGED and enlarged the panel.
            clamp_panel_to_work();
            SyncMenuStates(state);
            RestoreFocusToFlash(state);
        }
        return;
    }

    WNDCLASSEXW existing = {};
    if (!GetClassInfoExW(state->hInstance, kSpeedPanelClassName, &existing)) {
        WNDCLASSEXW wc = {};
        wc.cbSize = sizeof(wc);
        wc.lpfnWndProc = SpeedPanelProc;
        wc.hInstance = state->hInstance;
        wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
        wc.hbrBackground = reinterpret_cast<HBRUSH>(COLOR_BTNFACE + 1);
        wc.lpszClassName = kSpeedPanelClassName;
        RegisterClassExW(&wc);
    }

    const UINT dpi = GetWindowDpiSafe(state->hwnd);
    auto S = [dpi](int px) { return MulDiv(px, static_cast<int>(dpi), 96); };

    const int cw = S(396);
    const int ch = S(154);
    RECT wr = { 0, 0, cw, ch };
    const DWORD style = WS_POPUP | WS_CAPTION | WS_SYSMENU | WS_CLIPCHILDREN;
    const DWORD ex_style = WS_EX_TOOLWINDOW;
    AdjustWindowRectExForDpiSafe(&wr, style, FALSE, ex_style, dpi);
    const int ww = wr.right - wr.left;
    const int wh = wr.bottom - wr.top;

    MONITORINFO mi = {};
    mi.cbSize = sizeof(mi);
    const bool has_mon = GetMonitorInfoW(MonitorFromWindow(state->hwnd, MONITOR_DEFAULTTONEAREST), &mi) != FALSE;
    int px = S(40);
    int py = S(52);
    if (!IsIconic(state->hwnd)) {
        RECT pr = {};
        GetWindowRect(state->hwnd, &pr);
        px = pr.right - ww - S(16);
        py = pr.top + S(52);
    } else if (has_mon) {
        px = static_cast<int>(mi.rcWork.right) - ww - S(24);
        py = static_cast<int>(mi.rcWork.top) + S(52);
    }
    if (has_mon) {
        const int min_x = static_cast<int>(mi.rcWork.left);
        const int max_x = static_cast<int>(mi.rcWork.right) - ww;
        const int min_y = static_cast<int>(mi.rcWork.top);
        const int max_y = static_cast<int>(mi.rcWork.bottom) - wh;
        px = (max_x >= min_x) ? std::clamp(px, min_x, max_x) : min_x;
        py = (max_y >= min_y) ? std::clamp(py, min_y, max_y) : min_y;
    }

    HWND panel = CreateWindowExW(
        ex_style, kSpeedPanelClassName, L"倍速微调 (0.1x ~ 15.0x)",
        style, px, py, ww, wh, state->hwnd, nullptr, state->hInstance, state);
    if (!panel) return;
    state->speed_panel = panel;

    // Row 1: Trackbar + Edit + UpDown + Apply + Pin
    HWND hTrack = CreateWindowExW(0, TRACKBAR_CLASSW, L"",
        WS_CHILD | WS_VISIBLE | TBS_HORZ | TBS_NOTICKS,
        0, 0, 0, 0, panel, reinterpret_cast<HMENU>(static_cast<INT_PTR>(kIdSpdTrack)),
        state->hInstance, nullptr);
    if (hTrack) {
        SendMessageW(hTrack, TBM_SETRANGE, TRUE, MAKELPARAM(0, 65));
        SendMessageW(hTrack, TBM_SETLINESIZE, 0, 1);
        SendMessageW(hTrack, TBM_SETPAGESIZE, 0, 5);
    }

    HWND hEdit = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"1.0",
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | ES_AUTOHSCROLL | ES_CENTER,
        0, 0, 0, 0, panel, reinterpret_cast<HMENU>(static_cast<INT_PTR>(kIdSpdEdit)),
        state->hInstance, nullptr);
    if (hEdit) {
        SendMessageW(hEdit, EM_SETLIMITTEXT, 16, 0);
    }

    HWND hSpin = CreateWindowExW(0, UPDOWN_CLASSW, L"",
        WS_CHILD | WS_VISIBLE | UDS_ALIGNRIGHT | UDS_ARROWKEYS,
        0, 0, 0, 0, panel, reinterpret_cast<HMENU>(static_cast<INT_PTR>(kIdSpdSpin)),
        state->hInstance, nullptr);
    if (hSpin) {
        SendMessageW(hSpin, UDM_SETRANGE32, 1, 150);
    }

    CreateWindowExW(0, L"BUTTON", L"应用",
        WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
        0, 0, 0, 0, panel, reinterpret_cast<HMENU>(static_cast<INT_PTR>(kIdSpdApply)),
        state->hInstance, nullptr);

    CreateWindowExW(0, L"BUTTON", L"收藏",
        WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
        0, 0, 0, 0, panel, reinterpret_cast<HMENU>(static_cast<INT_PTR>(kIdSpdPin)),
        state->hInstance, nullptr);

    // Row 2: 7 quick preset buttons
    static constexpr const wchar_t* kPresetLabels[7] = {
        L"0.5x", L"1.0x", L"1.5x", L"2.0x", L"3.0x", L"5.0x", L"10x"
    };
    for (int i = 0; i < 7; ++i) {
        CreateWindowExW(0, L"BUTTON", kPresetLabels[i],
            WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
            0, 0, 0, 0, panel,
            reinterpret_cast<HMENU>(static_cast<INT_PTR>(kIdSpdPreset0 + i)),
            state->hInstance, nullptr);
    }

    // Row 3: Up to 4 favorite buttons
    for (int i = 0; i < 4; ++i) {
        CreateWindowExW(0, L"BUTTON", L"",
            WS_CHILD | BS_PUSHBUTTON,
            0, 0, 0, 0, panel,
            reinterpret_cast<HMENU>(static_cast<INT_PTR>(kIdSpdFav0 + i)),
            state->hInstance, nullptr);
    }

    // Row 4: Inline status/safety hint
    CreateWindowExW(0, L"STATIC", L"",
        WS_CHILD | WS_VISIBLE | SS_LEFT | SS_NOPREFIX,
        0, 0, 0, 0, panel,
        reinterpret_cast<HMENU>(static_cast<INT_PTR>(kIdSpdHint)),
        state->hInstance, nullptr);

    LayoutSpeedPanelControls(panel, state, dpi);
    RebuildFavoriteButtons(state);
    SyncSpeedPanelUi(state);
    ShowWindow(panel, SW_SHOWNOACTIVATE);
    SyncMenuStates(state);
    RestoreFocusToFlash(state);
}

void HandleCommand(GameWindowState* state, UINT cmd_id) {
    if (!state || !state->settings) {
        return;
    }

    HWND hwnd = state->hwnd;

    switch (cmd_id) {
        // ---- 游戏菜单 ----
        case IDM_GAME_REFRESH:
        case IDM_GAME_RETURN:
            if (state->browser_ready) {
                state->is_on_game_page = true;
                const bool bypass = (cmd_id == IDM_GAME_REFRESH);
                if (state->force_resolve_in_flight) {
                    // Do not invalidate an in-flight Ctrl+F5 forced resolve.
                    UpdateGameWindowTitle(state);
                    break;
                }
                if (state->launch_url.empty() || state->launch_url_degraded) {
                    if (state->launch_url_degraded) {
                        ClearLaunchUrlCache();
                    }
                    DispatchAsyncResolveLaunchUrl(state, bypass);
                } else {
                    InvalidatePendingResolve(state);
                    NavigateToGameUrl(state, bypass);
                }
            }
            break;

        case IDM_GAME_PAGE_REFRESH:
            if (state->browser_ready) {
                // Non-blocking resolve + cache-bypassing Navigate WITH Referer (never Refresh2, which strips Referer).
                state->is_on_game_page = true;
                ClearLaunchUrlCache();
                DispatchAsyncResolveLaunchUrl(state, true, true);
            }
            break;

        case IDM_GAME_TOPMOST: {
            state->settings->always_on_top = !state->settings->always_on_top;
            SetWindowPos(
                hwnd,
                state->settings->always_on_top ? HWND_TOPMOST : HWND_NOTOPMOST,
                0, 0, 0, 0,
                SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);
            SaveSettingsQuietly(*state->settings);
            SyncMenuStates(state);
            break;
        }

        case IDM_GAME_FULLSCREEN:
            ToggleFullscreen(state);
            break;

        case IDM_GAME_CUSTOM_TITLE: {
            ScopedDisableSpeedPanel guard(state);
            std::wstring title = state->settings->custom_title;
            if (PromptCustomTitleDialog(hwnd, state->hInstance, title) &&
                title != state->settings->custom_title) {
                state->settings->custom_title = title;
                UpdateGameWindowTitle(state);
                SaveSettingsQuietly(*state->settings);
            }
            break;
        }

        case IDM_GAME_SCREENSHOT: {
            std::wstring saved_path;
            const bool ok = CaptureWindowToDesktopBmp(hwnd, state->game.name, saved_path);
            ScopedDisableSpeedPanel guard(state);
            if (ok) {
                std::wstring msg = L"截图已保存到桌面：\n" + saved_path;
                MessageBoxW(hwnd, msg.c_str(), APP_NAME, MB_OK | MB_ICONINFORMATION);
            } else {
                MessageBoxW(hwnd, L"截图保存失败，请检查桌面目录权限后重试。", APP_NAME, MB_OK | MB_ICONWARNING);
            }
            break;
        }

        case IDM_GAME_MUTE:
            ToggleProcessMute();
            SyncMenuStates(state);
            break;

        case IDM_GAME_TRIM_MEM: {
            const bool ok = TrimProcessMemory();
            ScopedDisableSpeedPanel guard(state);
            if (ok) {
                MessageBoxW(hwnd, L"已完成当前进程内存优化。", APP_NAME, MB_OK | MB_ICONINFORMATION);
            } else {
                MessageBoxW(hwnd, L"内存优化未能执行，请稍后再试。", APP_NAME, MB_OK | MB_ICONWARNING);
            }
            break;
        }

        case IDM_GAME_CLEAR_CACHE: {
            ScopedDisableSpeedPanel guard(state);
            int ans = MessageBoxW(
                hwnd,
                L"将仅安全清理 4399 会话临时缓存文件（不会清除已保存的密码或浏览器历史记录）。\n是否继续？",
                APP_NAME,
                MB_YESNO | MB_ICONQUESTION);
            if (ans == IDYES) {
                InvalidatePendingResolve(state);
                ClearLaunchUrlCache();
                if (state->launch_url_degraded) {
                    state->launch_url.clear();
                    state->launch_url_degraded = false;
                    UpdateGameWindowTitle(state);
                }
                if (ClearSessionCacheSafe(hwnd)) {
                    MessageBoxW(hwnd, L"安全清理缓存完成。", APP_NAME, MB_OK | MB_ICONINFORMATION);
                } else {
                    MessageBoxW(hwnd, L"清理缓存时遇到部分文件被占用，请关闭后重试。", APP_NAME, MB_OK | MB_ICONWARNING);
                }
                if (state->browser_ready && !state->is_closing && state->is_on_game_page &&
                    (state->launch_url.empty() || state->launch_url_degraded)) {
                    state->launch_url.clear();
                    state->launch_url_degraded = false;
                    DispatchAsyncResolveLaunchUrl(state, false);
                }
            }
            break;
        }

        case IDM_GAME_OPEN_EDGE: {
            auto isEdgePlayable = [](const std::wstring& u) {
                if (_wcsnicmp(u.c_str(), L"http://", 7) != 0 && _wcsnicmp(u.c_str(), L"https://", 8) != 0) {
                    return false;
                }
                size_t q = u.find_first_of(L"?#");
                std::wstring path = (q == std::wstring::npos) ? u : u.substr(0, q);
                return !(path.size() >= 4 && _wcsicmp(path.c_str() + path.size() - 4, L".swf") == 0);
            };
            std::wstring target_url;
            if (state->browser_ready) {
                target_url = state->browser.GetCurrentUrl();
            }
            if (!isEdgePlayable(target_url)) {
                target_url = NormalizeGameUrl(state->game.url);
            }
            if (!isEdgePlayable(target_url)) {
                target_url = state->launch_url;
            }
            const int w = state->game.width > 0 ? state->game.width : kDefaultClientWidth;
            const int h = state->game.height > 0 ? state->game.height : kDefaultClientHeight;
            if (!LaunchInEdgeAppMode(target_url, w, h)) {
                ScopedDisableSpeedPanel guard(state);
                MessageBoxW(
                    hwnd,
                    L"未能启动 Edge / Chrome 应用模式，请确认系统已安装 Microsoft Edge 或 Chrome。",
                    APP_NAME,
                    MB_OK | MB_ICONWARNING);
            }
            break;
        }

        case IDM_GAME_EXIT:
            PostMessageW(hwnd, WM_CLOSE, 0, 0);
            break;

        // ---- 缩放菜单 ----
        case IDM_ZOOM_75:
        case IDM_ZOOM_100:
        case IDM_ZOOM_125:
        case IDM_ZOOM_150: {
            const int target_zoom =
                (cmd_id == IDM_ZOOM_75)  ? 75  :
                (cmd_id == IDM_ZOOM_100) ? 100 :
                (cmd_id == IDM_ZOOM_125) ? 125 : 150;
            const int prev_zoom = state->settings->default_zoom;
            ApplyZoomPercent(state, target_zoom);
            if (state->settings->default_zoom != prev_zoom) {
                SaveSettingsQuietly(*state->settings);
            }
            break;
        }

        case IDM_ZOOM_FIT:
            state->fit_zoom_active = true;
            state->pending_zoom_resize = false;
            ForceFixFlashStageLayout(state);
            SyncMenuStates(state);
            break;

        case IDM_ZOOM_FIX_STAGE:
            ForceFixFlashStageLayout(state);
            break;

        // ---- 变速菜单 ----
        case IDM_SPEED_05:
        case IDM_SPEED_10:
        case IDM_SPEED_15:
        case IDM_SPEED_20:
        case IDM_SPEED_30:
        case IDM_SPEED_50:
        case IDM_SPEED_100: {
            int tenths = 10;
            if (cmd_id == IDM_SPEED_05)       tenths = 5;
            else if (cmd_id == IDM_SPEED_10)  tenths = 10;
            else if (cmd_id == IDM_SPEED_15)  tenths = 15;
            else if (cmd_id == IDM_SPEED_20)  tenths = 20;
            else if (cmd_id == IDM_SPEED_30)  tenths = 30;
            else if (cmd_id == IDM_SPEED_50)  tenths = 50;
            else if (cmd_id == IDM_SPEED_100) tenths = 100;
            ApplySpeedTenths(state, tenths);
            break;
        }
        case IDM_SPEED_PANEL:
            ToggleSpeedPanel(state);
            break;
        case IDM_SPEED_STEP_UP:
            ApplySpeedTenths(state, state->speed_tenths + 1);
            break;
        case IDM_SPEED_STEP_DOWN:
            ApplySpeedTenths(state, state->speed_tenths - 1);
            break;
        case IDM_SPEED_BIG_UP:
            ApplySpeedTenths(state, state->speed_tenths + 10);
            break;
        case IDM_SPEED_BIG_DOWN:
            ApplySpeedTenths(state, state->speed_tenths - 10);
            break;

        // ---- 账号与社区菜单 ----
        case IDM_LOGIN_4399:
            if (state->browser_ready) {
                state->is_on_game_page = false;
                InvalidatePendingResolve(state);
                KillTimer(hwnd, kTimerFitAndProxy);
                state->browser.Navigate(Get4399LoginUrl());
            }
            break;

        case IDM_LOGIN_QQ:
            if (state->browser_ready) {
                state->is_on_game_page = false;
                InvalidatePendingResolve(state);
                KillTimer(hwnd, kTimerFitAndProxy);
                state->browser.Navigate(Get4399QQOAuthUrl());
            }
            break;

        case IDM_LOGIN_WECHAT:
            if (state->browser_ready) {
                state->is_on_game_page = false;
                InvalidatePendingResolve(state);
                KillTimer(hwnd, kTimerFitAndProxy);
                state->browser.Navigate(Get4399WeChatOAuthUrl());
            }
            break;

        case IDM_LOGIN_LOGOUT:
            if (state->browser_ready) {
                state->is_on_game_page = false;
                InvalidatePendingResolve(state);
                KillTimer(hwnd, kTimerFitAndProxy);
                state->browser.Navigate(Get4399LogoutUrl());
            }
            break;

        case IDM_LOGIN_VAULT: {
            ScopedDisableSpeedPanel guard(state);
            ShowAccountManagerDialog(hwnd);
            break;
        }

        case IDM_LOGIN_FORUM: {
            std::wstring forum_url = Get4399ForumUrl(state->game.bbs_id);
            ScopedDisableSpeedPanel guard(state);
            if (forum_url.empty()) {
                if (!state->is_closing && IsWindow(hwnd)) {
                    MessageBoxW(
                        hwnd,
                        L"未能生成有效的 4399 论坛网址。",
                        clean4399::APP_NAME,
                        MB_OK | MB_ICONWARNING);
                }
                break;
            }
            std::wstring err;
            if (!OpenExternalUrl(nullptr, forum_url, &err)) {
                if (!state->is_closing && IsWindow(hwnd)) {
                    MessageBoxW(
                        hwnd,
                        err.empty() ? L"无法调用系统默认浏览器打开论坛页面，请检查默认浏览器设置。" : err.c_str(),
                        clean4399::APP_NAME,
                        MB_OK | MB_ICONWARNING);
                }
            }
            break;
        }

        // ---- 设置菜单 ----
        case IDM_OPT_CONFIRM_EXIT:
            state->settings->confirm_exit = !state->settings->confirm_exit;
            SyncMenuStates(state);
            SaveSettingsQuietly(*state->settings);
            break;

        case IDM_OPT_ESC_EXIT:
            state->settings->esc_to_exit = !state->settings->esc_to_exit;
            SyncMenuStates(state);
            SaveSettingsQuietly(*state->settings);
            break;

        case IDM_OPT_ABOUT: {
            ScopedDisableSpeedPanel guard(state);
            std::wstring diag = state->browser_ready ? state->browser.GetFlashDiagnostics() : L"浏览器未就绪";
            std::wstring msg =
                std::wstring(APP_NAME) + L" v" + APP_VERSION + L"\n\n--- Flash 诊断信息 ---\n" + diag;
            MessageBoxW(hwnd, msg.c_str(), L"关于与 Flash 诊断", MB_OK | MB_ICONINFORMATION);
            break;
        }

        default:
            break;
    }
}

LRESULT CALLBACK GameWindowProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    GameWindowState* state = reinterpret_cast<GameWindowState*>(GetWindowLongPtrW(hwnd, GWLP_USERDATA));

    switch (msg) {
        case WM_NCCREATE: {
            auto* cs = reinterpret_cast<CREATESTRUCTW*>(lParam);
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(cs->lpCreateParams));
            return TRUE;
        }

        case WM_GETMINMAXINFO: {
            auto* mmi = reinterpret_cast<MINMAXINFO*>(lParam);
            if (mmi) {
                RECT wr = { 0, 0, kMinClientWidth, kMinClientHeight };
                const DWORD raw_style = static_cast<DWORD>(GetWindowLongPtrW(hwnd, GWL_STYLE));
                const DWORD style = raw_style ? raw_style : (WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN);
                const DWORD ex_style = static_cast<DWORD>(GetWindowLongPtrW(hwnd, GWL_EXSTYLE));
                const BOOL has_menu = (GetMenu(hwnd) != nullptr) ? TRUE : FALSE;
                const UINT dpi = GetWindowDpiSafe(hwnd);
                if (AdjustWindowRectExForDpiSafe(&wr, style, has_menu, ex_style, dpi)) {
                    mmi->ptMinTrackSize.x = wr.right - wr.left;
                    mmi->ptMinTrackSize.y = wr.bottom - wr.top;
                } else {
                    mmi->ptMinTrackSize.x = kMinClientWidth;
                    mmi->ptMinTrackSize.y = kMinClientHeight;
                }
            }
            return 0;
        }

        case WM_ERASEBKGND: {
            if (state && state->browser_ready) {
                return 1;
            }
            break;
        }

        case WM_ENTERSIZEMOVE: {
            if (state) state->is_sizing = true;
            return 0;
        }

        case WM_EXITSIZEMOVE: {
            if (state) {
                state->is_sizing = false;
                if (!state->is_closing && state->browser_ready && !IsIconic(hwnd)) {
                    bool applied_pending_zoom = false;
                    if (state->pending_zoom_resize && !state->is_fullscreen && !IsZoomed(hwnd)) {
                        state->pending_zoom_resize = false;
                        if (state->settings) {
                            ApplyZoomPercent(state, state->settings->default_zoom);
                            applied_pending_zoom = true;
                        }
                    }
                    if (!state->is_closing && state->browser_ready && !IsIconic(hwnd)) {
                        if (!applied_pending_zoom) {
                            ResizeAndFitBrowser(state, true);
                        }
                        if (state->is_on_game_page) {
                            SetTimer(hwnd, kTimerResizeDebounce, 150, nullptr);
                        }
                    }
                }
            }
            return 0;
        }

        case WM_DPICHANGED: {
            if (!state || state->is_closing || IsIconic(hwnd) || state->in_fullscreen_transition) {
                return 0;
            }
            RECT before_client = {};
            GetClientRect(hwnd, &before_client);
            if (state->is_fullscreen) {
                MONITORINFO mi = {};
                mi.cbSize = sizeof(MONITORINFO);
                HMONITOR hMon = (lParam != 0)
                    ? MonitorFromRect(reinterpret_cast<const RECT*>(lParam), MONITOR_DEFAULTTONEAREST)
                    : MonitorFromWindow(hwnd, MONITOR_DEFAULTTONEAREST);
                if (!hMon) {
                    hMon = MonitorFromWindow(hwnd, MONITOR_DEFAULTTONEAREST);
                }
                RECT fs_rect = { 0, 0, GetSystemMetrics(SM_CXSCREEN), GetSystemMetrics(SM_CYSCREEN) };
                if (hMon && GetMonitorInfoW(hMon, &mi)) {
                    fs_rect = mi.rcMonitor;
                }
                SetWindowPos(
                    hwnd,
                    nullptr,
                    fs_rect.left,
                    fs_rect.top,
                    fs_rect.right - fs_rect.left,
                    fs_rect.bottom - fs_rect.top,
                    SWP_NOZORDER | SWP_NOACTIVATE | SWP_NOOWNERZORDER);
            } else if (lParam != 0) {
                const auto* suggested = reinterpret_cast<const RECT*>(lParam);
                SetWindowPos(
                    hwnd,
                    nullptr,
                    suggested->left,
                    suggested->top,
                    suggested->right - suggested->left,
                    suggested->bottom - suggested->top,
                    SWP_NOZORDER | SWP_NOACTIVATE);
            }
            RECT after_client = {};
            GetClientRect(hwnd, &after_client);
            const bool client_changed =
                (after_client.right - after_client.left) != (before_client.right - before_client.left) ||
                (after_client.bottom - after_client.top) != (before_client.bottom - before_client.top);
            if (!state->is_closing && state->browser_ready && !IsIconic(hwnd) && !state->in_fullscreen_transition) {
                if (state->is_on_game_page) {
                    ResizeAndFitBrowser(state, true);
                    if (!state->is_sizing) {
                        SetTimer(hwnd, kTimerResizeDebounce, 150, nullptr);
                    }
                } else if (!client_changed || state->is_sizing) {
                    ResizeAndFitBrowser(state, false);
                }
            }
            return 0;
        }

        case WM_SIZE: {
            if (state && !state->is_closing && state->browser_ready) {
                if (wParam == SIZE_MINIMIZED) {
                    KillTimer(hwnd, kTimerResizeDebounce);
                    TrimProcessMemory();
                } else {
                    const bool defer_fit =
                        state->in_fullscreen_transition || (state->is_sizing && wParam != SIZE_MAXIMIZED);
                    if (defer_fit) {
                        RECT crc = {};
                        GetClientRect(hwnd, &crc);
                        state->browser.Resize(crc);
                    } else if (state->pending_zoom_resize && !IsIconic(hwnd) && !state->is_fullscreen && !IsZoomed(hwnd)) {
                        state->pending_zoom_resize = false;
                        ApplyZoomPercent(state, state->settings ? state->settings->default_zoom : 100);
                    } else {
                        ResizeAndFitBrowser(state);
                    }
                    if (!defer_fit) {
                        SetTimer(hwnd, kTimerResizeDebounce, 150, nullptr);
                    }
                }
            }
            return 0;
        }

        case WM_APP_DOCUMENT_COMPLETE: {
            if (!state || state->is_closing || !state->browser_ready || !state->is_on_game_page) {
                return 0;
            }
            const std::wstring cur_url = state->browser.GetCurrentUrl();
            const bool is_ie_error = IsIeErrorPageUrl(cur_url);
            if (!IsIconic(hwnd)) {
                RECT crc = {};
                GetClientRect(hwnd, &crc);
                state->browser.Resize(crc);
                if (!is_ie_error) {
                    state->browser.ActivateKillBitProxyIfNeeded(nullptr);
                    if (!state->is_closing && state->browser_ready && state->is_on_game_page) {
                        state->browser.FitGameToViewport(
                            crc.right - crc.left,
                            crc.bottom - crc.top,
                            state->game.width,
                            state->game.height,
                            true);
                    }
                }
            }
            if (!state->is_closing && state->browser_ready && state->is_on_game_page) {
                if (!is_ie_error || (IsIeNavCancelUrl(cur_url) && state->nav_cancel_retry_count < 2)) {
                    RestartGameFitTimer(state);
                }
            }
            return 0;
        }

        case WM_APP_LAUNCH_URL_RESOLVED: {
            if (!state || state->is_closing || !state->browser_ready || !state->resolve_state) {
                return 0;
            }
            std::wstring fresh_url;
            bool resolved_degraded = false;
            bool bypass_cache = false;
            bool has_result = false;
            EnterCriticalSection(&state->resolve_state->cs);
            if (!state->resolve_state->cancelled &&
                state->resolve_state->ready &&
                state->resolve_state->generation == state->resolve_gen) {
                fresh_url = std::move(state->resolve_state->resolved_url);
                resolved_degraded = state->resolve_state->resolved_degraded;
                bypass_cache = state->resolve_state->bypass_cache_after;
                state->resolve_state->ready = false;
                state->resolve_state->resolved_degraded = false;
                has_result = true;
            }
            LeaveCriticalSection(&state->resolve_state->cs);

            if (!has_result) {
                return 0;
            }
            state->resolve_in_flight = false;
            state->force_resolve_in_flight = false;

            if (fresh_url.empty()) {
                if (!state->launch_url.empty() && !state->launch_url_degraded) {
                    MessageBeep(MB_ICONEXCLAMATION);
                    UpdateGameWindowTitle(state);
                    NavigateToGameUrl(state, bypass_cache);
                } else {
                    state->launch_url.clear();
                    state->launch_url_degraded = true;
                    UpdateGameWindowTitle(state);
                    ScopedDisableSpeedPanel guard(state);
                    ShowModalSafeMessageBox(
                        state,
                        hwnd,
                        L"未能解析游戏启动地址，请检查网络连接后按 F5 或 Ctrl+F5 重试，或尝试通过菜单使用 Edge 打开。",
                        APP_NAME,
                        MB_OK | MB_ICONWARNING);
                }
                return 0;
            }
            if (resolved_degraded) {
                if (!state->launch_url.empty() && !state->launch_url_degraded) {
                    // Preserve known-good direct URL if a forced refresh temporarily degraded.
                    MessageBeep(MB_ICONEXCLAMATION);
                    UpdateGameWindowTitle(state);
                    NavigateToGameUrl(state, bypass_cache);
                    return 0;
                }
                state->launch_url = std::move(fresh_url);
                state->launch_url_degraded = true;
                UpdateGameWindowTitle(state);
                NavigateToGameUrl(state, bypass_cache);
                return 0;
            }
            state->launch_url = std::move(fresh_url);
            state->launch_url_degraded = false;
            UpdateGameWindowTitle(state);
            NavigateToGameUrl(state, bypass_cache);
            return 0;
        }

        case WM_COMMAND: {
            if (!IsWindowEnabled(hwnd)) return 0;
            if (lParam == 0 && state && !state->is_closing) {
                HandleCommand(state, LOWORD(wParam));
            }
            return 0;
        }

        case WM_CLOSE: {
            if (state) {
                if (state->is_closing) {
                    return 0;
                }
                state->is_closing = true;

                if (state->settings && state->settings->confirm_exit) {
                    ScopedDisableSpeedPanel guard(state);
                    int ans = ShowModalSafeMessageBox(
                        state,
                        hwnd,
                        L"确定要退出当前游戏窗口吗？",
                        APP_NAME,
                        MB_YESNO | MB_ICONQUESTION | MB_DEFBUTTON2);
                    if (ans != IDYES) {
                        state->is_closing = false;
                        if (state->browser_ready && state->resolve_state) {
                            bool should_repost = false;
                            EnterCriticalSection(&state->resolve_state->cs);
                            if (!state->resolve_state->cancelled &&
                                state->resolve_state->ready &&
                                state->resolve_state->generation == state->resolve_gen) {
                                should_repost = true;
                            }
                            LeaveCriticalSection(&state->resolve_state->cs);
                            if (should_repost) {
                                PostMessageW(hwnd, WM_APP_LAUNCH_URL_RESOLVED, 0, 0);
                            }
                        }
                        ResizeAndFitBrowser(state);
                        return 0;
                    }
                    guard.Release();
                }

                InvalidatePendingResolve(state, true);
                if (state->settings && state->settings->dirty) {
                    SaveSettingsQuietly(*state->settings);
                }

                ResetFlashTimeScaleSmoothly();
                if (state->speed_panel && IsWindow(state->speed_panel)) {
                    ScopedBoolFlag sync_guard(state->speed_panel_syncing);
                    DestroyWindow(state->speed_panel);
                    state->speed_panel = nullptr;
                }
                KillTimer(hwnd, kTimerFitAndProxy);
                KillTimer(hwnd, kTimerResizeDebounce);
                if (state->browser_ready) {
                    state->browser_ready = false;
                    state->browser.Destroy();
                }
                RestoreFlashTimeScale();

                if (state->settings && state->settings->clear_cache_on_exit) {
                    ClearSessionCacheSafe(hwnd);
                }
            }
            DestroyWindow(hwnd);
            return 0;
        }

        case WM_TIMER:
            if (wParam == kTimerResizeDebounce) {
                KillTimer(hwnd, kTimerResizeDebounce);
                if (state && !state->is_closing && state->browser_ready &&
                    !IsIconic(hwnd) && !state->is_sizing && !state->in_fullscreen_transition) {
                    ResizeAndFitBrowser(state, true);
                }
                return 0;
            }
            if (wParam == kTimerFitAndProxy && state && !state->is_closing && state->browser_ready) {
                if (!state->is_on_game_page) {
                    KillTimer(hwnd, kTimerFitAndProxy);
                    return 0;
                }
                if (IsIconic(hwnd)) {
                    return 0;
                }
                const std::wstring cur_url = state->browser.GetCurrentUrl();
                if (IsIeNavCancelUrl(cur_url)) {
                    if (state->resolve_in_flight) {
                        return 0;
                    }
                    if (state->nav_cancel_retry_cooldown > 0) {
                        --state->nav_cancel_retry_cooldown;
                    } else if (state->nav_cancel_retry_count < 2 && !state->launch_url.empty()) {
                        ++state->nav_cancel_retry_count;
                        state->nav_cancel_retry_cooldown = 2;
                        state->proxy_check_ticks = 0;
                        state->proxy_replace_resets = 0;
                        state->browser.Navigate(state->launch_url, BuildGameReferer(state->game), false);
                    } else {
                        ++state->proxy_check_ticks;
                        if (state->proxy_check_ticks >= 15) {
                            KillTimer(hwnd, kTimerFitAndProxy);
                        }
                    }
                    return 0;
                }
                if (IsIeErrorPageUrl(cur_url)) {
                    ++state->proxy_check_ticks;
                    if (state->proxy_check_ticks >= 15) {
                        KillTimer(hwnd, kTimerFitAndProxy);
                    }
                    return 0;
                }
                state->nav_cancel_retry_cooldown = 0;
                ++state->proxy_check_ticks;
                bool replaced_now = false;
                bool swapped = state->browser.ActivateKillBitProxyIfNeeded(&replaced_now);
                if (state->is_closing || !state->browser_ready || !state->is_on_game_page) {
                    KillTimer(hwnd, kTimerFitAndProxy);
                    return 0;
                }
                RECT crc = {};
                GetClientRect(hwnd, &crc);
                bool fitted = state->browser.FitGameToViewport(
                    crc.right - crc.left,
                    crc.bottom - crc.top,
                    state->game.width,
                    state->game.height,
                    replaced_now);
                if (replaced_now && state->proxy_replace_resets < 3) {
                    ++state->proxy_replace_resets;
                    state->proxy_check_ticks = 1;
                    return 0;
                }
                if ((fitted && swapped && state->proxy_check_ticks >= 6) || state->proxy_check_ticks >= 15) {
                    KillTimer(hwnd, kTimerFitAndProxy);
                }
                return 0;
            }
            break;

        case WM_DESTROY: {
            const bool should_post_quit = (state && state->entered_main_loop);
            ResetFlashTimeScaleSmoothly();
            KillTimer(hwnd, kTimerFitAndProxy);
            KillTimer(hwnd, kTimerResizeDebounce);
            if (state) {
                state->is_closing = true;
                InvalidatePendingResolve(state, true);
                if (state->speed_panel && IsWindow(state->speed_panel)) {
                    ScopedBoolFlag sync_guard(state->speed_panel_syncing);
                    DestroyWindow(state->speed_panel);
                    state->speed_panel = nullptr;
                }
                if (state->browser_ready) {
                    state->browser_ready = false;
                    state->browser.Destroy();
                }
                if (state->hMenu != nullptr && GetMenu(hwnd) != state->hMenu) {
                    DestroyMenu(state->hMenu);
                }
                state->hMenu = nullptr;
            }
            RestoreFlashTimeScale();
            if (should_post_quit) {
                PostQuitMessage(0);
            }
            return 0;
        }

        case WM_NCDESTROY: {
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
            break;
        }

        default:
            break;
    }

    return DefWindowProcW(hwnd, msg, wParam, lParam);
}

void LoadGameIcons(HINSTANCE hInstance, const GameEntry& game, GameWindowState& state) {
    std::wstring icon_path = GetIconPathForGame(game);
    if (!icon_path.empty()) {
        HICON big_ico = static_cast<HICON>(LoadImageW(
            nullptr, icon_path.c_str(), IMAGE_ICON,
            GetSystemMetrics(SM_CXICON), GetSystemMetrics(SM_CYICON),
            LR_LOADFROMFILE));
        HICON small_ico = static_cast<HICON>(LoadImageW(
            nullptr, icon_path.c_str(), IMAGE_ICON,
            GetSystemMetrics(SM_CXSMICON), GetSystemMetrics(SM_CYSMICON),
            LR_LOADFROMFILE));
        if (big_ico) {
            state.hIconBig = big_ico;
            state.ownsIconBig = true;
        }
        if (small_ico) {
            state.hIconSmall = small_ico;
            state.ownsIconSmall = true;
        }
    }

    if (!state.hIconBig) {
        state.hIconBig = LoadIconW(hInstance, MAKEINTRESOURCEW(IDI_APP_ICON));
        if (!state.hIconBig) {
            state.hIconBig = LoadIconW(nullptr, IDI_APPLICATION);
        }
    }
    if (!state.hIconSmall) {
        state.hIconSmall = state.hIconBig;
    }
}

void CleanupGameIcons(GameWindowState& state) {
    if (state.ownsIconBig && state.hIconBig) {
        DestroyIcon(state.hIconBig);
    }
    if (state.ownsIconSmall && state.hIconSmall) {
        DestroyIcon(state.hIconSmall);
    }
    state.hIconBig = nullptr;
    state.hIconSmall = nullptr;
    state.ownsIconBig = false;
    state.ownsIconSmall = false;
}

} // namespace

int RunGameWindow(HINSTANCE hInstance, const GameEntry& game, AppSettings& settings,
                  const std::wstring& initial_launch_url) {
    WNDCLASSEXW existing = {};
    if (!GetClassInfoExW(hInstance, kGameWindowClassName, &existing)) {
        WNDCLASSEXW wc = {};
        wc.cbSize = sizeof(WNDCLASSEXW);
        wc.style = 0;
        wc.lpfnWndProc = GameWindowProc;
        wc.hInstance = hInstance;
        wc.hIcon = LoadIconW(hInstance, MAKEINTRESOURCEW(IDI_APP_ICON));
        if (!wc.hIcon) {
            wc.hIcon = LoadIconW(nullptr, IDI_APPLICATION);
        }
        wc.hIconSm = wc.hIcon;
        wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
        wc.hbrBackground = reinterpret_cast<HBRUSH>(GetStockObject(BLACK_BRUSH));
        wc.lpszClassName = kGameWindowClassName;

        if (!RegisterClassExW(&wc)) {
            return 1;
        }
    }

    auto state = std::make_unique<GameWindowState>();
    state->hInstance = hInstance;
    state->game = game;
    state->settings = &settings;
    state->hMenu = BuildGameMenuBar();
    LoadGameIcons(hInstance, game, *state);

    const int client_w = std::max(kMinClientWidth, game.width > 0 ? game.width : kDefaultClientWidth);
    const int client_h = std::max(kMinClientHeight, game.height > 0 ? game.height : kDefaultClientHeight);

    const DWORD style = WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN;
    const DWORD ex_style = settings.always_on_top ? WS_EX_TOPMOST : 0;

    const UINT init_dpi = GetWindowDpiSafe(nullptr);
    RECT win_rc = { 0, 0, client_w, client_h };
    AdjustWindowRectExForDpiSafe(&win_rc, style, state->hMenu != nullptr ? TRUE : FALSE, ex_style, init_dpi);

    int win_w = win_rc.right - win_rc.left;
    int win_h = win_rc.bottom - win_rc.top;

    RECT work_rc = { 0, 0, GetSystemMetrics(SM_CXSCREEN), GetSystemMetrics(SM_CYSCREEN) };
    SystemParametersInfoW(SPI_GETWORKAREA, 0, &work_rc, 0);
    const int max_w = std::max(kMinClientWidth, static_cast<int>(work_rc.right - work_rc.left));
    const int max_h = std::max(kMinClientHeight, static_cast<int>(work_rc.bottom - work_rc.top));
    win_w = std::min(win_w, max_w);
    win_h = std::min(win_h, max_h);

    const int pos_x = work_rc.left + ((work_rc.right - work_rc.left) - win_w) / 2;
    const int pos_y = work_rc.top + ((work_rc.bottom - work_rc.top) - win_h) / 2;

    std::wstring title = BuildWindowTitle(game, settings);
    HWND hwnd = CreateWindowExW(
        ex_style,
        kGameWindowClassName,
        title.c_str(),
        style,
        pos_x, pos_y, win_w, win_h,
        nullptr,
        state->hMenu,
        hInstance,
        state.get());

    if (!hwnd) {
        if (state->hMenu) {
            DestroyMenu(state->hMenu);
            state->hMenu = nullptr;
        }
        CleanupGameIcons(*state);
        return 1;
    }

    state->hwnd = hwnd;

    if (state->hIconBig) {
        SendMessageW(hwnd, WM_SETICON, ICON_BIG, reinterpret_cast<LPARAM>(state->hIconBig));
    }
    if (state->hIconSmall) {
        SendMessageW(hwnd, WM_SETICON, ICON_SMALL, reinterpret_cast<LPARAM>(state->hIconSmall));
    }

    SyncMenuStates(state.get());

    RECT client_rc = {};
    GetClientRect(hwnd, &client_rc);
    if (state->browser.Create(hwnd, client_rc)) {
        state->browser_ready = true;
        state->is_on_game_page = true;
        state->browser.SetDocumentCompleteMessage(WM_APP_DOCUMENT_COMPLETE);

        const int initial_zoom = (settings.default_zoom == 75 ||
                                  settings.default_zoom == 100 ||
                                  settings.default_zoom == 125 ||
                                  settings.default_zoom == 150)
                                     ? settings.default_zoom
                                     : 100;
        ApplyZoomPercent(state.get(), initial_zoom);

        ShowWindow(hwnd, SW_SHOW);
        UpdateWindow(hwnd);

        if (!initial_launch_url.empty()) {
            state->launch_url = initial_launch_url;
            state->launch_url_degraded = false;
            NavigateToGameUrl(state.get(), false);
        } else {
            // Non-blocking initial URL resolution so the game window opens instantly.
            DispatchAsyncResolveLaunchUrl(state.get(), false);
        }
    } else {
        int ans = MessageBoxW(
            nullptr,
            L"内置浏览器组件初始化失败。\n是否改用 Microsoft Edge 应用模式打开此游戏？",
            APP_NAME,
            MB_YESNO | MB_ICONWARNING);
        if (ans == IDYES) {
            std::wstring fallback_url = NormalizeGameUrl(game.url);
            if (fallback_url.empty()) fallback_url = initial_launch_url;
            LaunchInEdgeAppMode(fallback_url, client_w, client_h);
        }
        DestroyWindow(hwnd);
        CleanupGameIcons(*state);
        return 1;
    }

    state->entered_main_loop = true;
    MSG msg = {};
    BOOL gm = 0;
    while ((gm = GetMessageW(&msg, nullptr, 0, 0)) > 0) {
        const bool in_speed_panel =
            state->speed_panel && IsWindow(state->speed_panel) && IsWindowVisible(state->speed_panel) &&
            (msg.hwnd == state->speed_panel || IsChild(state->speed_panel, msg.hwnd));
        const bool is_speed_edit =
            in_speed_panel && msg.hwnd != state->speed_panel && GetDlgCtrlID(msg.hwnd) == kIdSpdEdit;
        const bool in_main_window = (msg.hwnd == hwnd || IsChild(hwnd, msg.hwnd));

        if (msg.message == WM_KEYDOWN && !state->is_closing &&
            (in_main_window || in_speed_panel)) {
            const bool is_repeat = (msg.lParam & (1 << 30)) != 0;
            const WPARAM vk = msg.wParam;
            if (vk == '0' || vk == VK_NUMPAD0 || vk == '2' || vk == VK_NUMPAD2 ||
                vk == '3' || vk == VK_NUMPAD3 || vk == VK_UP || vk == VK_DOWN ||
                vk == VK_PRIOR || vk == VK_NEXT || vk == 'V' || vk == 'R') {
                const bool ctrl = (GetKeyState(VK_CONTROL) & 0x8000) != 0;
                const bool alt = (GetKeyState(VK_MENU) & 0x8000) != 0;
                const bool shift = (GetKeyState(VK_SHIFT) & 0x8000) != 0;
                if (ctrl && !alt) {
                    if (vk == 'V' && shift) {
                        if (!is_repeat) PostMessageW(hwnd, WM_COMMAND, MAKEWPARAM(IDM_SPEED_PANEL, 0), 0);
                        continue;
                    }
                    if (vk == 'R' && shift) {
                        if (!is_repeat) PostMessageW(hwnd, WM_COMMAND, MAKEWPARAM(IDM_ZOOM_FIX_STAGE, 0), 0);
                        continue;
                    }
                    if (!shift && !is_speed_edit) {
                        if (vk == '0' || vk == VK_NUMPAD0) {
                            if (!is_repeat) PostMessageW(hwnd, WM_COMMAND, MAKEWPARAM(IDM_SPEED_10, 0), 0);
                            continue;
                        }
                        if (vk == '2' || vk == VK_NUMPAD2) {
                            if (!is_repeat) PostMessageW(hwnd, WM_COMMAND, MAKEWPARAM(IDM_SPEED_20, 0), 0);
                            continue;
                        }
                        if (vk == '3' || vk == VK_NUMPAD3) {
                            if (!is_repeat) PostMessageW(hwnd, WM_COMMAND, MAKEWPARAM(IDM_SPEED_30, 0), 0);
                            continue;
                        }
                        if (vk == VK_UP) {
                            PostMessageW(hwnd, WM_COMMAND, MAKEWPARAM(IDM_SPEED_STEP_UP, 0), 0);
                            continue;
                        }
                        if (vk == VK_DOWN) {
                            PostMessageW(hwnd, WM_COMMAND, MAKEWPARAM(IDM_SPEED_STEP_DOWN, 0), 0);
                            continue;
                        }
                        if (vk == VK_PRIOR) {
                            if (!is_repeat) PostMessageW(hwnd, WM_COMMAND, MAKEWPARAM(IDM_SPEED_BIG_UP, 0), 0);
                            continue;
                        }
                        if (vk == VK_NEXT) {
                            if (!is_repeat) PostMessageW(hwnd, WM_COMMAND, MAKEWPARAM(IDM_SPEED_BIG_DOWN, 0), 0);
                            continue;
                        }
                    }
                }
            }
        }

        if (in_speed_panel) {
            if (msg.message == WM_KEYDOWN && msg.wParam == VK_RETURN && is_speed_edit) {
                PostMessageW(state->speed_panel, WM_COMMAND, MAKEWPARAM(kIdSpdApply, 0), 0);
                continue;
            }
            if (IsDialogMessageW(state->speed_panel, &msg)) {
                continue;
            }
        }

        if (msg.message == WM_KEYDOWN && !state->is_closing && in_main_window) {
            const bool is_repeat = (msg.lParam & (1 << 30)) != 0;
            const WPARAM vk = msg.wParam;
            if (vk == VK_F5) {
                const bool alt = (GetKeyState(VK_MENU) & 0x8000) != 0;
                const bool shift = (GetKeyState(VK_SHIFT) & 0x8000) != 0;
                if (!alt && !shift) {
                    if (!is_repeat) {
                        const bool ctrl = (GetKeyState(VK_CONTROL) & 0x8000) != 0;
                        PostMessageW(hwnd, WM_COMMAND, MAKEWPARAM(ctrl ? IDM_GAME_PAGE_REFRESH : IDM_GAME_REFRESH, 0), 0);
                    }
                    continue;
                }
            }
            if (vk == VK_F11) {
                const bool ctrl = (GetKeyState(VK_CONTROL) & 0x8000) != 0;
                const bool alt = (GetKeyState(VK_MENU) & 0x8000) != 0;
                const bool shift = (GetKeyState(VK_SHIFT) & 0x8000) != 0;
                if (!ctrl && !alt && !shift) {
                    if (!is_repeat) {
                        PostMessageW(hwnd, WM_COMMAND, MAKEWPARAM(IDM_GAME_FULLSCREEN, 0), 0);
                    }
                    continue;
                }
            }
            if (vk == VK_ESCAPE) {
                const bool mod = ((GetKeyState(VK_CONTROL) | GetKeyState(VK_MENU) | GetKeyState(VK_SHIFT)) & 0x8000) != 0;
                if (!mod && state->is_fullscreen) {
                    if (!is_repeat) PostMessageW(hwnd, WM_COMMAND, MAKEWPARAM(IDM_GAME_FULLSCREEN, 0), 0);
                    continue;
                }
                if (!mod && settings.esc_to_exit) {
                    if (!is_repeat) PostMessageW(hwnd, WM_CLOSE, 0, 0);
                    continue;
                }
            }
        }

        if (!state->is_on_game_page && state->browser_ready &&
            msg.message >= WM_KEYFIRST && msg.message <= WM_KEYLAST) {
            if (state->browser.TranslateBrowserAccelerator(&msg)) {
                continue;
            }
        }
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }

    // Always destroy the window before freeing icons or letting state leave scope
    state->entered_main_loop = false;
    if (IsWindow(hwnd)) {
        state->is_closing = true;
        DestroyWindow(hwnd);
    }
    if (state->browser_ready) {
        state->browser_ready = false;
        state->browser.Destroy();
    }
    RestoreFlashTimeScale();
    CleanupGameIcons(*state);

    return (gm == -1) ? 1 : static_cast<int>(msg.wParam);
}

} // namespace clean4399
