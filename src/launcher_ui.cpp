#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0601
#endif
#ifndef _WIN32_IE
#define _WIN32_IE 0x0600
#endif

#include "launcher_ui.h"
#include "common.h"
#include "resource.h"
#include "config.h"
#include "game_resolver.h"
#include "credential_store.h"
#include "game_tools.h"
#include "flash_isolator.h"

#include <commctrl.h>
#include <shellapi.h>
#include <algorithm>
#include <atomic>
#include <climits>
#include <cstdint>
#include <cwctype>
#include <memory>
#include <sstream>
#include <unordered_map>
#include <unordered_set>

#ifndef LVS_EX_DOUBLEBUFFER
#define LVS_EX_DOUBLEBUFFER 0x00010000
#endif

#ifndef EM_SETCUEBANNER
#define EM_SETCUEBANNER 0x1501
#endif

#ifndef WM_DPICHANGED
#define WM_DPICHANGED 0x02E0
#endif

#ifndef SBARS_TOOLTIPS
#define SBARS_TOOLTIPS 0x0800
#endif

#ifndef SB_SETTIPTEXTW
#define SB_SETTIPTEXTW (WM_USER + 17)
#endif

#ifndef SB_SETMINHEIGHT
#define SB_SETMINHEIGHT (WM_USER + 8)
#endif

#ifndef I_IMAGENONE
#define I_IMAGENONE (-2)
#endif

namespace clean4399 {

namespace {

constexpr const wchar_t* kGameDlgClass = L"Clean4399GameEditorDlg";

constexpr UINT WM_APP_LAUNCH_RESOLVED = WM_APP + 101;
constexpr UINT WM_APP_META_FETCHED = WM_APP + 102;

class ScopedCsLock {
public:
    explicit ScopedCsLock(CRITICAL_SECTION& cs) : cs_(cs) {
        EnterCriticalSection(&cs_);
    }
    ~ScopedCsLock() {
        LeaveCriticalSection(&cs_);
    }
    ScopedCsLock(const ScopedCsLock&) = delete;
    ScopedCsLock& operator=(const ScopedCsLock&) = delete;

private:
    CRITICAL_SECTION& cs_;
};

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

struct ScopedRedrawGuard {
    HWND hwnd = nullptr;

    explicit ScopedRedrawGuard(HWND target) : hwnd(target) {
        if (hwnd && IsWindow(hwnd)) {
            SendMessageW(hwnd, WM_SETREDRAW, FALSE, 0);
        } else {
            hwnd = nullptr;
        }
    }

    ~ScopedRedrawGuard() {
        Release();
    }

    void Release() {
        if (hwnd) {
            HWND target = hwnd;
            hwnd = nullptr;
            if (IsWindow(target)) {
                SendMessageW(target, WM_SETREDRAW, TRUE, 0);
                RedrawWindow(target, nullptr, nullptr,
                             RDW_ERASE | RDW_FRAME | RDW_INVALIDATE | RDW_ALLCHILDREN);
            }
        }
    }

    ScopedRedrawGuard(const ScopedRedrawGuard&) = delete;
    ScopedRedrawGuard& operator=(const ScopedRedrawGuard&) = delete;
};

bool Is4399HostUrl(const std::wstring& url) {
    std::wstring lower = url;
    std::transform(lower.begin(), lower.end(), lower.begin(),
                   [](wchar_t c) { return static_cast<wchar_t>(std::towlower(c)); });

    size_t pos = 0;
    if (lower.compare(0, 8, L"https://") == 0) {
        pos = 8;
    } else if (lower.compare(0, 7, L"http://") == 0) {
        pos = 7;
    } else {
        return false;
    }

    size_t auth_end = lower.find_first_of(L"/?#\\", pos);
    std::wstring authority = (auth_end == std::wstring::npos)
        ? lower.substr(pos)
        : lower.substr(pos, auth_end - pos);
    if (authority.empty()) {
        return false;
    }

    size_t at_pos = authority.rfind(L'@');
    std::wstring host_port = (at_pos == std::wstring::npos)
        ? authority
        : authority.substr(at_pos + 1);
    if (host_port.empty() || host_port.front() == L'[') {
        return false;
    }

    size_t colon_pos = host_port.find(L':');
    std::wstring host = (colon_pos == std::wstring::npos)
        ? host_port
        : host_port.substr(0, colon_pos);

    while (!host.empty() && host.back() == L'.') {
        host.pop_back();
    }

    if (host == L"4399.com") {
        return true;
    }
    constexpr wchar_t kSuffix[] = L".4399.com";
    constexpr size_t kSuffixLen = 9;
    return host.size() > kSuffixLen &&
           host.compare(host.size() - kSuffixLen, kSuffixLen, kSuffix) == 0;
}

constexpr COLORREF kBgColor = RGB(246, 248, 250);
constexpr COLORREF kTextPrimary = RGB(30, 41, 59);
constexpr COLORREF kTextMuted = RGB(100, 116, 139);

// Editor dialog control IDs
constexpr int IDC_DLG_NAME   = 3001;
constexpr int IDC_DLG_URL    = 3002;
constexpr int IDC_DLG_WIDTH  = 3003;
constexpr int IDC_DLG_HEIGHT = 3004;
constexpr int IDC_DLG_BBS    = 3005;
constexpr int IDC_DLG_FETCH  = 3006;

// -----------------------------------------------------------------------------
// DPI & Path Helpers
// -----------------------------------------------------------------------------
UINT GetWindowDpi(HWND hwnd) {
    if (hwnd) {
        using GetDpiForWindowFn = UINT(WINAPI*)(HWND);
        static const auto get_dpi_for_window = []() -> GetDpiForWindowFn {
            HMODULE user32 = GetModuleHandleW(L"user32.dll");
            if (!user32) return nullptr;
            return reinterpret_cast<GetDpiForWindowFn>(
                reinterpret_cast<void*>(GetProcAddress(user32, "GetDpiForWindow")));
        }();
        if (get_dpi_for_window) {
            UINT dpi = get_dpi_for_window(hwnd);
            if (dpi > 0) {
                return dpi;
            }
        }
    }

    HDC hdc = GetDC(hwnd);
    if (hdc) {
        int dpi = GetDeviceCaps(hdc, LOGPIXELSX);
        ReleaseDC(hwnd, hdc);
        if (dpi > 0) {
            return static_cast<UINT>(dpi);
        }
    }
    return 96;
}

int ScaleDpi(int px, UINT dpi) {
    return MulDiv(px, static_cast<int>(dpi), 96);
}

BOOL AdjustRectForDpi(RECT* rc, DWORD style, BOOL has_menu, DWORD ex_style, UINT dpi) {
    using AdjustWindowRectExForDpiFn = BOOL(WINAPI*)(LPRECT, DWORD, BOOL, DWORD, UINT);
    static const auto fn = []() -> AdjustWindowRectExForDpiFn {
        HMODULE user32 = GetModuleHandleW(L"user32.dll");
        if (!user32) return nullptr;
        return reinterpret_cast<AdjustWindowRectExForDpiFn>(
            reinterpret_cast<void*>(GetProcAddress(user32, "AdjustWindowRectExForDpi")));
    }();
    if (fn) {
        return fn(rc, style, has_menu, ex_style, dpi);
    }
    return AdjustWindowRectEx(rc, style, has_menu, ex_style);
}

RECT GetMonitorWorkArea(HWND ref_hwnd) {
    HMONITOR hmon = nullptr;
    if (ref_hwnd && IsWindow(ref_hwnd)) {
        hmon = MonitorFromWindow(ref_hwnd, MONITOR_DEFAULTTONEAREST);
    }
    if (!hmon) {
        hmon = MonitorFromWindow(nullptr, MONITOR_DEFAULTTOPRIMARY);
    }
    MONITORINFO mi{};
    mi.cbSize = sizeof(mi);
    if (hmon && GetMonitorInfoW(hmon, &mi)) {
        return mi.rcWork;
    }
    RECT rc{};
    if (SystemParametersInfoW(SPI_GETWORKAREA, 0, &rc, 0)) {
        return rc;
    }
    rc.left = 0;
    rc.top = 0;
    rc.right = GetSystemMetrics(SM_CXSCREEN);
    rc.bottom = GetSystemMetrics(SM_CYSCREEN);
    return rc;
}

void ClampRectToWorkArea(const RECT& work, int& x, int& y, int& w, int& h) {
    const int work_w = static_cast<int>(work.right - work.left);
    const int work_h = static_cast<int>(work.bottom - work.top);
    if (work_w <= 0 || work_h <= 0) {
        w = std::max(1, w);
        h = std::max(1, h);
        return;
    }
    w = std::clamp(w, 1, work_w);
    h = std::clamp(h, 1, work_h);
    x = std::clamp(x, static_cast<int>(work.left), static_cast<int>(work.right) - w);
    y = std::clamp(y, static_cast<int>(work.top), static_cast<int>(work.bottom) - h);
}

bool IsButtonControl(HWND hwnd) {
    if (!hwnd || !IsWindow(hwnd)) return false;
    wchar_t cls[32] = {};
    return GetClassNameW(hwnd, cls, 32) > 0 && _wcsicmp(cls, L"Button") == 0;
}

void SetPushButtonType(HWND btn, DWORD target_type) {
    if (!btn || !IsWindow(btn)) return;
    const DWORD style = static_cast<DWORD>(GetWindowLongPtrW(btn, GWL_STYLE));
    const DWORD current_type = style & static_cast<DWORD>(BS_TYPEMASK);
    if (current_type == target_type) return;
    if (current_type != BS_PUSHBUTTON && current_type != BS_DEFPUSHBUTTON) return;
    const DWORD new_style = (style & 0xFFFFu & ~static_cast<DWORD>(BS_TYPEMASK)) | target_type;
    SendMessageW(btn, BM_SETSTYLE, static_cast<WPARAM>(new_style), TRUE);
}

void SetDefaultPushButton(HWND parent, HWND target_btn) {
    if (!parent || !IsWindow(parent)) return;
    for (HWND child = GetWindow(parent, GW_CHILD); child; child = GetWindow(child, GW_HWNDNEXT)) {
        if (child == target_btn) continue;
        if (IsButtonControl(child)) {
            SetPushButtonType(child, BS_PUSHBUTTON);
        }
    }
    if (target_btn && IsWindow(target_btn) && IsChild(parent, target_btn) &&
        IsButtonControl(target_btn) && IsWindowEnabled(target_btn)) {
        SetPushButtonType(target_btn, BS_DEFPUSHBUTTON);
    }
}

void SetControlEnabledSafe(HWND ctrl, bool enabled, HWND fallback_focus,
                           HWND default_btn = nullptr,
                           HWND* tracked_focus = nullptr) {
    if (!ctrl || !IsWindow(ctrl)) return;
    if (!enabled) {
        if (IsButtonControl(ctrl)) {
            SetPushButtonType(ctrl, BS_PUSHBUTTON);
        }
        const bool can_fallback = fallback_focus && fallback_focus != ctrl &&
                                  IsWindow(fallback_focus) && IsWindowEnabled(fallback_focus);
        if (GetFocus() == ctrl && can_fallback) {
            SetFocus(fallback_focus);
            if (tracked_focus) {
                *tracked_focus = fallback_focus;
            }
        } else if (tracked_focus && *tracked_focus == ctrl && can_fallback) {
            *tracked_focus = fallback_focus;
        }
        if (default_btn && default_btn != ctrl &&
            IsButtonControl(default_btn) && IsWindowEnabled(default_btn)) {
            HWND parent = GetParent(default_btn);
            if (parent && IsWindow(parent)) {
                SetDefaultPushButton(parent, default_btn);
            } else {
                SetPushButtonType(default_btn, BS_DEFPUSHBUTTON);
            }
        }
    }
    EnableWindow(ctrl, enabled ? TRUE : FALSE);
}

void SaveChildFocus(HWND parent, HWND& last_focused_ctrl) {
    HWND focused = GetFocus();
    if (focused && IsWindow(focused) && IsChild(parent, focused)) {
        last_focused_ctrl = focused;
    }
}

void RestoreChildFocus(HWND parent, HWND& last_focused_ctrl, HWND fallback_ctrl) {
    auto is_focusable_child = [parent](HWND ctrl) -> bool {
        return ctrl && IsWindow(ctrl) && IsChild(parent, ctrl) &&
               IsWindowVisible(ctrl) && IsWindowEnabled(ctrl);
    };
    if (is_focusable_child(last_focused_ctrl)) {
        SetFocus(last_focused_ctrl);
        return;
    }
    if (is_focusable_child(fallback_ctrl)) {
        last_focused_ctrl = fallback_ctrl;
        SetFocus(fallback_ctrl);
    }
}

std::wstring GetCurrentExePath() {
    DWORD cap = MAX_PATH;
    constexpr DWORD kMaxCap = 32768;
    while (cap <= kMaxCap) {
        std::wstring buf(cap, L'\0');
        DWORD len = GetModuleFileNameW(nullptr, buf.data(), cap);
        if (len == 0) {
            return {};
        }
        if (len < cap) {
            buf.resize(len);
            return buf;
        }
        if (cap == kMaxCap) {
            return {};
        }
        cap = (cap > kMaxCap / 2) ? kMaxCap : cap * 2;
    }
    return {};
}

std::wstring TrimWide(const std::wstring& s) {
    size_t start = 0;
    while (start < s.size() && std::iswspace(s[start])) {
        ++start;
    }
    size_t end = s.size();
    while (end > start && std::iswspace(s[end - 1])) {
        --end;
    }
    return s.substr(start, end - start);
}

bool LooksLikePlayableFileUrl(const std::wstring& u) {
    std::wstring low = TrimWide(u);
    std::transform(low.begin(), low.end(), low.begin(),
                   [](wchar_t c) { return static_cast<wchar_t>(std::towlower(c)); });
    if (low.empty()) return false;
    size_t cut = low.find_first_of(L"?#");
    std::wstring path = (cut == std::wstring::npos) ? low : low.substr(0, cut);
    if (path.empty() || path.back() == L'/') return false;
    auto ends_with = [&](const wchar_t* ext) {
        std::wstring e(ext);
        return path.size() >= e.size() &&
               path.compare(path.size() - e.size(), e.size(), e) == 0;
    };
    return ends_with(L".swf") || ends_with(L".htm") || ends_with(L".html") ||
           ends_with(L".php") || ends_with(L".asp") || ends_with(L".aspx");
}

std::wstring StripHttpSchemeLower(const std::wstring& url) {
    std::wstring low = TrimWide(url);
    std::transform(low.begin(), low.end(), low.begin(),
                   [](wchar_t c) { return static_cast<wchar_t>(std::towlower(c)); });
    if (low.compare(0, 8, L"https://") == 0) {
        return low.substr(8);
    }
    if (low.compare(0, 7, L"http://") == 0) {
        return low.substr(7);
    }
    return low;
}

bool IsSameNormalizedUrl(const std::wstring& a, const std::wstring& b) {
    std::wstring na = StripHttpSchemeLower(NormalizeGameUrl(a));
    std::wstring nb = StripHttpSchemeLower(NormalizeGameUrl(b));
    return !na.empty() && na == nb;
}

std::wstring GetWindowTextStr(HWND hwnd) {
    int len = GetWindowTextLengthW(hwnd);
    if (len <= 0) return L"";
    std::wstring buf(static_cast<size_t>(len) + 1, L'\0');
    int copied = GetWindowTextW(hwnd, buf.data(), len + 1);
    buf.resize(copied > 0 ? static_cast<size_t>(copied) : 0);
    return buf;
}

HFONT CreateUiFont(int height_px, int weight = FW_NORMAL) {
    return CreateFontW(
        -height_px, 0, 0, 0, weight,
        FALSE, FALSE, FALSE,
        DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
        CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_DONTCARE,
        L"Microsoft YaHei UI"
    );
}

void ApplyFont(HWND hwnd, HFONT font) {
    if (hwnd && font) {
        SendMessageW(hwnd, WM_SETFONT, reinterpret_cast<WPARAM>(font), TRUE);
    }
}

std::wstring GetDataJsonPath() {
    return GetDataDir() + L"\\data.json";
}

// -----------------------------------------------------------------------------
// Dynamic Win32 Add / Edit Game Modal Dialog
// -----------------------------------------------------------------------------
struct MetaFetchContext {
    CRITICAL_SECTION cs{};
    bool cancelled = false;
    bool done = false;
    bool success = false;
    HWND target_hwnd = nullptr;
    std::wstring requested_url;
    std::wstring swf_url;
    int width = 0;
    int height = 0;

    MetaFetchContext() {
        InitializeCriticalSection(&cs);
    }
    ~MetaFetchContext() {
        DeleteCriticalSection(&cs);
    }
    MetaFetchContext(const MetaFetchContext&) = delete;
    MetaFetchContext& operator=(const MetaFetchContext&) = delete;
};

DWORD WINAPI MetaFetchThreadProc(LPVOID param) {
    std::unique_ptr<std::shared_ptr<MetaFetchContext>> holder(
        static_cast<std::shared_ptr<MetaFetchContext>*>(param));
    if (!holder || !*holder) {
        return 0;
    }
    std::shared_ptr<MetaFetchContext> ctx = *holder;
    holder.reset();

    std::wstring url;
    {
        ScopedCsLock lock(ctx->cs);
        if (ctx->cancelled) {
            return 0;
        }
        url = ctx->requested_url;
    }

    std::wstring swf_url;
    int w = 0;
    int h = 0;
    bool ok = Fetch4399GameMetadata(url, swf_url, w, h);

    {
        ScopedCsLock lock(ctx->cs);
        ctx->success = ok;
        ctx->swf_url = std::move(swf_url);
        ctx->width = w;
        ctx->height = h;
        ctx->done = true;
        if (!ctx->cancelled && ctx->target_hwnd && IsWindow(ctx->target_hwnd)) {
            PostMessageW(ctx->target_hwnd, WM_APP_META_FETCHED, 0, 0);
        }
    }
    return 0;
}

std::wstring GetEffectiveDisplayUrl(const GameEntry& g) {
    std::wstring u = TrimWide(g.url);
    if (!u.empty()) return u;
    u = TrimWide(g.real_url);
    if (!u.empty()) return u;
    return TrimWide(g.src);
}

struct GameEditorState {
    bool is_edit = false;
    bool accepted = false;
    bool done = false;
    bool is_fetching = false;
    bool showing_msgbox = false;
    bool deferred_meta_fetch = false;
    bool url_from_fallback = false;
    UINT dpi = 96;
    HWND parent_hwnd = nullptr;
    GameEntry entry;
    std::wstring original_url;
    std::wstring fetched_swf;
    std::wstring fetched_for_url;
    std::shared_ptr<MetaFetchContext> active_fetch;

    HFONT font_ui = nullptr;
    HBRUSH bg_brush = nullptr;

    HWND hLblName = nullptr;
    HWND hLblUrl = nullptr;
    HWND hLblWidth = nullptr;
    HWND hLblHeight = nullptr;
    HWND hLblBbs = nullptr;

    HWND hEditName = nullptr;
    HWND hEditUrl = nullptr;
    HWND hEditWidth = nullptr;
    HWND hEditHeight = nullptr;
    HWND hEditBbs = nullptr;

    HWND hBtnFetch = nullptr;
    HWND hBtnOk = nullptr;
    HWND hBtnCancel = nullptr;
    HWND last_focused_ctrl = nullptr;
};

int ShowEditorMessageBox(HWND dlg, GameEditorState* st,
                         const wchar_t* text, const wchar_t* title, UINT flags) {
    if (st && st->showing_msgbox) {
        return 0;
    }
    if (st) {
        SaveChildFocus(dlg, st->last_focused_ctrl);
        st->showing_msgbox = true;
    }
    int res = MessageBoxW(dlg, text, title, flags);
    if (st) {
        st->showing_msgbox = false;
        if (!st->done && st->parent_hwnd && IsWindow(st->parent_hwnd)) {
            EnableWindow(st->parent_hwnd, FALSE);
        }
        if (st->deferred_meta_fetch) {
            st->deferred_meta_fetch = false;
            if (!st->done && dlg && IsWindow(dlg) && st->active_fetch) {
                if (!PostMessageW(dlg, WM_APP_META_FETCHED, 0, 0)) {
                    {
                        ScopedCsLock lock(st->active_fetch->cs);
                        st->active_fetch->cancelled = true;
                        st->active_fetch->target_hwnd = nullptr;
                    }
                    st->active_fetch.reset();
                    st->is_fetching = false;
                    if (st->hBtnFetch && IsWindow(st->hBtnFetch)) {
                        SetWindowTextW(st->hBtnFetch, L"识别尺寸");
                        EnableWindow(st->hBtnFetch, TRUE);
                    }
                }
            }
        }
    }
    return res;
}

bool ParseDimension(const std::wstring& text, int min_val, int max_val, int& out_val) {
    std::wstring trimmed = TrimWide(text);
    if (trimmed.empty()) return false;
    wchar_t* end_ptr = nullptr;
    long val = wcstol(trimmed.c_str(), &end_ptr, 10);
    if (!end_ptr || *end_ptr != L'\0') return false;
    if (val < min_val || val > max_val) return false;
    out_val = static_cast<int>(val);
    return true;
}

void ApplyEditorFonts(GameEditorState* st) {
    if (!st || !st->font_ui) return;
    ApplyFont(st->hLblName, st->font_ui);
    ApplyFont(st->hLblUrl, st->font_ui);
    ApplyFont(st->hLblWidth, st->font_ui);
    ApplyFont(st->hLblHeight, st->font_ui);
    ApplyFont(st->hLblBbs, st->font_ui);
    ApplyFont(st->hEditName, st->font_ui);
    ApplyFont(st->hEditUrl, st->font_ui);
    ApplyFont(st->hEditWidth, st->font_ui);
    ApplyFont(st->hEditHeight, st->font_ui);
    ApplyFont(st->hEditBbs, st->font_ui);
    ApplyFont(st->hBtnFetch, st->font_ui);
    ApplyFont(st->hBtnOk, st->font_ui);
    ApplyFont(st->hBtnCancel, st->font_ui);
}

void LayoutEditorControls(GameEditorState* st) {
    if (!st) return;
    const UINT dpi = st->dpi;
    const int label_x = ScaleDpi(18, dpi);
    const int label_w = ScaleDpi(82, dpi);
    const int label_h = ScaleDpi(22, dpi);
    const int label_y_off = ScaleDpi(4, dpi);
    const int edit_x = ScaleDpi(106, dpi);
    const int edit_w = ScaleDpi(336, dpi);
    const int edit_h = ScaleDpi(26, dpi);
    const int row_h = ScaleDpi(38, dpi);
    int y = ScaleDpi(20, dpi);

    // Row 1: Game name
    MoveWindow(st->hLblName, label_x, y + label_y_off, label_w, label_h, TRUE);
    MoveWindow(st->hEditName, edit_x, y, edit_w, edit_h, TRUE);
    y += row_h;

    // Row 2: Game URL + auto-fetch button
    const int fetch_w = ScaleDpi(82, dpi);
    const int fetch_gap = ScaleDpi(6, dpi);
    MoveWindow(st->hLblUrl, label_x, y + label_y_off, label_w, label_h, TRUE);
    MoveWindow(st->hEditUrl, edit_x, y, edit_w - fetch_w - fetch_gap, edit_h, TRUE);
    MoveWindow(st->hBtnFetch, edit_x + edit_w - fetch_w, y - ScaleDpi(1, dpi), fetch_w, ScaleDpi(28, dpi), TRUE);
    y += row_h;

    // Row 3: Width & Height
    MoveWindow(st->hLblWidth, label_x, y + label_y_off, label_w, label_h, TRUE);
    MoveWindow(st->hEditWidth, edit_x, y, ScaleDpi(108, dpi), edit_h, TRUE);
    MoveWindow(st->hLblHeight, edit_x + ScaleDpi(132, dpi), y + label_y_off, ScaleDpi(80, dpi), label_h, TRUE);
    MoveWindow(st->hEditHeight, edit_x + ScaleDpi(216, dpi), y, ScaleDpi(120, dpi), edit_h, TRUE);
    y += row_h;

    // Row 4: Forum / BBS ID
    MoveWindow(st->hLblBbs, label_x, y + label_y_off, label_w, label_h, TRUE);
    MoveWindow(st->hEditBbs, edit_x, y, edit_w, edit_h, TRUE);
    y += row_h + ScaleDpi(14, dpi);

    // Row 5: OK / Cancel buttons
    const int btn_w = ScaleDpi(88, dpi);
    const int btn_h = ScaleDpi(32, dpi);
    const int btn_gap = ScaleDpi(10, dpi);
    MoveWindow(st->hBtnOk, edit_x + edit_w - btn_w * 2 - btn_gap, y, btn_w, btn_h, TRUE);
    MoveWindow(st->hBtnCancel, edit_x + edit_w - btn_w, y, btn_w, btn_h, TRUE);
}

LRESULT CALLBACK GameEditorProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    auto* st = reinterpret_cast<GameEditorState*>(GetWindowLongPtrW(hwnd, GWLP_USERDATA));

    switch (msg) {
    case WM_CREATE: {
        auto* cs = reinterpret_cast<CREATESTRUCTW*>(lParam);
        if (!cs || !cs->lpCreateParams) {
            return -1;
        }
        st = reinterpret_cast<GameEditorState*>(cs->lpCreateParams);
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(st));

        st->dpi = GetWindowDpi(hwnd);
        st->font_ui = CreateUiFont(ScaleDpi(15, st->dpi), FW_NORMAL);
        st->bg_brush = CreateSolidBrush(kBgColor);

        HINSTANCE hInst = cs->hInstance;

        auto makeLabel = [&](const wchar_t* text) -> HWND {
            return CreateWindowExW(
                0, L"STATIC", text,
                WS_CHILD | WS_VISIBLE | SS_LEFT,
                0, 0, 10, 10,
                hwnd, nullptr, hInst, nullptr);
        };

        // Game name
        st->hLblName = makeLabel(L"游戏名称：");
        st->hEditName = CreateWindowExW(
            WS_EX_CLIENTEDGE, L"EDIT", st->entry.name.c_str(),
            WS_CHILD | WS_VISIBLE | WS_TABSTOP | ES_AUTOHSCROLL,
            0, 0, 10, 10,
            hwnd, reinterpret_cast<HMENU>(static_cast<INT_PTR>(IDC_DLG_NAME)), hInst, nullptr);
        SendMessageW(st->hEditName, EM_SETCUEBANNER, FALSE, reinterpret_cast<LPARAM>(L"例如：洛克王国 / 赛尔号"));

        // Game URL + auto-fetch button
        st->hLblUrl = makeLabel(L"游戏地址：");
        std::wstring initial_url = GetEffectiveDisplayUrl(st->entry);
        st->hEditUrl = CreateWindowExW(
            WS_EX_CLIENTEDGE, L"EDIT", initial_url.c_str(),
            WS_CHILD | WS_VISIBLE | WS_TABSTOP | ES_AUTOHSCROLL,
            0, 0, 10, 10,
            hwnd, reinterpret_cast<HMENU>(static_cast<INT_PTR>(IDC_DLG_URL)), hInst, nullptr);
        SendMessageW(st->hEditUrl, EM_SETCUEBANNER, FALSE, reinterpret_cast<LPARAM>(L"https://www.4399.com/flash/..."));

        st->hBtnFetch = CreateWindowExW(
            0, L"BUTTON", L"识别尺寸",
            WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON,
            0, 0, 10, 10,
            hwnd, reinterpret_cast<HMENU>(static_cast<INT_PTR>(IDC_DLG_FETCH)), hInst, nullptr);

        // Width & Height
        st->hLblWidth = makeLabel(L"窗口宽度：");
        std::wstring w_str = std::to_wstring(st->entry.width > 0 ? st->entry.width : 950);
        st->hEditWidth = CreateWindowExW(
            WS_EX_CLIENTEDGE, L"EDIT", w_str.c_str(),
            WS_CHILD | WS_VISIBLE | WS_TABSTOP | ES_NUMBER,
            0, 0, 10, 10,
            hwnd, reinterpret_cast<HMENU>(static_cast<INT_PTR>(IDC_DLG_WIDTH)), hInst, nullptr);

        st->hLblHeight = makeLabel(L"窗口高度：");
        std::wstring h_str = std::to_wstring(st->entry.height > 0 ? st->entry.height : 600);
        st->hEditHeight = CreateWindowExW(
            WS_EX_CLIENTEDGE, L"EDIT", h_str.c_str(),
            WS_CHILD | WS_VISIBLE | WS_TABSTOP | ES_NUMBER,
            0, 0, 10, 10,
            hwnd, reinterpret_cast<HMENU>(static_cast<INT_PTR>(IDC_DLG_HEIGHT)), hInst, nullptr);

        // Forum / BBS ID
        st->hLblBbs = makeLabel(L"论坛 ID：");
        st->hEditBbs = CreateWindowExW(
            WS_EX_CLIENTEDGE, L"EDIT", st->entry.bbs_id.c_str(),
            WS_CHILD | WS_VISIBLE | WS_TABSTOP | ES_AUTOHSCROLL,
            0, 0, 10, 10,
            hwnd, reinterpret_cast<HMENU>(static_cast<INT_PTR>(IDC_DLG_BBS)), hInst, nullptr);
        SendMessageW(st->hEditBbs, EM_SETCUEBANNER, FALSE, reinterpret_cast<LPARAM>(L"选填，用于直达 4399 对应游戏论坛"));

        // OK / Cancel buttons
        st->hBtnOk = CreateWindowExW(
            0, L"BUTTON", L"保存",
            WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_DEFPUSHBUTTON,
            0, 0, 10, 10,
            hwnd, reinterpret_cast<HMENU>(static_cast<INT_PTR>(IDOK)), hInst, nullptr);

        st->hBtnCancel = CreateWindowExW(
            0, L"BUTTON", L"取消",
            WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON,
            0, 0, 10, 10,
            hwnd, reinterpret_cast<HMENU>(static_cast<INT_PTR>(IDCANCEL)), hInst, nullptr);

        ApplyEditorFonts(st);
        LayoutEditorControls(st);

        st->last_focused_ctrl = st->hEditName;
        SetFocus(st->hEditName);
        return 0;
    }

    case WM_ACTIVATE: {
        if (st) {
            if (LOWORD(wParam) == WA_INACTIVE) {
                SaveChildFocus(hwnd, st->last_focused_ctrl);
            } else if (HIWORD(wParam) == 0) {
                RestoreChildFocus(hwnd, st->last_focused_ctrl, st->hEditName);
            }
            return 0;
        }
        break;
    }

    case WM_SETFOCUS: {
        if (st) {
            RestoreChildFocus(hwnd, st->last_focused_ctrl, st->hEditName);
            return 0;
        }
        break;
    }

    case WM_DPICHANGED: {
        if (st) {
            UINT new_dpi = HIWORD(wParam);
            st->dpi = (new_dpi > 0) ? new_dpi : GetWindowDpi(hwnd);

            HFONT new_font = CreateUiFont(ScaleDpi(15, st->dpi), FW_NORMAL);
            HFONT old_font = st->font_ui;
            if (new_font) {
                st->font_ui = new_font;
            }
            ApplyEditorFonts(st);
            if (old_font && old_font != st->font_ui) {
                DeleteObject(old_font);
            }

            if (lParam) {
                const auto* suggested = reinterpret_cast<const RECT*>(lParam);
                SetWindowPos(
                    hwnd, nullptr,
                    suggested->left, suggested->top,
                    suggested->right - suggested->left,
                    suggested->bottom - suggested->top,
                    SWP_NOZORDER | SWP_NOACTIVATE);
            }
            LayoutEditorControls(st);
        }
        return 0;
    }

    case WM_CTLCOLORSTATIC: {
        if (st && st->bg_brush) {
            HDC hdc = reinterpret_cast<HDC>(wParam);
            SetBkMode(hdc, TRANSPARENT);
            SetTextColor(hdc, kTextPrimary);
            return reinterpret_cast<LRESULT>(st->bg_brush);
        }
        break;
    }

    case WM_ERASEBKGND: {
        if (st && st->bg_brush) {
            HDC hdc = reinterpret_cast<HDC>(wParam);
            RECT rc{};
            GetClientRect(hwnd, &rc);
            FillRect(hdc, &rc, st->bg_brush);
            return 1;
        }
        break;
    }

    case DM_GETDEFID: {
        if (st && st->hBtnOk && IsWindowEnabled(st->hBtnOk)) {
            return MAKELRESULT(IDOK, DC_HASDEFID);
        }
        return 0;
    }

    case WM_APP_META_FETCHED: {
        if (!st || !st->active_fetch) {
            return 0;
        }
        if (st->showing_msgbox) {
            st->deferred_meta_fetch = true;
            return 0;
        }
        st->deferred_meta_fetch = false;
        std::shared_ptr<MetaFetchContext> ctx = st->active_fetch;

        bool is_done = false;
        bool is_cancelled = false;
        bool ok = false;
        std::wstring requested_url;
        std::wstring swf_url;
        int w = 0;
        int h = 0;
        {
            ScopedCsLock lock(ctx->cs);
            is_done = ctx->done;
            is_cancelled = ctx->cancelled;
            ok = ctx->success;
            requested_url = ctx->requested_url;
            swf_url = ctx->swf_url;
            w = ctx->width;
            h = ctx->height;
        }

        if (!is_done) {
            return 0;
        }

        st->active_fetch.reset();
        st->is_fetching = false;
        SetWindowTextW(st->hBtnFetch, L"识别尺寸");
        EnableWindow(st->hBtnFetch, TRUE);

        if (is_cancelled || st->done) {
            return 0;
        }

        std::wstring current_norm = NormalizeGameUrl(TrimWide(GetWindowTextStr(st->hEditUrl)));
        if (current_norm != requested_url) {
            return 0;
        }

        if (ok) {
            const bool valid_dims = (w >= 320 && w <= 3840 && h >= 240 && h <= 2160);
            if (valid_dims) {
                SetWindowTextW(st->hEditWidth, std::to_wstring(w).c_str());
                SetWindowTextW(st->hEditHeight, std::to_wstring(h).c_str());
            }
            const bool has_valid_swf = (!swf_url.empty() && LooksLikePlayableFileUrl(swf_url));
            if (has_valid_swf) {
                st->fetched_swf = swf_url;
                st->fetched_for_url = requested_url;
            }
            if (valid_dims) {
                std::wstring info = L"已自动识别游戏信息。\n尺寸：" +
                                    std::to_wstring(w) + L" × " + std::to_wstring(h);
                ShowEditorMessageBox(hwnd, st, info.c_str(), L"识别成功", MB_OK | MB_ICONINFORMATION);
            } else if (has_valid_swf) {
                ShowEditorMessageBox(
                    hwnd, st,
                    L"已自动识别游戏启动地址，但未能获取有效窗口尺寸（需在 320×240 至 3840×2160 范围内），请手动确认宽高。",
                    L"识别成功", MB_OK | MB_ICONINFORMATION);
            } else {
                ShowEditorMessageBox(
                    hwnd, st,
                    L"未能从该地址自动识别有效的 4399 游戏尺寸（需在 320×240 至 3840×2160 范围内），请手动填写宽高。",
                    L"提示", MB_OK | MB_ICONWARNING);
            }
        } else {
            ShowEditorMessageBox(hwnd, st, L"未能从该地址自动识别 4399 游戏尺寸，请手动填写宽高。", L"提示", MB_OK | MB_ICONWARNING);
        }
        return 0;
    }

    case WM_COMMAND: {
        int id = LOWORD(wParam);
        int code = HIWORD(wParam);
        if (!st) break;

        if (id == IDC_DLG_URL && code == EN_CHANGE) {
            st->fetched_swf.clear();
            st->fetched_for_url.clear();
            st->deferred_meta_fetch = false;
            if (st->active_fetch) {
                {
                    ScopedCsLock lock(st->active_fetch->cs);
                    st->active_fetch->cancelled = true;
                    st->active_fetch->target_hwnd = nullptr;
                }
                st->active_fetch.reset();
            }
            if (st->is_fetching) {
                st->is_fetching = false;
                SetWindowTextW(st->hBtnFetch, L"识别尺寸");
                EnableWindow(st->hBtnFetch, TRUE);
            }
            return 0;
        }

        if (id == IDC_DLG_FETCH && code == BN_CLICKED) {
            if (st->is_fetching || st->showing_msgbox) {
                return 0;
            }
            std::wstring raw_url = TrimWide(GetWindowTextStr(st->hEditUrl));
            if (raw_url.empty()) {
                ShowEditorMessageBox(hwnd, st, L"请先输入 4399 游戏地址。", L"提示", MB_OK | MB_ICONINFORMATION);
                SetFocus(st->hEditUrl);
                return 0;
            }
            std::wstring norm_url = NormalizeGameUrl(raw_url);
            if (norm_url.empty()) {
                ShowEditorMessageBox(hwnd, st, L"游戏地址无效，请输入有效的 http:// 或 https:// 网址。", L"校验失败", MB_OK | MB_ICONWARNING);
                SetFocus(st->hEditUrl);
                return 0;
            }
            st->fetched_swf.clear();
            st->fetched_for_url.clear();

            auto ctx = std::make_shared<MetaFetchContext>();
            ctx->target_hwnd = hwnd;
            ctx->requested_url = norm_url;

            st->active_fetch = ctx;
            st->is_fetching = true;
            st->deferred_meta_fetch = false;
            SetWindowTextW(st->hBtnFetch, L"识别中...");
            SetControlEnabledSafe(st->hBtnFetch, false, st->hEditUrl, st->hBtnOk, &st->last_focused_ctrl);

            auto* holder = new std::shared_ptr<MetaFetchContext>(ctx);
            HANDLE hThread = CreateThread(nullptr, 0, MetaFetchThreadProc, holder, 0, nullptr);
            if (!hThread) {
                delete holder;
                st->active_fetch.reset();
                st->is_fetching = false;
                SetWindowTextW(st->hBtnFetch, L"识别尺寸");
                EnableWindow(st->hBtnFetch, TRUE);
                ShowEditorMessageBox(hwnd, st, L"创建识别线程失败。", L"提示", MB_OK | MB_ICONERROR);
                return 0;
            }
            CloseHandle(hThread);
            return 0;
        }

        if (id == IDOK && code == BN_CLICKED) {
            if (st->showing_msgbox) {
                return 0;
            }
            std::wstring name = TrimWide(GetWindowTextStr(st->hEditName));
            std::wstring raw_url = TrimWide(GetWindowTextStr(st->hEditUrl));
            std::wstring w_text = TrimWide(GetWindowTextStr(st->hEditWidth));
            std::wstring h_text = TrimWide(GetWindowTextStr(st->hEditHeight));
            std::wstring bbs = TrimWide(GetWindowTextStr(st->hEditBbs));

            if (name.empty()) {
                ShowEditorMessageBox(hwnd, st, L"请输入游戏名称。", L"校验失败", MB_OK | MB_ICONWARNING);
                SetFocus(st->hEditName);
                return 0;
            }
            if (raw_url.empty()) {
                ShowEditorMessageBox(hwnd, st, L"请输入游戏地址。", L"校验失败", MB_OK | MB_ICONWARNING);
                SetFocus(st->hEditUrl);
                return 0;
            }
            std::wstring norm_url = NormalizeGameUrl(raw_url);
            if (norm_url.empty()) {
                ShowEditorMessageBox(hwnd, st, L"游戏地址无效，请输入有效的 http:// 或 https:// 网址。", L"校验失败", MB_OK | MB_ICONWARNING);
                SetFocus(st->hEditUrl);
                return 0;
            }
            int width = 950;
            int height = 600;
            if (!ParseDimension(w_text, 320, 3840, width)) {
                ShowEditorMessageBox(hwnd, st, L"窗口宽度应为 320 到 3840 之间的整数。", L"校验失败", MB_OK | MB_ICONWARNING);
                SetFocus(st->hEditWidth);
                return 0;
            }
            if (!ParseDimension(h_text, 240, 2160, height)) {
                ShowEditorMessageBox(hwnd, st, L"窗口高度应为 240 到 2160 之间的整数。", L"校验失败", MB_OK | MB_ICONWARNING);
                SetFocus(st->hEditHeight);
                return 0;
            }

            if (st->entry.name != name) {
                st->entry.name = name;
                st->entry.raw_name_b64.clear();
            }
            const bool has_fresh_swf = (!st->fetched_swf.empty() &&
                                        st->fetched_for_url == norm_url &&
                                        LooksLikePlayableFileUrl(st->fetched_swf));
            const bool url_unchanged = (norm_url == st->original_url);
            if (st->url_from_fallback && url_unchanged) {
                if (has_fresh_swf) {
                    st->entry.real_url.clear();
                    st->entry.src = st->fetched_swf;
                }
            } else {
                st->entry.url = norm_url;
                if (!url_unchanged) {
                    st->entry.real_url.clear();
                    st->entry.src = has_fresh_swf ? st->fetched_swf : L"";
                } else if (has_fresh_swf) {
                    st->entry.real_url.clear();
                    st->entry.src = st->fetched_swf;
                }
                st->entry.type = Is4399HostUrl(norm_url) ? 1 : 3;
            }
            st->entry.width = width;
            st->entry.height = height;
            st->entry.bbs_id = bbs;

            if (st->active_fetch) {
                ScopedCsLock lock(st->active_fetch->cs);
                st->active_fetch->cancelled = true;
                st->active_fetch->target_hwnd = nullptr;
            }
            st->active_fetch.reset();
            st->is_fetching = false;

            st->accepted = true;
            st->done = true;
            return 0;
        }

        if (id == IDCANCEL && code == BN_CLICKED) {
            st->accepted = false;
            st->done = true;
            return 0;
        }
        break;
    }

    case WM_CLOSE:
        if (st) {
            st->accepted = false;
            st->done = true;
        }
        return 0;

    case WM_DESTROY:
        if (st) {
            st->done = true;
            if (st->active_fetch) {
                ScopedCsLock lock(st->active_fetch->cs);
                st->active_fetch->cancelled = true;
                st->active_fetch->target_hwnd = nullptr;
            }
        }
        return 0;

    case WM_NCDESTROY:
        if (st) {
            st->done = true;
            if (st->active_fetch) {
                ScopedCsLock lock(st->active_fetch->cs);
                st->active_fetch->cancelled = true;
                st->active_fetch->target_hwnd = nullptr;
            }
            st->active_fetch.reset();
            if (st->font_ui) {
                DeleteObject(st->font_ui);
                st->font_ui = nullptr;
            }
            if (st->bg_brush) {
                DeleteObject(st->bg_brush);
                st->bg_brush = nullptr;
            }
        }
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
        return 0;
    }

    return DefWindowProcW(hwnd, msg, wParam, lParam);
}

bool ShowGameEditorDialog(HINSTANCE hInstance, HWND parent, bool is_edit,
                          GameEntry& inout_entry, HWND* parent_last_focus = nullptr) {
    if (parent_last_focus && parent && IsWindow(parent)) {
        SaveChildFocus(parent, *parent_last_focus);
    }

    static bool class_registered = false;
    if (!class_registered) {
        WNDCLASSEXW wc{};
        wc.cbSize = sizeof(wc);
        wc.lpfnWndProc = GameEditorProc;
        wc.hInstance = hInstance;
        wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
        wc.hbrBackground = reinterpret_cast<HBRUSH>(COLOR_BTNFACE + 1);
        wc.lpszClassName = kGameDlgClass;
        if (RegisterClassExW(&wc) || GetLastError() == ERROR_CLASS_ALREADY_EXISTS) {
            class_registered = true;
        }
    }

    GameEditorState st;
    st.is_edit = is_edit;
    st.dpi = GetWindowDpi(parent);
    st.parent_hwnd = parent;
    st.entry = inout_entry;
    std::wstring init_url = TrimWide(inout_entry.url);
    if (init_url.empty()) {
        init_url = GetEffectiveDisplayUrl(inout_entry);
        st.url_from_fallback = !init_url.empty();
    }
    st.original_url = NormalizeGameUrl(init_url);

    const int dlg_w = ScaleDpi(472, st.dpi);
    const int dlg_h = ScaleDpi(274, st.dpi);

    DWORD style = WS_POPUP | WS_CAPTION | WS_SYSMENU | DS_MODALFRAME | WS_CLIPCHILDREN;
    DWORD ex_style = WS_EX_DLGMODALFRAME;
    RECT adj{0, 0, dlg_w, dlg_h};
    AdjustRectForDpi(&adj, style, FALSE, ex_style, st.dpi);
    int win_w = adj.right - adj.left;
    int win_h = adj.bottom - adj.top;

    RECT work = GetMonitorWorkArea(parent);
    const int work_w = std::max(1, static_cast<int>(work.right - work.left));
    const int work_h = std::max(1, static_cast<int>(work.bottom - work.top));
    int x = work.left + (work_w - win_w) / 2;
    int y = work.top + (work_h - win_h) / 2;
    RECT parent_rc{};
    if (parent && IsWindow(parent) && !IsIconic(parent) && GetWindowRect(parent, &parent_rc)) {
        x = parent_rc.left + ((parent_rc.right - parent_rc.left) - win_w) / 2;
        y = parent_rc.top + ((parent_rc.bottom - parent_rc.top) - win_h) / 2;
    }
    ClampRectToWorkArea(work, x, y, win_w, win_h);

    HWND dlg = CreateWindowExW(
        ex_style,
        kGameDlgClass,
        is_edit ? L"编辑游戏" : L"添加游戏",
        style,
        x, y,
        win_w, win_h,
        parent, nullptr, hInstance, &st);

    if (!dlg) return false;

    EnableWindow(parent, FALSE);
    ShowWindow(dlg, SW_SHOW);
    UpdateWindow(dlg);

    bool got_quit = false;
    int quit_code = 0;
    MSG msg{};
    while (!st.done) {
        BOOL gm = GetMessageW(&msg, nullptr, 0, 0);
        if (gm == 0) {
            got_quit = true;
            quit_code = static_cast<int>(msg.wParam);
            st.accepted = false;
            st.done = true;
            break;
        }
        if (gm < 0) {
            st.accepted = false;
            st.done = true;
            break;
        }
        if (!IsDialogMessageW(dlg, &msg)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }

    if (st.active_fetch) {
        ScopedCsLock lock(st.active_fetch->cs);
        st.active_fetch->cancelled = true;
        st.active_fetch->target_hwnd = nullptr;
    }
    st.active_fetch.reset();

    if (IsWindow(parent)) {
        EnableWindow(parent, TRUE);
    }
    if (IsWindow(dlg)) {
        DestroyWindow(dlg);
    }
    if (IsWindow(parent) && !got_quit) {
        SetForegroundWindow(parent);
    }
    if (got_quit) {
        PostQuitMessage(quit_code);
        return false;
    }

    if (st.accepted) {
        inout_entry = st.entry;
        return true;
    }
    return false;
}

// -----------------------------------------------------------------------------
// Main Launcher Window State & Helpers
// -----------------------------------------------------------------------------
struct LaunchResolveContext {
    CRITICAL_SECTION cs{};
    bool cancelled = false;
    bool done = false;
    bool degraded_to_portal = false;
    uint64_t catalog_version = 0;
    int game_id = 0;
    int width = 950;
    int height = 600;
    std::wstring source_url;
    std::wstring resolved_url;
    GameEntry game_snapshot;
    HWND target_hwnd = nullptr;

    LaunchResolveContext() {
        InitializeCriticalSection(&cs);
    }
    ~LaunchResolveContext() {
        DeleteCriticalSection(&cs);
    }
    LaunchResolveContext(const LaunchResolveContext&) = delete;
    LaunchResolveContext& operator=(const LaunchResolveContext&) = delete;
};

DWORD WINAPI LaunchResolveThreadProc(LPVOID param) {
    std::unique_ptr<std::shared_ptr<LaunchResolveContext>> holder(
        static_cast<std::shared_ptr<LaunchResolveContext>*>(param));
    if (!holder || !*holder) {
        return 0;
    }
    std::shared_ptr<LaunchResolveContext> ctx = *holder;
    holder.reset();

    GameEntry game_copy;
    {
        ScopedCsLock lock(ctx->cs);
        if (ctx->cancelled) {
            return 0;
        }
        game_copy = ctx->game_snapshot;
    }

    bool degraded = false;
    std::wstring resolved = ResolveLaunchUrl(game_copy, &degraded);

    {
        ScopedCsLock lock(ctx->cs);
        ctx->resolved_url = std::move(resolved);
        ctx->degraded_to_portal = degraded;
        ctx->done = true;
        if (!ctx->cancelled && ctx->target_hwnd && IsWindow(ctx->target_hwnd)) {
            PostMessageW(ctx->target_hwnd, WM_APP_LAUNCH_RESOLVED, 0, 0);
        }
    }
    return 0;
}

struct LauncherState {
    HINSTANCE hInstance = nullptr;
    GameCatalog* catalog = nullptr;
    AppSettings* settings = nullptr;
    UINT dpi = 96;

    HFONT font_ui = nullptr;
    HFONT font_title = nullptr;
    HFONT font_bold = nullptr;
    HBRUSH bg_brush = nullptr;
    HIMAGELIST img_list = nullptr;

    std::atomic<bool> is_resolving{false};
    bool is_populating = false;
    bool showing_msgbox = false;
    bool has_deferred_launch_resolved = false;
    WPARAM deferred_launch_wparam = 0;
    LPARAM deferred_launch_lparam = 0;
    uint64_t catalog_version = 0;
    std::shared_ptr<LaunchResolveContext> active_resolve;
    std::shared_ptr<bool> alive_flag = std::make_shared<bool>(true);
    std::wstring cached_flash_status_text;

    HWND hwnd = nullptr;
    HWND hTitleLabel = nullptr;
    HWND hEditSearch = nullptr;
    HWND hBtnSearch = nullptr;
    HWND hListView = nullptr;
    HWND hBtnPlay = nullptr;
    HWND hBtnFlashDir = nullptr;
    HWND hBtnAdd = nullptr;
    HWND hBtnEdit = nullptr;
    HWND hBtnDelete = nullptr;
    HWND hBtnRestore = nullptr;
    HWND hBtnShortcut = nullptr;
    HWND hBtnForum = nullptr;
    HWND hBtnAccounts = nullptr;
    HWND hStatusBar = nullptr;
    HWND last_focused_ctrl = nullptr;
};

struct LauncherCreateParams {
    LauncherState* state = nullptr;
    bool owned_by_window = false;
};

int GetSelectedGameId(const LauncherState* st) {
    if (!st || !st->hListView) return -1;
    int idx = ListView_GetNextItem(st->hListView, -1, LVNI_SELECTED);
    if (idx < 0) return -1;
    LVITEMW item{};
    item.mask = LVIF_PARAM;
    item.iItem = idx;
    if (!ListView_GetItem(st->hListView, &item)) return -1;
    return static_cast<int>(item.lParam);
}

GameEntry* GetSelectedGame(LauncherState* st) {
    if (!st || !st->catalog) return nullptr;
    int id = GetSelectedGameId(st);
    if (id < 0) return nullptr;
    auto it = st->catalog->games.find(id);
    if (it == st->catalog->games.end()) return nullptr;
    return &it->second;
}

void ApplyMainFonts(LauncherState* st) {
    if (!st) return;
    ApplyFont(st->hTitleLabel, st->font_title);
    ApplyFont(st->hEditSearch, st->font_ui);
    ApplyFont(st->hBtnSearch, st->font_ui);
    ApplyFont(st->hListView, st->font_ui);
    ApplyFont(st->hBtnPlay, st->font_bold);
    ApplyFont(st->hBtnFlashDir, st->font_ui);
    ApplyFont(st->hBtnAdd, st->font_ui);
    ApplyFont(st->hBtnEdit, st->font_ui);
    ApplyFont(st->hBtnDelete, st->font_ui);
    ApplyFont(st->hBtnRestore, st->font_ui);
    ApplyFont(st->hBtnShortcut, st->font_ui);
    ApplyFont(st->hBtnForum, st->font_ui);
    ApplyFont(st->hBtnAccounts, st->font_ui);
    ApplyFont(st->hStatusBar, st->font_ui);
}

void RecreateMainFonts(LauncherState* st) {
    if (!st) return;
    HFONT new_ui = CreateUiFont(ScaleDpi(15, st->dpi), FW_NORMAL);
    HFONT new_bold = CreateUiFont(ScaleDpi(16, st->dpi), FW_SEMIBOLD);
    HFONT new_title = CreateUiFont(ScaleDpi(20, st->dpi), FW_SEMIBOLD);

    HFONT old_ui = st->font_ui;
    HFONT old_bold = st->font_bold;
    HFONT old_title = st->font_title;

    if (new_ui) st->font_ui = new_ui;
    if (new_bold) st->font_bold = new_bold;
    if (new_title) st->font_title = new_title;

    ApplyMainFonts(st);

    if (old_ui && old_ui != st->font_ui) DeleteObject(old_ui);
    if (old_bold && old_bold != st->font_bold) DeleteObject(old_bold);
    if (old_title && old_title != st->font_title) DeleteObject(old_title);
}

bool RefreshFlashStatusCache(LauncherState* st) {
    if (!st) return false;
    FlashStatus flash_status = GetPrivateFlashStatus();
    std::wstring flash_text = flash_status.status_text;
    if (flash_text.empty()) {
        if (flash_status.private_ocx_active) {
            flash_text = L"私有隔离 Flash 已就绪（免安装模式）";
        } else if (flash_status.private_ocx_found) {
            flash_text = L"已检测到私有 Flash.ocx（待激活）";
        } else {
            flash_text = L"未检测到私有 Flash.ocx，请放入 data\\flash\\ 目录";
        }
    }
    if (st->cached_flash_status_text == flash_text) {
        return false;
    }
    st->cached_flash_status_text = std::move(flash_text);
    return true;
}

std::wstring FormatGameDisplayName(const GameEntry& g) {
    std::wstring trimmed = TrimWide(g.name);
    return trimmed.empty() ? (L"游戏 #" + std::to_wstring(g.id)) : trimmed;
}

void UpdateStatusBar(LauncherState* st) {
    if (!st || !st->hStatusBar || !st->catalog) return;

    std::wstring left_text;
    if (st->is_resolving.load()) {
        left_text = L"正在解析游戏地址...";
    } else {
        const GameEntry* g = GetSelectedGame(st);
        if (g) {
            left_text = FormatGameDisplayName(*g) + L"  |  " +
                        std::to_wstring(g->width) + L"×" + std::to_wstring(g->height);
            std::wstring display_url = GetEffectiveDisplayUrl(*g);
            if (!display_url.empty()) {
                left_text += L"  |  " + display_url;
            }
        } else {
            left_text = L"请选择一款游戏（双击图标或点击“进入游戏”即可独立进程启动）";
        }
    }

    if (st->cached_flash_status_text.empty()) {
        RefreshFlashStatusCache(st);
    }
    const std::wstring& flash_text = st->cached_flash_status_text;

    std::wstring right_text = L"共 " + std::to_wstring(st->catalog->games.size()) + L" 款游戏";
    SendMessageW(st->hStatusBar, SB_SETTEXTW, 0, reinterpret_cast<LPARAM>(left_text.c_str()));
    SendMessageW(st->hStatusBar, SB_SETTEXTW, 1, reinterpret_cast<LPARAM>(flash_text.c_str()));
    SendMessageW(st->hStatusBar, SB_SETTEXTW, 2, reinterpret_cast<LPARAM>(right_text.c_str()));

    SendMessageW(st->hStatusBar, SB_SETTIPTEXTW, 0, reinterpret_cast<LPARAM>(left_text.c_str()));
    SendMessageW(st->hStatusBar, SB_SETTIPTEXTW, 1, reinterpret_cast<LPARAM>(flash_text.c_str()));
    SendMessageW(st->hStatusBar, SB_SETTIPTEXTW, 2, reinterpret_cast<LPARAM>(right_text.c_str()));
}

void UpdateButtonStates(LauncherState* st) {
    if (!st) return;
    bool has_sel = (GetSelectedGame(st) != nullptr);
    bool resolving = st->is_resolving.load();
    SetControlEnabledSafe(st->hBtnPlay, has_sel && !resolving, st->hListView, nullptr, &st->last_focused_ctrl);
    SetControlEnabledSafe(st->hBtnAdd, !resolving, st->hListView, nullptr, &st->last_focused_ctrl);
    SetControlEnabledSafe(st->hBtnEdit, has_sel && !resolving, st->hListView, nullptr, &st->last_focused_ctrl);
    SetControlEnabledSafe(st->hBtnDelete, has_sel && !resolving, st->hListView, nullptr, &st->last_focused_ctrl);
    SetControlEnabledSafe(st->hBtnRestore, !resolving, st->hListView, nullptr, &st->last_focused_ctrl);
    SetControlEnabledSafe(st->hBtnShortcut, has_sel && !resolving, st->hListView, nullptr, &st->last_focused_ctrl);
    SetControlEnabledSafe(st->hBtnAccounts, !resolving, st->hListView, nullptr, &st->last_focused_ctrl);
    if (has_sel && !resolving && IsButtonControl(st->hBtnPlay)) {
        HWND focused = GetFocus();
        if (!focused || focused == st->hBtnPlay || !IsButtonControl(focused)) {
            SetDefaultPushButton(st->hwnd, st->hBtnPlay);
        }
    }
}

HICON LoadCustomGameIconScaled(const std::wstring& icon_path, int icon_sz) {
    if (!icon_path.empty() && GetFileAttributesW(icon_path.c_str()) != INVALID_FILE_ATTRIBUTES) {
        return static_cast<HICON>(LoadImageW(
            nullptr, icon_path.c_str(), IMAGE_ICON, icon_sz, icon_sz, LR_LOADFROMFILE));
    }
    return nullptr;
}

HICON LoadFallbackAppIconScaled(HINSTANCE hInstance, int icon_sz, bool& out_should_destroy) {
    out_should_destroy = false;
    HICON app_icon = static_cast<HICON>(LoadImageW(
        hInstance, MAKEINTRESOURCEW(IDI_APP_ICON), IMAGE_ICON, icon_sz, icon_sz, LR_DEFAULTCOLOR));
    if (app_icon) {
        out_should_destroy = true;
        return app_icon;
    }
    return LoadIconW(nullptr, IDI_APPLICATION);
}

std::vector<int> BuildOrderedGameIds(const GameCatalog& catalog) {
    std::vector<int> ordered_ids;
    ordered_ids.reserve(catalog.games.size());
    std::unordered_set<int> seen_ids;
    seen_ids.reserve(catalog.games.size());
    for (int id : catalog.order) {
        if (catalog.games.count(id) && seen_ids.insert(id).second) {
            ordered_ids.push_back(id);
        }
    }
    for (const auto& kv : catalog.games) {
        if (seen_ids.insert(kv.first).second) {
            ordered_ids.push_back(kv.first);
        }
    }
    return ordered_ids;
}

void PopulateGameList(LauncherState* st, int select_game_id, bool preserve_scroll = false,
                      const POINT* override_scroll_origin = nullptr) {
    if (!st || !st->hListView || !st->catalog) return;

    {
        ScopedBoolFlag populating_guard(st->is_populating);
        POINT prev_origin{};
        bool has_prev_origin = false;
        if (preserve_scroll) {
            if (override_scroll_origin) {
                prev_origin = *override_scroll_origin;
                has_prev_origin = true;
            } else {
                has_prev_origin = (ListView_GetOrigin(st->hListView, &prev_origin) != FALSE);
            }
        }

        ScopedRedrawGuard redraw_guard(st->hListView);
        ListView_DeleteAllItems(st->hListView);

        const int icon_sz = std::max(16, ScaleDpi(48, st->dpi));
        HIMAGELIST new_list = ImageList_Create(icon_sz, icon_sz, ILC_COLOR32 | ILC_MASK,
                                               static_cast<int>(st->catalog->games.size()) + 4, 8);
        if (new_list) {
            HIMAGELIST old_list = ListView_SetImageList(st->hListView, new_list, LVSIL_NORMAL);
            if (old_list && old_list != st->img_list) {
                ImageList_Destroy(old_list);
            }
            if (st->img_list) {
                ImageList_Destroy(st->img_list);
            }
            st->img_list = new_list;
        } else {
            HIMAGELIST old_list = ListView_SetImageList(st->hListView, nullptr, LVSIL_NORMAL);
            if (old_list && old_list != st->img_list) {
                ImageList_Destroy(old_list);
            }
            if (st->img_list) {
                ImageList_Destroy(st->img_list);
                st->img_list = nullptr;
            }
        }

        // Store fallback app icon once at index 0 for reuse across games without custom icons
        int fallback_img_index = I_IMAGENONE;
        if (st->img_list) {
            bool destroy_fallback = false;
            HICON fallback_icon = LoadFallbackAppIconScaled(st->hInstance, icon_sz, destroy_fallback);
            if (fallback_icon) {
                int added = ImageList_AddIcon(st->img_list, fallback_icon);
                if (added >= 0) {
                    fallback_img_index = added;
                }
                if (destroy_fallback) {
                    DestroyIcon(fallback_icon);
                }
            }
        }

        // Build deduplicated ordered ID list (respecting catalog.order, plus any extra map entries)
        std::vector<int> ordered_ids = BuildOrderedGameIds(*st->catalog);

        std::unordered_map<std::wstring, int> icon_cache;
        int target_index = -1;
        int item_idx = 0;
        for (int id : ordered_ids) {
            const GameEntry& game = st->catalog->games[id];

            int img_index = fallback_img_index;
            if (st->img_list) {
                std::wstring icon_path = GetIconPathForGame(game);
                if (!icon_path.empty()) {
                    std::wstring cache_key = icon_path;
                    std::transform(cache_key.begin(), cache_key.end(), cache_key.begin(),
                                   [](wchar_t c) { return static_cast<wchar_t>(std::towlower(c)); });
                    auto cache_it = icon_cache.find(cache_key);
                    if (cache_it != icon_cache.end()) {
                        img_index = cache_it->second;
                    } else {
                        int loaded_index = fallback_img_index;
                        HICON hCustomIcon = LoadCustomGameIconScaled(icon_path, icon_sz);
                        if (hCustomIcon) {
                            int added = ImageList_AddIcon(st->img_list, hCustomIcon);
                            DestroyIcon(hCustomIcon);
                            if (added >= 0) {
                                loaded_index = added;
                            }
                        }
                        icon_cache.emplace(std::move(cache_key), loaded_index);
                        img_index = loaded_index;
                    }
                }
            }

            std::wstring display_name = FormatGameDisplayName(game);
            LVITEMW lvi{};
            lvi.mask = LVIF_TEXT | LVIF_IMAGE | LVIF_PARAM;
            lvi.iItem = item_idx;
            lvi.iSubItem = 0;
            lvi.pszText = display_name.data();
            lvi.iImage = img_index;
            lvi.lParam = static_cast<LPARAM>(game.id);
            ListView_InsertItem(st->hListView, &lvi);

            if (game.id == select_game_id) {
                target_index = item_idx;
            }
            ++item_idx;
        }

        if (target_index < 0 && item_idx > 0) {
            target_index = 0;
        }
        if (target_index >= 0) {
            ListView_SetItemState(st->hListView, target_index, LVIS_SELECTED | LVIS_FOCUSED, LVIS_SELECTED | LVIS_FOCUSED);
        }

        if (has_prev_origin) {
            ListView_Arrange(st->hListView, LVA_DEFAULT);
            POINT cur_origin{};
            if (ListView_GetOrigin(st->hListView, &cur_origin)) {
                const int dx = prev_origin.x - cur_origin.x;
                const int dy = prev_origin.y - cur_origin.y;
                if (dx != 0 || dy != 0) {
                    ListView_Scroll(st->hListView, dx, dy);
                }
            }
        }

        if (target_index >= 0 && !override_scroll_origin) {
            ListView_EnsureVisible(st->hListView, target_index, FALSE);
        }

        redraw_guard.Release();
    }

    UpdateButtonStates(st);
    UpdateStatusBar(st);
}

void UpdateStatusBarParts(LauncherState* st, int client_w) {
    if (!st || !st->hStatusBar || client_w <= 0) return;

    const UINT dpi = st->dpi;
    const int status_min_h = ScaleDpi(24, dpi);
    SendMessageW(st->hStatusBar, SB_SETMINHEIGHT, status_min_h, 0);
    SendMessageW(st->hStatusBar, WM_SIZE, 0, 0);

    const int grip_w = ScaleDpi(20, dpi);
    const int min_count_w = ScaleDpi(110, dpi) + grip_w;
    const int min_left_w = ScaleDpi(140, dpi);

    int parts[3] = {};
    if (client_w <= min_count_w + min_left_w + ScaleDpi(120, dpi)) {
        // Very narrow window: proportional split so parts never invert or clip
        parts[0] = (client_w * 42) / 100;
        parts[1] = (client_w * 78) / 100;
        parts[2] = -1;
    } else {
        int avail = client_w - min_count_w;
        int flash_w = std::clamp((avail * 42) / 100, ScaleDpi(220, dpi), ScaleDpi(380, dpi));
        if (flash_w > (avail * 55) / 100) {
            flash_w = (avail * 55) / 100;
        }
        int left_w = avail - flash_w;
        if (left_w < min_left_w) {
            left_w = min_left_w;
            flash_w = std::max(ScaleDpi(80, dpi), avail - left_w);
        }
        parts[0] = left_w;
        parts[1] = left_w + flash_w;
        parts[2] = -1;
    }

    SendMessageW(st->hStatusBar, SB_SETPARTS, 3, reinterpret_cast<LPARAM>(parts));
}

void LayoutControls(LauncherState* st, int client_w, int client_h) {
    if (!st || client_w <= 0 || client_h <= 0) return;

    const UINT dpi = st->dpi;
    const int pad = ScaleDpi(14, dpi);
    const int top_bar_h = ScaleDpi(44, dpi);
    const int base_side_w = ScaleDpi(192, dpi);
    int status_h = ScaleDpi(24, dpi);

    // Status bar (3 parts: selected game info | private Flash status | game count)
    if (st->hStatusBar) {
        UpdateStatusBarParts(st, client_w);
        RECT sb_rc{};
        if (GetWindowRect(st->hStatusBar, &sb_rc)) {
            int actual_sb_h = sb_rc.bottom - sb_rc.top;
            if (actual_sb_h > 0) {
                status_h = actual_sb_h;
            }
        }
    }

    // Top bar: Title on left, Search box + button on right
    const int search_btn_w = ScaleDpi(92, dpi);
    const int search_gap = ScaleDpi(8, dpi);
    const int search_btn_x = client_w - pad - search_btn_w;
    const int max_search_edit_w = std::max(0, client_w - pad * 2 - search_btn_w - search_gap);
    const int desired_search_edit_w = std::min(ScaleDpi(280, dpi), std::max(ScaleDpi(150, dpi), client_w / 3));
    const int search_edit_w = std::min(desired_search_edit_w, max_search_edit_w);
    const int search_edit_x = std::max(pad, search_btn_x - search_gap - search_edit_w);

    const int title_w = std::max(0, search_edit_x - pad - ScaleDpi(12, dpi));
    MoveWindow(st->hTitleLabel, pad, ScaleDpi(12, dpi), title_w, ScaleDpi(28, dpi), TRUE);
    MoveWindow(st->hEditSearch, search_edit_x, ScaleDpi(11, dpi), search_edit_w, ScaleDpi(28, dpi), TRUE);
    MoveWindow(st->hBtnSearch, search_btn_x, ScaleDpi(10, dpi), search_btn_w, ScaleDpi(30, dpi), TRUE);

    // Main content region (on narrow windows, prioritize keeping the right sidebar unclipped
    // while shrinking list_w down to a positive width)
    const int content_top = pad + top_bar_h - ScaleDpi(6, dpi);
    const int content_bottom = client_h - status_h - pad;
    const int content_h = std::max(1, content_bottom - content_top);
    const int avail_content_w = std::max(2, client_w - pad * 3);
    const int side_w = std::max(1, std::min(base_side_w, avail_content_w - 1));
    const int list_w = std::max(1, avail_content_w - side_w);

    MoveWindow(st->hListView, pad, content_top, list_w, content_h, TRUE);

    // Right sidebar buttons (dynamically compress spacing & heights on high-DPI small screens
    // so all 9 buttons never overlap the bottom status bar)
    const int sx = pad * 2 + list_w;
    int sy = content_top;
    int gap = ScaleDpi(8, dpi);
    int group_gap = ScaleDpi(16, dpi);
    int play_h = ScaleDpi(38, dpi);
    int flash_h = ScaleDpi(32, dpi);
    int btn_h = ScaleDpi(30, dpi);

    const int default_gaps_h = gap * 6 + group_gap * 2;
    const int default_btns_h = play_h + flash_h + btn_h * 7;
    const int default_total_h = default_btns_h + default_gaps_h;
    const int side_avail_h = std::max(0, content_bottom - content_top);

    if (side_avail_h > 0 && default_total_h > side_avail_h) {
        const int min_gap = std::max(2, ScaleDpi(3, dpi));
        const int min_group_gap = std::max(4, ScaleDpi(6, dpi));
        const int min_gaps_h = min_gap * 6 + min_group_gap * 2;

        if (default_btns_h + min_gaps_h <= side_avail_h) {
            const int target_gaps_h = side_avail_h - default_btns_h;
            const int gap_span = std::max(1, default_gaps_h - min_gaps_h);
            const int keep = std::max(0, target_gaps_h - min_gaps_h);
            gap = min_gap + ((gap - min_gap) * keep) / gap_span;
            group_gap = min_group_gap + ((group_gap - min_group_gap) * keep) / gap_span;
        } else {
            gap = min_gap;
            group_gap = min_group_gap;

            const int min_play_h = std::max(20, ScaleDpi(24, dpi));
            const int min_flash_h = std::max(18, ScaleDpi(21, dpi));
            const int min_btn_h = std::max(18, ScaleDpi(20, dpi));
            const int min_btns_h = min_play_h + min_flash_h + min_btn_h * 7;
            const int target_btns_h = side_avail_h - min_gaps_h;

            if (target_btns_h >= min_btns_h) {
                const int btn_span = std::max(1, default_btns_h - min_btns_h);
                const int keep = target_btns_h - min_btns_h;
                play_h = min_play_h + ((play_h - min_play_h) * keep) / btn_span;
                flash_h = min_flash_h + ((flash_h - min_flash_h) * keep) / btn_span;
                btn_h = min_btn_h + ((btn_h - min_btn_h) * keep) / btn_span;
            } else {
                const int tight_avail_h = std::max(0, (client_h - status_h - ScaleDpi(2, dpi)) - content_top);
                gap = 2;
                group_gap = 4;
                int tight_gaps_h = gap * 6 + group_gap * 2;
                if (tight_avail_h < 9 * 18 + tight_gaps_h) {
                    gap = 1;
                    group_gap = 2;
                    tight_gaps_h = gap * 6 + group_gap * 2;
                }
                const int rem_btns_h = std::max(9 * 14, tight_avail_h - tight_gaps_h);
                btn_h = std::max(14, std::min(min_btn_h, rem_btns_h / 9));
                flash_h = std::max(14, std::min(min_flash_h, btn_h));
                play_h = std::max(14, std::min(min_play_h, rem_btns_h - flash_h - btn_h * 7));
            }
        }

        const int max_bottom = client_h - status_h;
        const int total_now = play_h + flash_h + btn_h * 7 + gap * 6 + group_gap * 2;
        int overflow = (sy + total_now) - max_bottom;
        if (overflow > 0) {
            const int reduce = std::min(overflow, std::max(0, play_h - 14));
            play_h -= reduce;
            overflow -= reduce;
        }
        if (overflow > 0) {
            const int reduce = std::min(overflow, std::max(0, flash_h - 14));
            flash_h -= reduce;
            overflow -= reduce;
        }
        if (overflow > 0 && btn_h > 14) {
            const int per_btn = std::min(btn_h - 14, (overflow + 6) / 7);
            btn_h -= per_btn;
        }
    }

    MoveWindow(st->hBtnPlay, sx, sy, side_w, play_h, TRUE);
    sy += play_h + gap;
    MoveWindow(st->hBtnFlashDir, sx, sy, side_w, flash_h, TRUE);
    sy += flash_h + group_gap;

    MoveWindow(st->hBtnAdd, sx, sy, side_w, btn_h, TRUE);
    sy += btn_h + gap;
    MoveWindow(st->hBtnEdit, sx, sy, side_w, btn_h, TRUE);
    sy += btn_h + gap;
    MoveWindow(st->hBtnDelete, sx, sy, side_w, btn_h, TRUE);
    sy += btn_h + gap;
    MoveWindow(st->hBtnRestore, sx, sy, side_w, btn_h, TRUE);
    sy += btn_h + group_gap;

    MoveWindow(st->hBtnShortcut, sx, sy, side_w, btn_h, TRUE);
    sy += btn_h + gap;
    MoveWindow(st->hBtnForum, sx, sy, side_w, btn_h, TRUE);
    sy += btn_h + gap;
    MoveWindow(st->hBtnAccounts, sx, sy, side_w, btn_h, TRUE);
}

std::wstring QuoteArgWin32(const std::wstring& s) {
    std::wstring out = L"\"";
    size_t bs = 0;
    for (wchar_t ch : s) {
        if (ch == L'\\') {
            ++bs;
        } else if (ch == L'"') {
            out.append(bs * 2 + 1, L'\\');
            out.push_back(L'"');
            bs = 0;
        } else {
            out.append(bs, L'\\');
            bs = 0;
            out.push_back(ch);
        }
    }
    out.append(bs * 2, L'\\');
    out.push_back(L'"');
    return out;
}

struct ScopedLauncherMsgBoxGuard {
    LauncherState* st = nullptr;
    std::shared_ptr<bool> alive;
    bool active = false;

    ScopedLauncherMsgBoxGuard(LauncherState* s, std::shared_ptr<bool> a)
        : st(s), alive(std::move(a)) {
        if (st && alive && *alive) {
            st->showing_msgbox = true;
            active = true;
        }
    }
    ~ScopedLauncherMsgBoxGuard() {
        if (active && st && alive && *alive) {
            st->showing_msgbox = false;
        }
    }
    ScopedLauncherMsgBoxGuard(const ScopedLauncherMsgBoxGuard&) = delete;
    ScopedLauncherMsgBoxGuard& operator=(const ScopedLauncherMsgBoxGuard&) = delete;
};

int ShowLauncherMessageBox(LauncherState* st, const wchar_t* text, const wchar_t* title, UINT flags) {
    if (st && st->showing_msgbox) {
        return 0;
    }
    std::shared_ptr<bool> alive = st ? st->alive_flag : nullptr;
    HWND owner = (st && st->hwnd && IsWindow(st->hwnd)) ? st->hwnd : nullptr;
    if (st && owner) {
        SaveChildFocus(owner, st->last_focused_ctrl);
    }

    int res = 0;
    {
        ScopedLauncherMsgBoxGuard guard(st, alive);
        res = MessageBoxW(owner, text, title, flags);
    }

    if (st && alive && *alive && st->has_deferred_launch_resolved) {
        const WPARAM wp = st->deferred_launch_wparam;
        const LPARAM lp = st->deferred_launch_lparam;
        st->has_deferred_launch_resolved = false;
        st->deferred_launch_wparam = 0;
        st->deferred_launch_lparam = 0;
        if (owner && IsWindow(owner) && st->active_resolve) {
            if (!PostMessageW(owner, WM_APP_LAUNCH_RESOLVED, wp, lp)) {
                if (st->active_resolve) {
                    ScopedCsLock lock(st->active_resolve->cs);
                    st->active_resolve->cancelled = true;
                    st->active_resolve->target_hwnd = nullptr;
                }
                st->active_resolve.reset();
                st->is_resolving.store(false);
                UpdateButtonStates(st);
                UpdateStatusBar(st);
            }
        }
    }
    return res;
}

void SpawnGameProcess(LauncherState* st, int game_id, const std::wstring& resolved_url = L"") {
    if (!st) return;

    std::wstring exe_path = GetCurrentExePath();
    if (exe_path.empty()) {
        ShowLauncherMessageBox(st, L"无法获取当前程序路径。", L"启动失败", MB_OK | MB_ICONERROR);
        return;
    }

    std::wstring cmd = QuoteArgWin32(exe_path);
    cmd += L" --play ";
    cmd += std::to_wstring(game_id);
    if (!resolved_url.empty()) {
        cmd += L" --url ";
        cmd += QuoteArgWin32(resolved_url);
    }

    STARTUPINFOW si{};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi{};

    BOOL ok = CreateProcessW(
        exe_path.c_str(),
        cmd.data(),
        nullptr, nullptr,
        FALSE,
        0,
        nullptr,
        GetExeDir().c_str(),
        &si, &pi);

    if (!ok) {
        DWORD err = GetLastError();
        std::wstring msg = L"拉起独立游戏进程失败（错误码：" + std::to_wstring(err) + L"）。";
        ShowLauncherMessageBox(st, msg.c_str(), L"启动失败", MB_OK | MB_ICONERROR);
        return;
    }

    CloseHandle(pi.hProcess);
    CloseHandle(pi.hThread);
}

bool GameEntryEqualsUi(const GameEntry& a, const GameEntry& b) {
    return a.id == b.id &&
           a.name == b.name &&
           a.raw_name_b64 == b.raw_name_b64 &&
           a.url == b.url &&
           a.real_url == b.real_url &&
           a.src == b.src &&
           a.type == b.type &&
           a.width == b.width &&
           a.height == b.height &&
           a.icon_file == b.icon_file &&
           a.bbs_id == b.bbs_id &&
           a.extra_json_fields == b.extra_json_fields;
}

bool GameCatalogListDiffers(const GameCatalog& a, const GameCatalog& b) {
    if (a.order != b.order || a.games.size() != b.games.size()) {
        return true;
    }
    auto it_a = a.games.begin();
    auto it_b = b.games.begin();
    while (it_a != a.games.end()) {
        if (it_a->first != it_b->first || !GameEntryEqualsUi(it_a->second, it_b->second)) {
            return true;
        }
        ++it_a;
        ++it_b;
    }
    return false;
}

bool GameCatalogDiffers(const GameCatalog& a, const GameCatalog& b) {
    return a.max_id != b.max_id ||
           a.last_selected_id != b.last_selected_id ||
           GameCatalogListDiffers(a, b);
}

void SyncMergedCatalog(LauncherState* st,
                       GameCatalog&& merged_catalog,
                       int preferred_select_id,
                       bool preserve_scroll) {
    if (!st || !st->catalog) {
        return;
    }
    const bool any_diff = GameCatalogDiffers(*st->catalog, merged_catalog);
    const bool list_diff = any_diff && GameCatalogListDiffers(*st->catalog, merged_catalog);
    if (!any_diff) {
        return;
    }
    *st->catalog = std::move(merged_catalog);
    if (list_diff) {
        ++st->catalog_version;
        const int select_id =
            (preferred_select_id > 0 && st->catalog->games.find(preferred_select_id) != st->catalog->games.end())
                ? preferred_select_id
                : st->catalog->last_selected_id;
        PopulateGameList(st, select_id, preserve_scroll);
    }
}

void LaunchSelectedGameProcess(LauncherState* st) {
    if (!st) return;

    // Prevent duplicate launches while a resolution worker is already in flight
    if (st->is_resolving.exchange(true)) {
        return;
    }

    GameEntry* game = GetSelectedGame(st);
    if (!game) {
        st->is_resolving.store(false);
        ShowLauncherMessageBox(st, L"请先选择一款游戏。", L"提示", MB_OK | MB_ICONINFORMATION);
        return;
    }

    GameEntry game_copy = *game;
    if (st->catalog->last_selected_id != game_copy.id) {
        const int prev_id = st->catalog->last_selected_id;
        st->catalog->last_selected_id = game_copy.id;
        GameCatalog merged_catalog;
        if (!SaveGameCatalog(GetDataJsonPath(), *st->catalog, &merged_catalog)) {
            st->catalog->last_selected_id = prev_id;
        } else {
            SyncMergedCatalog(st, std::move(merged_catalog), game_copy.id, true);
            auto sync_it = st->catalog->games.find(game_copy.id);
            if (sync_it == st->catalog->games.end()) {
                st->is_resolving.store(false);
                UpdateButtonStates(st);
                UpdateStatusBar(st);
                ShowLauncherMessageBox(st, L"该游戏已被其他窗口移除。", L"提示", MB_OK | MB_ICONINFORMATION);
                return;
            }
            game_copy = sync_it->second;
        }
    }

    auto ctx = std::make_shared<LaunchResolveContext>();
    ctx->catalog_version = st->catalog_version;
    ctx->game_id = game_copy.id;
    ctx->width = game_copy.width;
    ctx->height = game_copy.height;
    ctx->source_url = game_copy.url;
    ctx->game_snapshot = game_copy;
    ctx->target_hwnd = st->hwnd;
    st->active_resolve = ctx;
    st->has_deferred_launch_resolved = false;
    st->deferred_launch_wparam = 0;
    st->deferred_launch_lparam = 0;

    UpdateButtonStates(st);
    UpdateStatusBar(st);

    auto* holder = new std::shared_ptr<LaunchResolveContext>(ctx);
    HANDLE hThread = CreateThread(nullptr, 0, LaunchResolveThreadProc, holder, 0, nullptr);
    if (!hThread) {
        delete holder;
        st->active_resolve.reset();
        st->is_resolving.store(false);
        UpdateButtonStates(st);
        UpdateStatusBar(st);
        ShowLauncherMessageBox(st, L"创建解析线程失败。", L"启动失败", MB_OK | MB_ICONERROR);
        return;
    }
    CloseHandle(hThread);
}

void HandleAddGame(LauncherState* st) {
    if (!st || !st->catalog || st->is_resolving.load()) return;
    GameEntry entry;
    entry.width = 950;
    entry.height = 600;
    entry.type = 1;

    std::shared_ptr<bool> alive = st->alive_flag;
    HWND parent_hwnd = st->hwnd;
    SaveChildFocus(parent_hwnd, st->last_focused_ctrl);
    if (!ShowGameEditorDialog(st->hInstance, parent_hwnd, false, entry, &st->last_focused_ctrl)) {
        return;
    }
    if (!alive || !*alive || !IsWindow(parent_hwnd) || !st->catalog || st->is_resolving.load()) {
        return;
    }

    int64_t next_id_64 = static_cast<int64_t>(st->catalog->max_id) + 1;
    if (next_id_64 < 1) {
        next_id_64 = 1;
    }
    for (const auto& kv : st->catalog->games) {
        const int64_t candidate = static_cast<int64_t>(kv.first) + 1;
        if (candidate > next_id_64) {
            next_id_64 = candidate;
        }
    }

    int next_id = 0;
    if (next_id_64 <= static_cast<int64_t>(INT_MAX)) {
        next_id = static_cast<int>(next_id_64);
    } else {
        int64_t candidate = 1;
        for (const auto& kv : st->catalog->games) {
            if (kv.first < 1) {
                continue;
            }
            if (static_cast<int64_t>(kv.first) > candidate) {
                break;
            }
            if (static_cast<int64_t>(kv.first) == candidate) {
                ++candidate;
            }
        }
        if (candidate > static_cast<int64_t>(INT_MAX)) {
            ShowLauncherMessageBox(st, L"游戏列表 ID 已达上限，无法继续添加新游戏。", L"添加失败", MB_OK | MB_ICONERROR);
            return;
        }
        next_id = static_cast<int>(candidate);
    }

    GameCatalog backup = *st->catalog;

    entry.id = next_id;
    if (next_id > st->catalog->max_id) {
        st->catalog->max_id = next_id;
    }
    st->catalog->games[next_id] = entry;
    st->catalog->order.push_back(next_id);
    st->catalog->last_selected_id = next_id;

    GameCatalog merged_catalog;
    if (!SaveGameCatalog(GetDataJsonPath(), *st->catalog, &merged_catalog)) {
        *st->catalog = std::move(backup);
        ShowLauncherMessageBox(st, L"写入 data.json 失败，已取消添加游戏，请检查目录权限。", L"保存失败", MB_OK | MB_ICONERROR);
        return;
    }

    if (GameCatalogDiffers(*st->catalog, merged_catalog)) {
        *st->catalog = std::move(merged_catalog);
    }
    const int select_id = (st->catalog->games.find(next_id) != st->catalog->games.end())
                              ? next_id
                              : st->catalog->last_selected_id;
    ++st->catalog_version;
    PopulateGameList(st, select_id);
}

void HandleEditGame(LauncherState* st) {
    if (!st || !st->catalog || st->is_resolving.load()) return;
    GameEntry* current = GetSelectedGame(st);
    if (!current) {
        ShowLauncherMessageBox(st, L"请先选择要编辑的游戏。", L"提示", MB_OK | MB_ICONINFORMATION);
        return;
    }

    const int edit_id = current->id;
    GameEntry edited = *current;
    std::shared_ptr<bool> alive = st->alive_flag;
    HWND parent_hwnd = st->hwnd;
    SaveChildFocus(parent_hwnd, st->last_focused_ctrl);
    if (!ShowGameEditorDialog(st->hInstance, parent_hwnd, true, edited, &st->last_focused_ctrl)) {
        return;
    }
    if (!alive || !*alive || !IsWindow(parent_hwnd) || !st->catalog || st->is_resolving.load()) {
        return;
    }

    auto it = st->catalog->games.find(edit_id);
    if (it == st->catalog->games.end()) {
        return;
    }

    const GameEntry& orig_entry = it->second;
    const bool name_changed = (orig_entry.name != edited.name);
    const bool icon_changed = (orig_entry.icon_file != edited.icon_file);
    const bool entry_unchanged =
        !name_changed &&
        !icon_changed &&
        orig_entry.raw_name_b64 == edited.raw_name_b64 &&
        orig_entry.url == edited.url &&
        orig_entry.real_url == edited.real_url &&
        orig_entry.src == edited.src &&
        orig_entry.type == edited.type &&
        orig_entry.width == edited.width &&
        orig_entry.height == edited.height &&
        orig_entry.bbs_id == edited.bbs_id;
    const bool sel_unchanged = (st->catalog->last_selected_id == edit_id);
    if (entry_unchanged && sel_unchanged) {
        return;
    }

    GameCatalog backup = *st->catalog;
    if (!entry_unchanged) {
        it->second = edited;
    }
    st->catalog->last_selected_id = edit_id;
    GameCatalog merged_catalog;
    if (!SaveGameCatalog(GetDataJsonPath(), *st->catalog, &merged_catalog)) {
        *st->catalog = std::move(backup);
        const wchar_t* err_msg = entry_unchanged
            ? L"写入 data.json 失败，未能保存当前选中项，请检查目录权限。"
            : L"写入 data.json 失败，已恢复修改前的游戏信息，请检查目录权限。";
        ShowLauncherMessageBox(st, err_msg, L"保存失败", MB_OK | MB_ICONERROR);
        return;
    }

    const bool merged_changed = GameCatalogDiffers(*st->catalog, merged_catalog);
    const bool merged_list_changed = merged_changed && GameCatalogListDiffers(*st->catalog, merged_catalog);
    if (merged_changed) {
        *st->catalog = std::move(merged_catalog);
    }

    if (merged_list_changed) {
        ++st->catalog_version;
        const int select_id = (st->catalog->games.find(edit_id) != st->catalog->games.end())
                                  ? edit_id
                                  : st->catalog->last_selected_id;
        PopulateGameList(st, select_id, true);
    } else if (!entry_unchanged) {
        ++st->catalog_version;
        if (icon_changed) {
            PopulateGameList(st, edit_id, true);
        } else if (name_changed) {
            bool updated_in_place = false;
            if (st->hListView) {
                int target_idx = -1;
                int sel_idx = ListView_GetNextItem(st->hListView, -1, LVNI_SELECTED);
                if (sel_idx >= 0) {
                    LVITEMW lvi{};
                    lvi.mask = LVIF_PARAM;
                    lvi.iItem = sel_idx;
                    if (ListView_GetItem(st->hListView, &lvi) &&
                        static_cast<int>(lvi.lParam) == edit_id) {
                        target_idx = sel_idx;
                    }
                }
                if (target_idx < 0) {
                    LVFINDINFOW fi{};
                    fi.flags = LVFI_PARAM;
                    fi.lParam = static_cast<LPARAM>(edit_id);
                    target_idx = ListView_FindItem(st->hListView, -1, &fi);
                }
                if (target_idx >= 0) {
                    std::wstring display_name = FormatGameDisplayName(edited);
                    ListView_SetItemText(st->hListView, target_idx, 0, display_name.data());
                    if (target_idx != sel_idx) {
                        {
                            ScopedBoolFlag populating_guard(st->is_populating);
                            ListView_SetItemState(st->hListView, target_idx,
                                                  LVIS_SELECTED | LVIS_FOCUSED,
                                                  LVIS_SELECTED | LVIS_FOCUSED);
                        }
                        ListView_EnsureVisible(st->hListView, target_idx, FALSE);
                    }
                    updated_in_place = true;
                }
            }
            if (updated_in_place) {
                UpdateButtonStates(st);
                UpdateStatusBar(st);
            } else {
                PopulateGameList(st, edit_id, true);
            }
        } else {
            UpdateStatusBar(st);
        }
    }
}

void HandleDeleteGame(LauncherState* st) {
    if (!st || !st->catalog || st->is_resolving.load()) return;
    GameEntry* current = GetSelectedGame(st);
    if (!current) {
        ShowLauncherMessageBox(st, L"请先选择要删除的游戏。", L"提示", MB_OK | MB_ICONINFORMATION);
        return;
    }

    const int del_id = current->id;
    const std::wstring del_name = FormatGameDisplayName(*current);
    std::shared_ptr<bool> alive = st->alive_flag;
    HWND parent_hwnd = st->hwnd;

    std::wstring prompt = L"确定要从列表中删除“" + del_name + L"”吗？";
    if (ShowLauncherMessageBox(st, prompt.c_str(), L"确认删除", MB_YESNO | MB_ICONQUESTION) != IDYES) {
        return;
    }
    if (!alive || !*alive || !IsWindow(parent_hwnd) || !st->catalog || st->is_resolving.load()) {
        return;
    }
    if (st->catalog->games.find(del_id) == st->catalog->games.end()) {
        return;
    }

    const std::vector<int> prev_ordered = BuildOrderedGameIds(*st->catalog);
    size_t del_pos = prev_ordered.size();
    for (size_t i = 0; i < prev_ordered.size(); ++i) {
        if (prev_ordered[i] == del_id) {
            del_pos = i;
            break;
        }
    }

    GameCatalog backup = *st->catalog;
    st->catalog->games.erase(del_id);
    st->catalog->order.erase(
        std::remove(st->catalog->order.begin(), st->catalog->order.end(), del_id),
        st->catalog->order.end());
    if (st->catalog->max_id >= INT_MAX) {
        st->catalog->max_id = st->catalog->games.empty()
                                  ? 0
                                  : std::max(0, st->catalog->games.rbegin()->first);
    }

    const std::vector<int> remaining_ordered = BuildOrderedGameIds(*st->catalog);
    int next_sel = 0;
    if (!remaining_ordered.empty()) {
        if (del_pos < remaining_ordered.size()) {
            next_sel = remaining_ordered[del_pos];
        } else {
            next_sel = remaining_ordered.back();
        }
    }
    st->catalog->last_selected_id = next_sel;

    GameCatalog merged_catalog;
    if (!SaveGameCatalog(GetDataJsonPath(), *st->catalog, &merged_catalog)) {
        *st->catalog = std::move(backup);
        ShowLauncherMessageBox(st, L"写入 data.json 失败，已取消删除操作，请检查目录权限。", L"保存失败", MB_OK | MB_ICONERROR);
        return;
    }

    if (GameCatalogDiffers(*st->catalog, merged_catalog)) {
        *st->catalog = std::move(merged_catalog);
    }
    const int select_id = (next_sel > 0 && st->catalog->games.find(next_sel) != st->catalog->games.end())
                              ? next_sel
                              : st->catalog->last_selected_id;
    ++st->catalog_version;
    PopulateGameList(st, select_id, true);
}

void HandleRestoreDefault(LauncherState* st) {
    if (!st || !st->catalog || st->is_resolving.load()) return;
    std::shared_ptr<bool> alive = st->alive_flag;
    HWND parent_hwnd = st->hwnd;
    if (ShowLauncherMessageBox(st,
                               L"确定要恢复默认游戏列表吗？当前的自定义修改将被默认列表覆盖。",
                               L"恢复默认列表",
                               MB_YESNO | MB_ICONQUESTION) != IDYES) {
        return;
    }
    if (!alive || !*alive || !IsWindow(parent_hwnd) || !st->catalog || st->is_resolving.load()) {
        return;
    }

    std::wstring recovery_path = clean4399::FindRecoveryJsonPath(GetDataDir());
    std::wstring data_path = GetDataJsonPath();
    if (!RestoreGameCatalog(recovery_path, data_path, *st->catalog)) {
        ShowLauncherMessageBox(st,
                               L"恢复默认列表失败，请确认 data 目录下存在默认备份文件。",
                               L"恢复失败",
                               MB_OK | MB_ICONERROR);
        return;
    }

    ++st->catalog_version;
    ClearLaunchUrlCache();
    PopulateGameList(st, st->catalog->last_selected_id);
    ShowLauncherMessageBox(st, L"已恢复默认游戏列表。", L"完成", MB_OK | MB_ICONINFORMATION);
}

void HandleCreateShortcut(LauncherState* st) {
    if (!st || st->is_resolving.load()) return;
    GameEntry* current = GetSelectedGame(st);
    if (!current) {
        ShowLauncherMessageBox(st, L"请先选择一款游戏。", L"提示", MB_OK | MB_ICONINFORMATION);
        return;
    }

    std::wstring lnk_path;
    if (CreateDesktopShortcut(*current, lnk_path)) {
        std::wstring msg = L"已在桌面创建快捷方式：\n" + lnk_path;
        ShowLauncherMessageBox(st, msg.c_str(), L"创建成功", MB_OK | MB_ICONINFORMATION);
    } else {
        ShowLauncherMessageBox(st, L"创建桌面快捷方式失败，请检查桌面目录权限。", L"创建失败", MB_OK | MB_ICONERROR);
    }
}

void HandleOpenForum(LauncherState* st) {
    if (!st) return;
    GameEntry* current = GetSelectedGame(st);
    std::wstring bbs_id = current ? current->bbs_id : L"";
    std::wstring url = Get4399ForumUrl(bbs_id);
    std::shared_ptr<bool> alive = st->alive_flag;
    std::wstring err;
    if (!OpenExternalUrl(nullptr, url, &err)) {
        if (!alive || !*alive) return;
        ShowLauncherMessageBox(
            st,
            err.empty() ? L"无法调用系统默认浏览器打开论坛页面，请检查默认浏览器设置。" : err.c_str(),
            APP_NAME,
            MB_OK | MB_ICONWARNING);
    }
}

void HandleSearch4399(LauncherState* st) {
    if (!st) return;
    std::wstring keyword = TrimWide(GetWindowTextStr(st->hEditSearch));
    std::wstring url = Get4399SearchUrl(keyword);
    std::shared_ptr<bool> alive = st->alive_flag;
    std::wstring err;
    if (!OpenExternalUrl(nullptr, url, &err)) {
        if (!alive || !*alive) return;
        ShowLauncherMessageBox(
            st,
            err.empty() ? L"无法调用系统默认浏览器打开搜索页面，请检查默认浏览器设置。" : err.c_str(),
            APP_NAME,
            MB_OK | MB_ICONWARNING);
    }
}

LRESULT CALLBACK MainWndProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    auto* st = reinterpret_cast<LauncherState*>(GetWindowLongPtrW(hwnd, GWLP_USERDATA));

    switch (msg) {
    case WM_NCCREATE: {
        auto* cs = reinterpret_cast<CREATESTRUCTW*>(lParam);
        auto* params = reinterpret_cast<LauncherCreateParams*>(cs->lpCreateParams);
        if (params && params->state) {
            st = params->state;
            st->hwnd = hwnd;
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(st));
            params->owned_by_window = true;
        }
        return DefWindowProcW(hwnd, msg, wParam, lParam);
    }

    case WM_CREATE: {
        if (!st) {
            return -1;
        }

        st->dpi = GetWindowDpi(hwnd);
        st->bg_brush = CreateSolidBrush(kBgColor);

        HINSTANCE hInst = st->hInstance;

        // Top title label
        st->hTitleLabel = CreateWindowExW(
            0, L"STATIC", APP_NAME,
            WS_CHILD | WS_VISIBLE | SS_LEFT | SS_CENTERIMAGE,
            0, 0, ScaleDpi(200, st->dpi), ScaleDpi(28, st->dpi),
            hwnd, nullptr, hInst, nullptr);

        // Search input + button
        st->hEditSearch = CreateWindowExW(
            WS_EX_CLIENTEDGE, L"EDIT", L"",
            WS_CHILD | WS_VISIBLE | WS_TABSTOP | ES_AUTOHSCROLL,
            0, 0, ScaleDpi(220, st->dpi), ScaleDpi(28, st->dpi),
            hwnd, reinterpret_cast<HMENU>(static_cast<INT_PTR>(IDC_EDIT_SEARCH)), hInst, nullptr);
        SendMessageW(st->hEditSearch, EM_SETCUEBANNER, FALSE,
                     reinterpret_cast<LPARAM>(L"输入关键词搜索 4399 游戏..."));

        st->hBtnSearch = CreateWindowExW(
            0, L"BUTTON", L"搜索4399",
            WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON,
            0, 0, ScaleDpi(90, st->dpi), ScaleDpi(30, st->dpi),
            hwnd, reinterpret_cast<HMENU>(static_cast<INT_PTR>(IDC_BTN_SEARCH4399)), hInst, nullptr);

        // Game ListView (DPI-scaled icons, LVS_SHAREIMAGELISTS prevents double-free)
        st->hListView = CreateWindowExW(
            WS_EX_CLIENTEDGE, WC_LISTVIEWW, L"",
            WS_CHILD | WS_VISIBLE | WS_TABSTOP |
                LVS_ICON | LVS_SINGLESEL | LVS_SHOWSELALWAYS | LVS_AUTOARRANGE | LVS_SHAREIMAGELISTS,
            0, 0, ScaleDpi(500, st->dpi), ScaleDpi(400, st->dpi),
            hwnd, reinterpret_cast<HMENU>(static_cast<INT_PTR>(IDC_GAME_LIST)), hInst, nullptr);
        ListView_SetExtendedListViewStyle(st->hListView, LVS_EX_DOUBLEBUFFER);
        ListView_SetIconSpacing(st->hListView, ScaleDpi(110, st->dpi), ScaleDpi(96, st->dpi));
        ListView_SetBkColor(st->hListView, RGB(255, 255, 255));
        ListView_SetTextBkColor(st->hListView, RGB(255, 255, 255));
        ListView_SetTextColor(st->hListView, kTextPrimary);

        auto makeBtn = [&](int id, const wchar_t* text, DWORD extra_style) -> HWND {
            return CreateWindowExW(
                0, L"BUTTON", text,
                WS_CHILD | WS_VISIBLE | WS_TABSTOP | extra_style,
                0, 0, ScaleDpi(180, st->dpi), ScaleDpi(32, st->dpi),
                hwnd, reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)), hInst, nullptr);
        };

        st->hBtnPlay     = makeBtn(IDC_BTN_PLAY,      L"▶ 进入游戏",        BS_DEFPUSHBUTTON);
        st->hBtnFlashDir = makeBtn(IDC_BTN_FLASH_DIR, L"打开 Flash 目录",   BS_PUSHBUTTON);
        st->hBtnAdd      = makeBtn(IDC_BTN_ADD,       L"＋ 添加游戏",       BS_PUSHBUTTON);
        st->hBtnEdit     = makeBtn(IDC_BTN_EDIT,      L"✎ 编辑游戏",       BS_PUSHBUTTON);
        st->hBtnDelete   = makeBtn(IDC_BTN_DELETE,    L"✕ 删除游戏",       BS_PUSHBUTTON);
        st->hBtnRestore  = makeBtn(IDC_BTN_RESTORE,   L"↺ 恢复默认列表",   BS_PUSHBUTTON);
        st->hBtnShortcut = makeBtn(IDC_BTN_SHORTCUT,  L"创建桌面快捷方式",  BS_PUSHBUTTON);
        st->hBtnForum    = makeBtn(IDC_BTN_FORUM,     L"打开 4399 论坛",    BS_PUSHBUTTON);
        st->hBtnAccounts = makeBtn(IDC_BTN_ACCOUNTS,  L"账号保险箱",        BS_PUSHBUTTON);

        // Status bar with tooltips and size grip
        st->hStatusBar = CreateWindowExW(
            0, STATUSCLASSNAMEW, nullptr,
            WS_CHILD | WS_VISIBLE | SBARS_TOOLTIPS | SBARS_SIZEGRIP,
            0, 0, 0, 0,
            hwnd, reinterpret_cast<HMENU>(static_cast<INT_PTR>(IDC_STATUS_BAR)), hInst, nullptr);

        RecreateMainFonts(st);

        RECT rc{};
        GetClientRect(hwnd, &rc);
        LayoutControls(st, rc.right - rc.left, rc.bottom - rc.top);
        RefreshFlashStatusCache(st);
        PopulateGameList(st, st->catalog ? st->catalog->last_selected_id : 0);
        if (st->hListView) {
            st->last_focused_ctrl = st->hListView;
            SetFocus(st->hListView);
        }
        return 0;
    }

    case WM_ACTIVATE: {
        if (st) {
            if (LOWORD(wParam) == WA_INACTIVE) {
                SaveChildFocus(hwnd, st->last_focused_ctrl);
            } else {
                if (RefreshFlashStatusCache(st)) {
                    UpdateStatusBar(st);
                }
                if (HIWORD(wParam) == 0) {
                    RestoreChildFocus(hwnd, st->last_focused_ctrl, st->hListView);
                }
            }
            return 0;
        }
        break;
    }

    case WM_SETFOCUS: {
        if (st) {
            RestoreChildFocus(hwnd, st->last_focused_ctrl, st->hListView);
            return 0;
        }
        break;
    }

    case WM_DPICHANGED: {
        if (st) {
            const UINT prev_dpi = (st->dpi > 0) ? st->dpi : 96;
            POINT prev_origin{};
            const bool has_prev_origin =
                (st->hListView != nullptr) && (ListView_GetOrigin(st->hListView, &prev_origin) != FALSE);

            UINT new_dpi = HIWORD(wParam);
            st->dpi = (new_dpi > 0) ? new_dpi : GetWindowDpi(hwnd);

            if (has_prev_origin && prev_dpi > 0 && st->dpi > 0 && prev_dpi != st->dpi) {
                prev_origin.x = MulDiv(prev_origin.x, static_cast<int>(st->dpi), static_cast<int>(prev_dpi));
                prev_origin.y = MulDiv(prev_origin.y, static_cast<int>(st->dpi), static_cast<int>(prev_dpi));
            }

            RecreateMainFonts(st);

            RECT rc_before{};
            GetClientRect(hwnd, &rc_before);
            const int old_w = rc_before.right - rc_before.left;
            const int old_h = rc_before.bottom - rc_before.top;

            if (lParam) {
                const auto* suggested = reinterpret_cast<const RECT*>(lParam);
                SetWindowPos(
                    hwnd, nullptr,
                    suggested->left, suggested->top,
                    suggested->right - suggested->left,
                    suggested->bottom - suggested->top,
                    SWP_NOZORDER | SWP_NOACTIVATE);
            }

            int sel_id = GetSelectedGameId(st);
            if (st->hListView) {
                ListView_SetIconSpacing(st->hListView, ScaleDpi(110, st->dpi), ScaleDpi(96, st->dpi));
            }

            RECT rc{};
            GetClientRect(hwnd, &rc);
            const int new_w = rc.right - rc.left;
            const int new_h = rc.bottom - rc.top;
            const bool resized_by_swp = (lParam != 0) && !IsIconic(hwnd) && (new_w != old_w || new_h != old_h);
            if (!resized_by_swp) {
                LayoutControls(st, new_w, new_h);
            }
            PopulateGameList(st,
                             sel_id >= 0 ? sel_id : (st->catalog ? st->catalog->last_selected_id : 0),
                             true,
                             has_prev_origin ? &prev_origin : nullptr);
        }
        return 0;
    }

    case WM_GETMINMAXINFO: {
        auto* mmi = reinterpret_cast<MINMAXINFO*>(lParam);
        UINT dpi = st ? st->dpi : GetWindowDpi(hwnd);
        RECT work = GetMonitorWorkArea(hwnd);
        const int work_w = std::max(1, static_cast<int>(work.right - work.left));
        const int work_h = std::max(1, static_cast<int>(work.bottom - work.top));
        mmi->ptMinTrackSize.x = std::min(ScaleDpi(760, dpi), work_w);
        mmi->ptMinTrackSize.y = std::min(ScaleDpi(500, dpi), work_h);
        return 0;
    }

    case WM_SIZE:
        if (st && wParam != SIZE_MINIMIZED) {
            LayoutControls(st, LOWORD(lParam), HIWORD(lParam));
        }
        return 0;

    case DM_GETDEFID: {
        if (st && st->hBtnPlay && IsWindowEnabled(st->hBtnPlay)) {
            return MAKELRESULT(IDC_BTN_PLAY, DC_HASDEFID);
        }
        return 0;
    }

    case WM_APP_LAUNCH_RESOLVED: {
        if (!st || !st->active_resolve) {
            return 0;
        }
        if (st->showing_msgbox) {
            st->has_deferred_launch_resolved = true;
            st->deferred_launch_wparam = wParam;
            st->deferred_launch_lparam = lParam;
            return 0;
        }
        st->has_deferred_launch_resolved = false;
        st->deferred_launch_wparam = 0;
        st->deferred_launch_lparam = 0;
        std::shared_ptr<LaunchResolveContext> ctx = st->active_resolve;

        bool is_done = false;
        bool is_cancelled = false;
        bool degraded_to_portal = false;
        uint64_t expected_version = 0;
        int game_id = 0;
        int width = 950;
        int height = 600;
        std::wstring source_url;
        std::wstring resolved_url;
        {
            ScopedCsLock lock(ctx->cs);
            is_done = ctx->done;
            is_cancelled = ctx->cancelled;
            degraded_to_portal = ctx->degraded_to_portal;
            expected_version = ctx->catalog_version;
            game_id = ctx->game_id;
            width = ctx->width;
            height = ctx->height;
            source_url = ctx->source_url;
            resolved_url = ctx->resolved_url;
        }

        if (!is_done) {
            return 0;
        }

        st->active_resolve.reset();
        st->is_resolving.store(false);
        UpdateButtonStates(st);
        UpdateStatusBar(st);

        if (is_cancelled || !st->catalog) {
            return 0;
        }

        if (st->catalog_version != expected_version) {
            return 0;
        }

        auto it = st->catalog->games.find(game_id);
        if (it == st->catalog->games.end() || it->second.url != source_url) {
            return 0;
        }

        if (degraded_to_portal) {
            std::shared_ptr<bool> alive = st->alive_flag;
            HWND parent_hwnd = st->hwnd;
            std::wstring game_name = FormatGameDisplayName(it->second);
            std::wstring prompt = L"未能解析到《" + game_name +
                                  L"》的纯净游戏地址（可能因网络波动），是否先打开游戏窗口并自动重试？选择“否”取消启动。";
            int choice = ShowLauncherMessageBox(
                st,
                prompt.c_str(),
                L"解析提示",
                MB_ICONWARNING | MB_YESNO);
            if (choice != IDYES) {
                return 0;
            }
            if (!alive || !*alive || !IsWindow(parent_hwnd) || !st->catalog ||
                st->catalog_version != expected_version) {
                return 0;
            }
            auto it_after = st->catalog->games.find(game_id);
            if (it_after == st->catalog->games.end() || it_after->second.url != source_url) {
                return 0;
            }
            // Do not pass the degraded portal URL via --url so the game window can retry resolving.
            SpawnGameProcess(st, game_id);
            return 0;
        }

        if (TrimWide(resolved_url).empty()) {
            ShowLauncherMessageBox(
                st,
                L"未能解析出有效的游戏启动地址，请检查网络连接或确认游戏地址是否正确。",
                L"启动失败",
                MB_OK | MB_ICONWARNING);
            return 0;
        }

        // Cache resolved URL only when it is a real playable file URL distinct from a non-empty source URL
        const std::wstring effective_source = GetEffectiveDisplayUrl(it->second);
        if (!TrimWide(source_url).empty() && !resolved_url.empty() && TrimWide(it->second.src).empty() &&
            TrimWide(it->second.real_url).empty() && LooksLikePlayableFileUrl(resolved_url) &&
            !IsSameNormalizedUrl(resolved_url, effective_source)) {
            const std::wstring prev_src = it->second.src;
            it->second.src = resolved_url;
            GameCatalog merged_catalog;
            if (SaveGameCatalog(GetDataJsonPath(), *st->catalog, &merged_catalog)) {
                const int cur_sel = GetSelectedGameId(st);
                SyncMergedCatalog(st, std::move(merged_catalog), cur_sel > 0 ? cur_sel : game_id, true);
            } else {
                it->second.src = prev_src;
            }
        }

        if (st->settings && st->settings->use_edge_fallback && !resolved_url.empty()) {
            if (!LaunchInEdgeAppMode(resolved_url, width, height)) {
                ShowLauncherMessageBox(st, L"无法以 Edge 应用模式打开游戏。", L"启动失败", MB_OK | MB_ICONERROR);
            }
            return 0;
        }

        SpawnGameProcess(st, game_id, resolved_url);
        return 0;
    }

    case WM_CTLCOLORSTATIC: {
        if (st && st->bg_brush) {
            HDC hdc = reinterpret_cast<HDC>(wParam);
            HWND ctrl = reinterpret_cast<HWND>(lParam);
            SetBkMode(hdc, TRANSPARENT);
            SetTextColor(hdc, (ctrl == st->hTitleLabel) ? kTextPrimary : kTextMuted);
            return reinterpret_cast<LRESULT>(st->bg_brush);
        }
        break;
    }

    case WM_ERASEBKGND: {
        if (st && st->bg_brush) {
            HDC hdc = reinterpret_cast<HDC>(wParam);
            RECT rc{};
            GetClientRect(hwnd, &rc);
            FillRect(hdc, &rc, st->bg_brush);
            return 1;
        }
        break;
    }

    case WM_NOTIFY: {
        if (!st) break;
        auto* hdr = reinterpret_cast<NMHDR*>(lParam);
        if (hdr && hdr->idFrom == IDC_GAME_LIST) {
            if (hdr->code == NM_DBLCLK) {
                if (st->showing_msgbox) return 0;
                auto* nmia = reinterpret_cast<const NMITEMACTIVATE*>(lParam);
                if (nmia && nmia->iItem >= 0) {
                    LaunchSelectedGameProcess(st);
                }
                return 0;
            }
            if (hdr->code == LVN_ITEMCHANGED) {
                if (st->is_populating) {
                    return 0;
                }
                auto* nmlv = reinterpret_cast<NMLISTVIEW*>(lParam);
                if ((nmlv->uChanged & LVIF_STATE) &&
                    ((nmlv->uNewState ^ nmlv->uOldState) & LVIS_SELECTED)) {
                    UpdateButtonStates(st);
                    UpdateStatusBar(st);
                }
                return 0;
            }
            if (hdr->code == LVN_KEYDOWN) {
                auto* nmk = reinterpret_cast<NMLVKEYDOWN*>(lParam);
                if (nmk->wVKey == VK_DELETE) {
                    if (st->showing_msgbox) return 0;
                    if (st->hBtnDelete && IsWindowEnabled(st->hBtnDelete)) {
                        HandleDeleteGame(st);
                    }
                    return 0;
                }
            }
        }
        break;
    }

    case WM_COMMAND: {
        if (!st) break;
        if (st->showing_msgbox) return 0;
        if (HIWORD(wParam) != BN_CLICKED) break;
        int id = LOWORD(wParam);
        switch (id) {
        case IDC_BTN_PLAY:
            LaunchSelectedGameProcess(st);
            return 0;
        case IDC_BTN_FLASH_DIR: {
            std::shared_ptr<bool> alive = st->alive_flag;
            std::wstring err;
            bool is_cold_session = false;
            if (!OpenPrivateFlashFolder(&err, &is_cold_session)) {
                if (!alive || !*alive) {
                    return 0;
                }
                ShowLauncherMessageBox(
                    st,
                    err.empty() ? L"未能打开私有 Flash 目录。" : err.c_str(),
                    APP_NAME,
                    MB_OK | MB_ICONWARNING);
            } else if (is_cold_session) {
                if (!alive || !*alive) {
                    return 0;
                }
                ShowLauncherMessageBox(
                    st,
                    L"当前为冷存储临时会话目录。\n\n放入 Flash 文件后，请在关闭启动器前关闭资源管理器窗口，以便退出时自动打包写回并清理临时目录。",
                    APP_NAME,
                    MB_OK | MB_ICONINFORMATION);
            }
            if (!alive || !*alive || !IsWindow(hwnd)) {
                return 0;
            }
            if (RefreshFlashStatusCache(st)) {
                UpdateStatusBar(st);
            }
            return 0;
        }
        case IDC_BTN_ADD:
            HandleAddGame(st);
            return 0;
        case IDC_BTN_EDIT:
            HandleEditGame(st);
            return 0;
        case IDC_BTN_DELETE:
            HandleDeleteGame(st);
            return 0;
        case IDC_BTN_RESTORE:
            HandleRestoreDefault(st);
            return 0;
        case IDC_BTN_SHORTCUT:
            HandleCreateShortcut(st);
            return 0;
        case IDC_BTN_FORUM:
            HandleOpenForum(st);
            return 0;
        case IDC_BTN_ACCOUNTS:
            if (!st->is_resolving.load()) {
                SaveChildFocus(hwnd, st->last_focused_ctrl);
                ShowAccountManagerDialog(hwnd);
            }
            return 0;
        case IDC_BTN_SEARCH4399:
            HandleSearch4399(st);
            return 0;
        default:
            break;
        }
        break;
    }

    case WM_DESTROY: {
        if (st) {
            if (st->alive_flag) {
                *st->alive_flag = false;
            }
            st->has_deferred_launch_resolved = false;
            st->deferred_launch_wparam = 0;
            st->deferred_launch_lparam = 0;
            if (st->active_resolve) {
                ScopedCsLock lock(st->active_resolve->cs);
                st->active_resolve->cancelled = true;
                st->active_resolve->target_hwnd = nullptr;
            }
            st->active_resolve.reset();
            int sel_id = GetSelectedGameId(st);
            if (sel_id >= 0 && st->catalog && st->catalog->last_selected_id != sel_id) {
                const int prev_id = st->catalog->last_selected_id;
                st->catalog->last_selected_id = sel_id;
                GameCatalog merged_catalog;
                if (SaveGameCatalog(GetDataJsonPath(), *st->catalog, &merged_catalog)) {
                    if (GameCatalogDiffers(*st->catalog, merged_catalog)) {
                        *st->catalog = std::move(merged_catalog);
                    }
                } else {
                    st->catalog->last_selected_id = prev_id;
                }
            }
        }
        PostQuitMessage(0);
        return 0;
    }

    case WM_NCDESTROY: {
        if (st) {
            if (st->img_list) {
                ImageList_Destroy(st->img_list);
                st->img_list = nullptr;
            }
            if (st->font_ui) {
                DeleteObject(st->font_ui);
                st->font_ui = nullptr;
            }
            if (st->font_bold) {
                DeleteObject(st->font_bold);
                st->font_bold = nullptr;
            }
            if (st->font_title) {
                DeleteObject(st->font_title);
                st->font_title = nullptr;
            }
            if (st->bg_brush) {
                DeleteObject(st->bg_brush);
                st->bg_brush = nullptr;
            }
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
            delete st;
        }
        return 0;
    }
    }

    return DefWindowProcW(hwnd, msg, wParam, lParam);
}

} // namespace

int RunLauncherWindow(HINSTANCE hInstance, GameCatalog& catalog, AppSettings& settings) {
    INITCOMMONCONTROLSEX icc{};
    icc.dwSize = sizeof(icc);
    icc.dwICC = ICC_LISTVIEW_CLASSES | ICC_BAR_CLASSES | ICC_STANDARD_CLASSES;
    InitCommonControlsEx(&icc);

    WNDCLASSEXW wc{};
    wc.cbSize = sizeof(wc);
    wc.style = CS_HREDRAW | CS_VREDRAW;
    wc.lpfnWndProc = MainWndProc;
    wc.hInstance = hInstance;
    wc.hIcon = static_cast<HICON>(LoadImageW(
        hInstance, MAKEINTRESOURCEW(IDI_APP_ICON), IMAGE_ICON, 32, 32, LR_DEFAULTCOLOR | LR_SHARED));
    if (!wc.hIcon) {
        wc.hIcon = LoadIconW(nullptr, IDI_APPLICATION);
    }
    wc.hIconSm = static_cast<HICON>(LoadImageW(
        hInstance, MAKEINTRESOURCEW(IDI_APP_ICON), IMAGE_ICON, 16, 16, LR_DEFAULTCOLOR | LR_SHARED));
    if (!wc.hIconSm) {
        wc.hIconSm = LoadIconW(nullptr, IDI_APPLICATION);
    }
    wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    wc.hbrBackground = reinterpret_cast<HBRUSH>(COLOR_WINDOW + 1);
    wc.lpszClassName = kLauncherMainWindowClass;

    if (!RegisterClassExW(&wc) && GetLastError() != ERROR_CLASS_ALREADY_EXISTS) {
        return 1;
    }

    auto* state = new LauncherState();
    state->hInstance = hInstance;
    state->catalog = &catalog;
    state->settings = &settings;

    const UINT init_dpi = GetWindowDpi(nullptr);
    RECT work = GetMonitorWorkArea(GetForegroundWindow());
    int win_w = ScaleDpi(920, init_dpi);
    int win_h = ScaleDpi(620, init_dpi);
    const int work_w = std::max(1, static_cast<int>(work.right - work.left));
    const int work_h = std::max(1, static_cast<int>(work.bottom - work.top));
    int pos_x = work.left + (work_w - win_w) / 2;
    int pos_y = work.top + (work_h - win_h) / 2;
    ClampRectToWorkArea(work, pos_x, pos_y, win_w, win_h);

    std::wstring title = std::wstring(APP_NAME) + L" v" + APP_VERSION;

    LauncherCreateParams create_params{ state, false };
    HWND hwnd = CreateWindowExW(
        0,
        kLauncherMainWindowClass,
        title.c_str(),
        WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN,
        pos_x, pos_y, win_w, win_h,
        nullptr, nullptr, hInstance, &create_params);

    if (!hwnd) {
        if (!create_params.owned_by_window) {
            delete state;
        }
        return 1;
    }

    const UINT actual_dpi = GetWindowDpi(hwnd);
    RECT actual_work = GetMonitorWorkArea(hwnd);
    int final_w = ScaleDpi(920, actual_dpi);
    int final_h = ScaleDpi(620, actual_dpi);
    const int actual_work_w = std::max(1, static_cast<int>(actual_work.right - actual_work.left));
    const int actual_work_h = std::max(1, static_cast<int>(actual_work.bottom - actual_work.top));
    int final_x = actual_work.left + (actual_work_w - final_w) / 2;
    int final_y = actual_work.top + (actual_work_h - final_h) / 2;
    ClampRectToWorkArea(actual_work, final_x, final_y, final_w, final_h);
    if (actual_dpi != init_dpi || final_x != pos_x || final_y != pos_y ||
        final_w != win_w || final_h != win_h) {
        SetWindowPos(hwnd, nullptr, final_x, final_y, final_w, final_h,
                     SWP_NOZORDER | SWP_NOACTIVATE);
    }

    ShowWindow(hwnd, SW_SHOW);
    UpdateWindow(hwnd);
    if (IsWindow(hwnd)) {
        auto* init_st = reinterpret_cast<LauncherState*>(GetWindowLongPtrW(hwnd, GWLP_USERDATA));
        if (init_st && init_st->hListView) {
            init_st->last_focused_ctrl = init_st->hListView;
            SetFocus(init_st->hListView);
        }
    }

    MSG msg{};
    BOOL gm = 0;
    while ((gm = GetMessageW(&msg, nullptr, 0, 0)) > 0) {
        if (msg.message == WM_KEYDOWN && msg.wParam == VK_RETURN && IsWindow(hwnd)) {
            if ((msg.lParam & 0x40000000) != 0) {
                continue;
            }
            auto* cur_st = reinterpret_cast<LauncherState*>(GetWindowLongPtrW(hwnd, GWLP_USERDATA));
            if (cur_st) {
                HWND focused = GetFocus();
                if (focused == cur_st->hEditSearch) {
                    SendMessageW(hwnd, WM_COMMAND, MAKEWPARAM(IDC_BTN_SEARCH4399, BN_CLICKED), 0);
                    continue;
                }
                if (focused == cur_st->hListView) {
                    if (cur_st->hBtnPlay && IsWindowEnabled(cur_st->hBtnPlay)) {
                        SendMessageW(hwnd, WM_COMMAND, MAKEWPARAM(IDC_BTN_PLAY, BN_CLICKED), 0);
                    }
                    continue;
                }
            }
        }
        if (!IsDialogMessageW(hwnd, &msg)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }

    return (gm == -1) ? 1 : static_cast<int>(msg.wParam);
}

} // namespace clean4399
