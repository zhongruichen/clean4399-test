#pragma once
#include "common.h"
#include <exdisp.h>
#include <memory>
#include <mshtmhst.h>
#include <ocidl.h>
#include <oleidl.h>

namespace clean4399 {

class BrowserHost {
public:
    BrowserHost();
    ~BrowserHost();

    BrowserHost(const BrowserHost&) = delete;
    BrowserHost& operator=(const BrowserHost&) = delete;
    BrowserHost(BrowserHost&&) = delete;
    BrowserHost& operator=(BrowserHost&&) = delete;

    bool Create(HWND parent_hwnd, const RECT& bounds);
    void Destroy();
    void Resize(const RECT& rc, bool force_relayout = false);

    bool Navigate(const std::wstring& url,
                  const std::wstring& referer = L"",
                  bool bypass_cache = false);
    void Refresh(bool hard_reload = false);
    void Stop();
    bool SetZoomPercent(int percent, bool force = false);
    void SetDocumentCompleteMessage(UINT msg);
    bool TranslateBrowserAccelerator(MSG* msg);
    std::wstring GetCurrentUrl() const;
    HWND GetBrowserHwnd() const;
    bool ActivateKillBitProxyIfNeeded(bool* out_replaced_now = nullptr);
    std::wstring GetFlashDiagnostics() const;
    bool FitGameToViewport(int client_w, int client_h, int base_w, int base_h, bool force_zoom = false);
    bool ResetFlashStageScale();

private:
    class SiteImpl;
    class EventSink;
    friend class EventSink;

    void OnBeforeNavigate2(IDispatch* disp, const std::wstring& url, VARIANT_BOOL* cancel);
    void OnDocumentComplete(IDispatch* disp, const std::wstring& url);
    void OnNavigateError(IDispatch* disp, const std::wstring& url, long status_code);
    void OnNewWindow3(const std::wstring& url,
                      const std::wstring& url_context,
                      VARIANT_BOOL* cancel);

    SiteImpl* site_ = nullptr;
    EventSink* event_sink_ = nullptr;
    IConnectionPoint* conn_point_ = nullptr;
    DWORD event_cookie_ = 0;
    HWND parent_hwnd_ = nullptr;
    IWebBrowser2* web_browser_ = nullptr;
    IOleObject* ole_object_ = nullptr;
    IOleInPlaceObject* inplace_object_ = nullptr;
    IOleInPlaceActiveObject* active_object_ = nullptr;
    UINT doc_complete_msg_ = 0;
    int last_zoom_pct_ = 0;
    RECT last_bounds_ = {0, 0, 0, 0};
    bool has_bounds_ = false;
    bool allow_next_newwindow2_ = false;
    ULONGLONG allow_next_newwindow2_tick_ = 0;
    long last_nav_error_code_ = 0;
    std::wstring last_nav_error_url_;
    bool in_create_ = false;
    int destroy_depth_ = 0;
    std::shared_ptr<bool> alive_ = std::make_shared<bool>(true);
};

} // namespace clean4399
