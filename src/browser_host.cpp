#include "browser_host.h"

#include <algorithm>
#include <cstdlib>
#include <cstring>
#include <cwchar>
#include <docobj.h>
#include <exdispid.h>
#include <ole2.h>
#include <oleauto.h>
#include <urlmon.h>
#include <servprov.h>
#include <mshtml.h>

namespace clean4399 {

#ifndef OLECMDID_OPTICAL_ZOOM
#define OLECMDID_OPTICAL_ZOOM static_cast<OLECMDID>(63)
#endif

#ifndef REFRESH_COMPLETELY
#define REFRESH_COMPLETELY 3
#endif

#ifndef DISPID_NAVIGATEERROR
#define DISPID_NAVIGATEERROR 271
#endif

#ifndef DISPID_DOCUMENTCOMPLETE
#define DISPID_DOCUMENTCOMPLETE 259
#endif

namespace {

template <typename T>
class ScopedComPtr {
public:
    ScopedComPtr() = default;
    explicit ScopedComPtr(T* ptr) noexcept : ptr_(ptr) {}
    ~ScopedComPtr() { Reset(); }

    ScopedComPtr(const ScopedComPtr&) = delete;
    ScopedComPtr& operator=(const ScopedComPtr&) = delete;

    ScopedComPtr(ScopedComPtr&& other) noexcept : ptr_(other.ptr_) {
        other.ptr_ = nullptr;
    }

    ScopedComPtr& operator=(ScopedComPtr&& other) noexcept {
        if (this != &other) {
            Reset(other.Detach());
        }
        return *this;
    }

    static ScopedComPtr AddRefFrom(T* ptr) noexcept {
        if (ptr) {
            ptr->AddRef();
        }
        return ScopedComPtr(ptr);
    }

    void Reset(T* ptr = nullptr) noexcept {
        if (ptr_ == ptr) {
            return;
        }
        T* old = ptr_;
        ptr_ = ptr;
        if (old) {
            old->Release();
        }
    }

    T* Detach() noexcept {
        T* ptr = ptr_;
        ptr_ = nullptr;
        return ptr;
    }

    T* Get() const noexcept { return ptr_; }
    T* operator->() const noexcept { return ptr_; }
    explicit operator bool() const noexcept { return ptr_ != nullptr; }

    T** Put() noexcept {
        Reset();
        return &ptr_;
    }

    void** PutVoid() noexcept {
        Reset();
        return reinterpret_cast<void**>(&ptr_);
    }

private:
    T* ptr_ = nullptr;
};

class ScopedBstr {
public:
    ScopedBstr() = default;
    explicit ScopedBstr(const wchar_t* str) noexcept
        : bstr_(str ? SysAllocString(str) : nullptr) {}
    ~ScopedBstr() { Reset(); }

    ScopedBstr(const ScopedBstr&) = delete;
    ScopedBstr& operator=(const ScopedBstr&) = delete;

    ScopedBstr(ScopedBstr&& other) noexcept : bstr_(other.bstr_) {
        other.bstr_ = nullptr;
    }

    ScopedBstr& operator=(ScopedBstr&& other) noexcept {
        if (this != &other) {
            Reset(other.Detach());
        }
        return *this;
    }

    void Reset(BSTR bstr = nullptr) noexcept {
        if (bstr_ == bstr) {
            return;
        }
        BSTR old = bstr_;
        bstr_ = bstr;
        if (old) {
            SysFreeString(old);
        }
    }

    BSTR Detach() noexcept {
        BSTR bstr = bstr_;
        bstr_ = nullptr;
        return bstr;
    }

    BSTR Get() const noexcept { return bstr_; }
    BSTR* Put() noexcept {
        Reset();
        return &bstr_;
    }

    std::wstring ToWString() const {
        return bstr_ ? std::wstring(bstr_, SysStringLen(bstr_)) : std::wstring();
    }

    explicit operator bool() const noexcept { return bstr_ != nullptr; }

private:
    BSTR bstr_ = nullptr;
};

constexpr CLSID kClsidShockwaveFlash = {
    0xD27CDB6E, 0xAE6D, 0x11CF,
    { 0x96, 0xB8, 0x44, 0x45, 0x53, 0x54, 0x00, 0x00 }
};

constexpr CLSID kClsidPrivateFlash = {
    0x43994399, 0xAE6D, 0x11CF,
    { 0x96, 0xB8, 0x44, 0x45, 0x53, 0x54, 0x00, 0x01 }
};

bool IsAllowedFlashClsid(const CLSID& clsid) {
    return IsEqualCLSID(clsid, kClsidShockwaveFlash) ||
           IsEqualCLSID(clsid, kClsidPrivateFlash);
}

bool HostMatchesDomain(const std::wstring& host, const wchar_t* domain) {
    const size_t domain_len = std::wcslen(domain);
    if (host.size() == domain_len) {
        return host == domain;
    }
    if (host.size() > domain_len &&
        host[host.size() - domain_len - 1] == L'.' &&
        host.compare(host.size() - domain_len, domain_len, domain) == 0) {
        return true;
    }
    return false;
}

bool ExtractHttpHost(LPCWSTR url, std::wstring& host_out) {
    host_out.clear();
    if (!url || *url == L'\0') {
        return false;
    }

    const wchar_t* authority = nullptr;
    if (_wcsnicmp(url, L"https://", 8) == 0) {
        authority = url + 8;
    } else if (_wcsnicmp(url, L"http://", 7) == 0) {
        authority = url + 7;
    } else {
        return false;
    }

    const wchar_t* end = authority;
    while (*end != L'\0' && *end != L'/' && *end != L'?' && *end != L'#') {
        const wchar_t ch = *end;
        const bool is_alpha = (ch >= L'a' && ch <= L'z') || (ch >= L'A' && ch <= L'Z');
        const bool is_digit = (ch >= L'0' && ch <= L'9');
        if (!is_alpha && !is_digit && ch != L'-' && ch != L'.' && ch != L':') {
            return false;
        }
        ++end;
    }
    if (end == authority) {
        return false;
    }

    const wchar_t* host_end = end;
    for (const wchar_t* p = authority; p < end; ++p) {
        if (*p == L':') {
            if (p + 1 == end || (end - (p + 1)) > 5) {
                return false;
            }
            unsigned int port = 0;
            for (const wchar_t* q = p + 1; q < end; ++q) {
                if (*q < L'0' || *q > L'9') {
                    return false;
                }
                port = port * 10u + static_cast<unsigned int>(*q - L'0');
            }
            if (port == 0 || port > 65535u) {
                return false;
            }
            host_end = p;
            break;
        }
    }
    if (host_end == authority) {
        return false;
    }

    const size_t raw_len = static_cast<size_t>(host_end - authority);
    if (raw_len > 254) {
        return false;
    }
    host_out.reserve(raw_len);
    for (const wchar_t* p = authority; p < host_end; ++p) {
        wchar_t ch = *p;
        if (ch >= L'A' && ch <= L'Z') {
            ch = static_cast<wchar_t>(ch + (L'a' - L'A'));
        }
        host_out.push_back(ch);
    }
    if (!host_out.empty() && host_out.back() == L'.') {
        host_out.pop_back();
    }
    if (host_out.empty() || host_out.size() > 253 ||
        host_out.front() == L'.' || host_out.back() == L'.') {
        host_out.clear();
        return false;
    }

    size_t label_len = 0;
    for (size_t i = 0; i < host_out.size(); ++i) {
        const wchar_t ch = host_out[i];
        if (ch == L'.') {
            if (label_len == 0 || host_out[i - 1] == L'-') {
                host_out.clear();
                return false;
            }
            label_len = 0;
        } else {
            if (label_len == 0 && ch == L'-') {
                host_out.clear();
                return false;
            }
            ++label_len;
            if (label_len > 63) {
                host_out.clear();
                return false;
            }
        }
    }
    if (label_len == 0 || host_out.back() == L'-') {
        host_out.clear();
        return false;
    }
    return true;
}

bool IsTrusted4399Url(LPCWSTR url) {
    std::wstring host;
    if (!ExtractHttpHost(url, host)) {
        return false;
    }

    static constexpr const wchar_t* kTrustedDomains[] = {
        L"4399.com", L"5054399.com", L"4399img.com", L"img4399.com",
        L"4399api.com", L"4399.cn", L"4399.net", L"4399wan.com",
        L"1234399.com", L"4399pk.com"
    };
    for (const wchar_t* dom : kTrustedDomains) {
        if (HostMatchesDomain(host, dom)) {
            return true;
        }
    }
    return false;
}

bool IsTrustedOAuthPopupUrl(LPCWSTR url) {
    std::wstring host;
    if (!ExtractHttpHost(url, host)) {
        return false;
    }

    static constexpr const wchar_t* kOAuthDomains[] = {
        L"ptlogin.4399.com",
        L"u.4399.com",
        L"ptlogin2.qq.com",
        L"graph.qq.com",
        L"open.weixin.qq.com",
        L"api.weibo.com"
    };
    for (const wchar_t* dom : kOAuthDomains) {
        if (HostMatchesDomain(host, dom)) {
            return true;
        }
    }
    return false;
}

VARIANT_BOOL* ExtractCancelFlag(const VARIANT& var) {
    if (var.vt == (VT_BYREF | VT_BOOL) && var.pboolVal) {
        return var.pboolVal;
    }
    if (var.vt == (VT_BYREF | VT_VARIANT) && var.pvarVal &&
        var.pvarVal->vt == (VT_BYREF | VT_BOOL) && var.pvarVal->pboolVal) {
        return var.pvarVal->pboolVal;
    }
    return nullptr;
}

std::wstring ExtractBstrArg(const VARIANT& var) {
    BSTR bstr = nullptr;
    if (var.vt == VT_BSTR) {
        bstr = var.bstrVal;
    } else if (var.vt == (VT_BYREF | VT_BSTR) && var.pbstrVal) {
        bstr = *var.pbstrVal;
    } else if (var.vt == (VT_BYREF | VT_VARIANT) && var.pvarVal) {
        if (var.pvarVal->vt == VT_BSTR) {
            bstr = var.pvarVal->bstrVal;
        } else if (var.pvarVal->vt == (VT_BYREF | VT_BSTR) && var.pvarVal->pbstrVal) {
            bstr = *var.pvarVal->pbstrVal;
        }
    }
    if (!bstr) {
        return {};
    }
    return std::wstring(bstr, SysStringLen(bstr));
}

IDispatch* ExtractDispatchArg(const VARIANT& var) {
    if (var.vt == VT_DISPATCH) {
        return var.pdispVal;
    }
    if (var.vt == (VT_BYREF | VT_DISPATCH) && var.ppdispVal) {
        return *var.ppdispVal;
    }
    if (var.vt == (VT_BYREF | VT_VARIANT) && var.pvarVal) {
        if (var.pvarVal->vt == VT_DISPATCH) {
            return var.pvarVal->pdispVal;
        }
        if (var.pvarVal->vt == (VT_BYREF | VT_DISPATCH) && var.pvarVal->ppdispVal) {
            return *var.pvarVal->ppdispVal;
        }
    }
    return nullptr;
}

long ExtractLongArg(const VARIANT& var) {
    if (var.vt == VT_I4) {
        return var.lVal;
    }
    if (var.vt == (VT_BYREF | VT_I4) && var.plVal) {
        return *var.plVal;
    }
    if (var.vt == (VT_BYREF | VT_VARIANT) && var.pvarVal) {
        if (var.pvarVal->vt == VT_I4) {
            return var.pvarVal->lVal;
        }
        if (var.pvarVal->vt == (VT_BYREF | VT_I4) && var.pvarVal->plVal) {
            return *var.pvarVal->plVal;
        }
    }
    return 0;
}

size_t SkipLeadingAsciiControls(const std::wstring& url) {
    size_t pos = 0;
    while (pos < url.size() && static_cast<unsigned int>(url[pos]) <= 0x20u) {
        ++pos;
    }
    return pos;
}

bool IsAllowedNavigationUrl(const std::wstring& url) {
    const size_t pos = SkipLeadingAsciiControls(url);
    if (pos >= url.size()) {
        // Preserve existing behavior for empty internal/subframe navigation notifications.
        return true;
    }

    const wchar_t* p = url.c_str() + pos;
    const size_t rem = url.size() - pos;

    // Directly reject UNC paths (\\server\share) and local drive paths (C:\...).
    if (rem >= 2 && p[0] == L'\\' && p[1] == L'\\') {
        return false;
    }
    if (rem >= 2 &&
        ((p[0] >= L'a' && p[0] <= L'z') || (p[0] >= L'A' && p[0] <= L'Z')) &&
        p[1] == L':') {
        return false;
    }

    // Same-page fragment navigation.
    if (p[0] == L'#') {
        return true;
    }

    // Strict protocol allowlist: http:, https:, about:, javascript:, and IE's
    // built-in error page prefix res://ieframe.dll/. All other schemes (file:,
    // mhtml:, mk:, its:, ms-its:, shell:, vbscript:, etc.) are blocked.
    if (rem >= 5 && _wcsnicmp(p, L"http:", 5) == 0) {
        return true;
    }
    if (rem >= 6 && _wcsnicmp(p, L"https:", 6) == 0) {
        return true;
    }
    if (rem >= 6 && _wcsnicmp(p, L"about:", 6) == 0) {
        return true;
    }
    if (rem >= 11 && _wcsnicmp(p, L"javascript:", 11) == 0) {
        return true;
    }
    if (rem >= 18 && _wcsnicmp(p, L"res://ieframe.dll/", 18) == 0) {
        return true;
    }
    return false;
}

bool IsResSchemeUrl(const std::wstring& url) {
    const size_t pos = SkipLeadingAsciiControls(url);
    return (url.size() - pos >= 6) && _wcsnicmp(url.c_str() + pos, L"res://", 6) == 0;
}

bool IsJavaScriptSchemeUrl(const std::wstring& url) {
    const size_t pos = SkipLeadingAsciiControls(url);
    return (url.size() - pos >= 11) && _wcsnicmp(url.c_str() + pos, L"javascript:", 11) == 0;
}

bool IsSamePageFragmentNavigation(const std::wstring& current_url, const std::wstring& target_url) {
    size_t pos = 0;
    while (pos < target_url.size() &&
           (target_url[pos] == L' ' || target_url[pos] == L'\t' ||
            target_url[pos] == L'\r' || target_url[pos] == L'\n')) {
        ++pos;
    }
    if (pos >= target_url.size()) {
        return false;
    }
    if (target_url[pos] == L'#') {
        return true;
    }
    const size_t target_hash = target_url.find(L'#', pos);
    if (target_hash == std::wstring::npos || current_url.empty()) {
        return false;
    }
    const size_t current_hash = current_url.find(L'#');
    const size_t current_base_len = (current_hash == std::wstring::npos) ? current_url.size() : current_hash;
    const size_t target_base_len = target_hash - pos;
    return target_base_len == current_base_len &&
           current_url.compare(0, current_base_len, target_url, pos, target_base_len) == 0;
}

bool IsTrusted4399Document(IHTMLDocument2* doc) {
    if (!doc) {
        return false;
    }
    ScopedBstr bstr_doc_url;
    HRESULT hr = doc->get_URL(bstr_doc_url.Put());
    if (FAILED(hr) || !bstr_doc_url) {
        return false;
    }
    const std::wstring doc_url = bstr_doc_url.ToWString();
    return !doc_url.empty() && IsTrusted4399Url(doc_url.c_str());
}

int GetWindowDpi(HWND hwnd) {
    using GetDpiForWindowFn = UINT(WINAPI*)(HWND);
    static GetDpiForWindowFn get_dpi = []() -> GetDpiForWindowFn {
        HMODULE user32 = GetModuleHandleW(L"user32.dll");
        if (!user32) return nullptr;
        return reinterpret_cast<GetDpiForWindowFn>(
            reinterpret_cast<void*>(GetProcAddress(user32, "GetDpiForWindow")));
    }();
    if (hwnd && get_dpi) {
        UINT dpi = get_dpi(hwnd);
        if (dpi >= 96 && dpi <= 480) {
            return static_cast<int>(dpi);
        }
    }

    HDC hdc = GetDC(hwnd);
    if (hdc) {
        int dpi = GetDeviceCaps(hdc, LOGPIXELSX);
        ReleaseDC(hwnd, hdc);
        if (dpi >= 96 && dpi <= 480) {
            return dpi;
        }
    }
    return 96;
}

constexpr const wchar_t* kKillBitProxyScript =
    L"(function(){"
    L"  function esc(v){"
    L"    return String(v == null ? '' : v)"
    L"      .replace(/&/g,'&amp;')"
    L"      .replace(/\"/g,'&quot;')"
    L"      .replace(/'/g,'&#39;')"
    L"      .replace(/</g,'&lt;')"
    L"      .replace(/>/g,'&gt;');"
    L"  }"
    L"  function unesc(v){"
    L"    return String(v == null ? '' : v)"
    L"      .replace(/&quot;/gi,'\"')"
    L"      .replace(/&#39;/g,\"'\")"
    L"      .replace(/&lt;/gi,'<')"
    L"      .replace(/&gt;/gi,'>')"
    L"      .replace(/&amp;/gi,'&');"
    L"  }"
    L"  function normDim(v){"
    L"    if(v == null) return '';"
    L"    var s = String(v).replace(/^\\s+|\\s+$/g, '');"
    L"    var ls = s.toLowerCase();"
    L"    if(!ls || ls === '0' || ls === '0px' || ls === '0%' || ls === 'auto') return '';"
    L"    return s;"
    L"  }"
    L"  var flashFound = 0;"
    L"  var replaced = 0;"
    L"  var allReady = true;"
    L"  var unnamedIdx = 0;"
    L"  function isInDoc(doc, el){"
    L"    if(!el || !el.parentNode) return false;"
    L"    if(doc && doc.documentElement && doc.documentElement.contains){"
    L"      try{ return doc.documentElement.contains(el); }catch(e){}"
    L"    }"
    L"    var p = el.parentNode;"
    L"    while(p){ if(p === doc) return true; p = p.parentNode; }"
    L"    return false;"
    L"  }"
    L"  function nextDefaultId(doc){"
    L"    while(true){"
    L"      unnamedIdx++;"
    L"      var cand = (unnamedIdx === 1) ? 'flashgame' : ('flashgame_' + unnamedIdx);"
    L"      if(!doc || !doc.getElementById(cand)) return cand;"
    L"    }"
    L"  }"
    L"  function dimPx(raw, off, ref){"
    L"    if(raw != null){"
    L"      var s = String(raw).replace(/^\\s+|\\s+$/g, '').toLowerCase();"
    L"      if(s && s !== 'auto'){"
    L"        var n = parseFloat(s);"
    L"        if(!isNaN(n) && n > 0){"
    L"          if(s.charAt(s.length - 1) === '%'){"
    L"            if(off > 0) return off;"
    L"            if(ref > 0) return Math.floor(ref * n / 100);"
    L"            return n >= 50 ? 120 : 0;"
    L"          }"
    L"          return Math.floor(n);"
    L"        }"
    L"      }"
    L"    }"
    L"    return off > 0 ? off : 0;"
    L"  }"
    L"  function isMainFlashDim(doc, el, wStr, hStr){"
    L"    var refW = (doc && doc.documentElement && doc.documentElement.clientWidth) ||"
    L"               (doc && doc.body && doc.body.clientWidth) || 0;"
    L"    var refH = (doc && doc.documentElement && doc.documentElement.clientHeight) ||"
    L"               (doc && doc.body && doc.body.clientHeight) || 0;"
    L"    var pw = dimPx(wStr, el ? (el.offsetWidth || 0) : 0, refW);"
    L"    var ph = dimPx(hStr, el ? (el.offsetHeight || 0) : 0, refH);"
    L"    return pw >= 120 && ph >= 120;"
    L"  }"
    L"  function shouldWrapStage(doc, el, wStr, hStr){"
    L"    if(!doc) return false;"
    L"    var isTop = false;"
    L"    try{ isTop = (window === window.top); }catch(e){}"
    L"    if(!isTop) return false;"
    L"    if(doc.getElementById('left_box')) return false;"
    L"    if(doc.getElementById('__c4399_stage_wrap')) return false;"
    L"    return isMainFlashDim(doc, el, wStr, hStr);"
    L"  }"
    L"  function swapInDoc(doc){"
    L"    if(!doc) return;"
    L"    var embKeys = ['flashvars','base','scale','wmode','allowscriptaccess','allowfullscreen','allownetworking','quality','bgcolor','menu','salign','play','loop'];"
    L"    var objs = doc.getElementsByTagName('object');"
    L"    var list = [];"
    L"    if(objs && objs.length > 0){"
    L"      for(var idx=0;idx<objs.length;idx++){ list.push(objs[idx]); }"
    L"    }"
    L"    for(var i=0;i<list.length;i++){"
    L"      var o = list[i];"
    L"      if(!isInDoc(doc, o)) continue;"
    L"      var cid = String(o.getAttribute('classid') || o.classid || '').toLowerCase();"
    L"      if(cid.indexOf('43994399-ae6d-11cf-96b8-444553540001')>=0){"
    L"        try{ o.__c4399Checked = 1; }catch(e){}"
    L"        flashFound++;"
    L"        continue;"
    L"      }"
    L"      var typ = String(o.getAttribute('type') || o.type || '').toLowerCase();"
    L"      if(cid.indexOf('d27cdb6e-ae6d-11cf-96b8-444553540000')>=0 ||"
    L"         typ.indexOf('application/x-shockwave-flash')>=0){"
    L"        flashFound++;"
    L"        if(o.__c4399Checked) continue;"
    L"        var ok = false;"
    L"        try{ var p = o.PercentLoaded(); if(typeof p === 'number') ok = true; }catch(e){}"
    L"        if(ok){"
    L"          try{ o.__c4399Checked = 1; }catch(e){}"
    L"          continue;"
    L"        }"
    L"        var paramMap = {};"
    L"        var paramOrder = [];"
    L"        var hasParam = function(k){"
    L"          return Object.prototype.hasOwnProperty.call(paramMap, k);"
    L"        };"
    L"        var addParam = function(k, v){"
    L"          if(!k) return;"
    L"          var lk = String(k).toLowerCase();"
    L"          if(!hasParam(lk)){ paramOrder.push(lk); }"
    L"          paramMap[lk] = { name: String(k), value: (v == null ? '' : String(v)) };"
    L"        };"
    L"        var params = o.getElementsByTagName('param');"
    L"        if(params && params.length > 0){"
    L"          for(var j=0;j<params.length;j++){"
    L"            var pn = params[j].name || params[j].getAttribute('name') || '';"
    L"            var pv = params[j].value != null ? params[j].value : (params[j].getAttribute('value') || '');"
    L"            if(pn) addParam(pn, pv);"
    L"          }"
    L"        }else{"
    L"          var raw = (o.outerHTML || '').replace(/<!--[\\s\\S]*?-->/g, '');"
    L"          var reParam = /<param\\b((?:\"[^\"]*\"|'[^']*'|[^>\"'])*)>/gi;"
    L"          var pm;"
    L"          while((pm = reParam.exec(raw)) !== null){"
    L"            var attrs = (pm[1] || '').replace(/([\\s\"'])\\s*\\/\\s*$/, '$1');"
    L"            var reAttr = /([a-zA-Z_:][a-zA-Z0-9_.:-]*)(?:\\s*=\\s*(?:\"([^\"]*)\"|'([^']*)'|([^\\s>]+)))?/g;"
    L"            var am, rpn = '', rpv = '', hasName = false, hasVal = false;"
    L"            while((am = reAttr.exec(attrs)) !== null){"
    L"              var an = (am[1] || '').toLowerCase();"
    L"              var rawVal = am[2] || am[3] || am[4] || '';"
    L"              if(am[4] && am[4].length > 1 && am[4].charAt(am[4].length - 1) === '/' && /^\\s*$/.test(attrs.slice(reAttr.lastIndex))){"
    L"                rawVal = am[4].slice(0, -1);"
    L"              }"
    L"              var av = unesc(rawVal);"
    L"              if(an === 'name' && !hasName){ rpn = av; hasName = true; }"
    L"              else if(an === 'value' && !hasVal){ rpv = av; hasVal = true; }"
    L"            }"
    L"            if(rpn) addParam(rpn, rpv);"
    L"          }"
    L"        }"
    L"        var objData = o.getAttribute('data') || o.data || '';"
    L"        if(objData && !hasParam('movie')) addParam('movie', objData);"
    L"        var embs = o.getElementsByTagName('embed');"
    L"        var emb = (embs && embs.length > 0) ? embs[0] : null;"
    L"        if(emb){"
    L"          var embSrc = emb.getAttribute('src') || '';"
    L"          if(embSrc && !hasParam('movie')) addParam('movie', embSrc);"
    L"          for(var k=0;k<embKeys.length;k++){"
    L"            var ek = embKeys[k];"
    L"            if(!hasParam(ek)){"
    L"              var ev = emb.getAttribute(ek);"
    L"              if(ev !== null && ev !== '') addParam(ek, ev);"
    L"            }"
    L"          }"
    L"        }"
    L"        if(!hasParam('quality')) addParam('quality', 'high');"
    L"        if(!hasParam('wmode')) addParam('wmode', 'direct');"
    L"        if(hasParam('scale') && String(paramMap['scale'].value).replace(/^\\s+|\\s+$/g, '').toLowerCase() === 'noscale'){"
    L"          addParam('scale', 'showall');"
    L"          addParam('salign', '');"
    L"        }"
    L"        var w = normDim(o.getAttribute('width')) ||"
    L"                normDim(emb ? emb.getAttribute('width') : '') ||"
    L"                normDim(o.style ? o.style.width : '') ||"
    L"                (o.offsetWidth > 0 ? String(o.offsetWidth) : '') || '100%';"
    L"        var h = normDim(o.getAttribute('height')) ||"
    L"                normDim(emb ? emb.getAttribute('height') : '') ||"
    L"                normDim(o.style ? o.style.height : '') ||"
    L"                (o.offsetHeight > 0 ? String(o.offsetHeight) : '') || '100%';"
    L"        var id = o.id || nextDefaultId(doc);"
    L"        var nmAttr = o.getAttribute('name') || o.name || '';"
    L"        var clsAttr = o.className || o.getAttribute('class') || '';"
    L"        var styAttr = (o.style && o.style.cssText) ? o.style.cssText : '';"
    L"        var html = '<object id=\"'+esc(id)+'\"';"
    L"        if(nmAttr) html += ' name=\"'+esc(nmAttr)+'\"';"
    L"        if(clsAttr) html += ' class=\"'+esc(clsAttr)+'\"';"
    L"        if(styAttr) html += ' style=\"'+esc(styAttr)+'\"';"
    L"        html += ' classid=\"clsid:43994399-AE6D-11CF-96B8-444553540001\" width=\"'+esc(w)+'\" height=\"'+esc(h)+'\">';"
    L"        for(var m=0;m<paramOrder.length;m++){"
    L"          if(!hasParam(paramOrder[m])) continue;"
    L"          var item = paramMap[paramOrder[m]];"
    L"          html += '<param name=\"'+esc(item.name)+'\" value=\"'+esc(item.value)+'\" />';}"
    L"        html += '</object>';"
    L"        var holder = doc.createElement('div');"
    L"        holder.style.width = '100%'; holder.style.height = '100%';"
    L"        holder.innerHTML = html;"
    L"        if(o.parentNode && holder.firstChild){"
    L"          var rep = holder.firstChild;"
    L"          try{ rep.__c4399Checked = 1; }catch(e){}"
    L"          if(shouldWrapStage(doc, o, w, h)){"
    L"            holder.id = '__c4399_stage_wrap';"
    L"            o.parentNode.replaceChild(holder, o);"
    L"          }else{"
    L"            o.parentNode.replaceChild(rep, o);"
    L"          }"
    L"          replaced++;"
    L"        }else{"
    L"          allReady = false;"
    L"        }"
    L"      }"
    L"    }"
    L"    var allEmbs = doc.getElementsByTagName('embed');"
    L"    var embList = [];"
    L"    if(allEmbs && allEmbs.length > 0){"
    L"      for(var ei=0;ei<allEmbs.length;ei++){ embList.push(allEmbs[ei]); }"
    L"    }"
    L"    for(var ej=0;ej<embList.length;ej++){"
    L"      var e = embList[ej];"
    L"      if(!isInDoc(doc, e)) continue;"
    L"      var anc = e.parentNode;"
    L"      var inObj = false;"
    L"      while(anc){"
    L"        if(anc.tagName && String(anc.tagName).toLowerCase() === 'object'){ inObj = true; break; }"
    L"        anc = anc.parentNode;"
    L"      }"
    L"      if(inObj) continue;"
    L"      var etyp = String(e.getAttribute('type') || e.type || '').toLowerCase();"
    L"      var esrc = String(e.getAttribute('src') || e.src || '');"
    L"      var esrcLower = esrc.toLowerCase();"
    L"      if(etyp.indexOf('x-shockwave-flash') < 0 && esrcLower.indexOf('.swf') < 0) continue;"
    L"      flashFound++;"
    L"      if(e.__c4399Checked) continue;"
    L"      var eok = false;"
    L"      try{ var ep = e.PercentLoaded(); if(typeof ep === 'number') eok = true; }catch(ex){}"
    L"      if(eok){"
    L"        try{ e.__c4399Checked = 1; }catch(ex){}"
    L"        continue;"
    L"      }"
    L"      var eParamMap = {};"
    L"      var eParamOrder = [];"
    L"      var eHasParam = function(k){"
    L"        return Object.prototype.hasOwnProperty.call(eParamMap, k);"
    L"      };"
    L"      var eAddParam = function(k, v){"
    L"        if(!k) return;"
    L"        var lk = String(k).toLowerCase();"
    L"        if(!eHasParam(lk)){ eParamOrder.push(lk); }"
    L"        eParamMap[lk] = { name: String(k), value: (v == null ? '' : String(v)) };"
    L"      };"
    L"      if(esrc) eAddParam('movie', esrc);"
    L"      for(var ekIdx=0;ekIdx<embKeys.length;ekIdx++){"
    L"        var ekName = embKeys[ekIdx];"
    L"        if(!eHasParam(ekName)){"
    L"          var ekVal = e.getAttribute(ekName);"
    L"          if(ekVal !== null && ekVal !== '') eAddParam(ekName, ekVal);"
    L"        }"
    L"      }"
    L"      if(!eHasParam('quality')) eAddParam('quality', 'high');"
    L"      if(!eHasParam('wmode')) eAddParam('wmode', 'direct');"
    L"      if(eHasParam('scale') && String(eParamMap['scale'].value).replace(/^\\s+|\\s+$/g, '').toLowerCase() === 'noscale'){"
    L"        eAddParam('scale', 'showall');"
    L"        eAddParam('salign', '');"
    L"      }"
    L"      var ew = normDim(e.getAttribute('width')) ||"
    L"               normDim(e.style ? e.style.width : '') ||"
    L"               (e.offsetWidth > 0 ? String(e.offsetWidth) : '') || '100%';"
    L"      var eh = normDim(e.getAttribute('height')) ||"
    L"               normDim(e.style ? e.style.height : '') ||"
    L"               (e.offsetHeight > 0 ? String(e.offsetHeight) : '') || '100%';"
    L"      var eid = e.id || nextDefaultId(doc);"
    L"      var enm = e.getAttribute('name') || e.name || '';"
    L"      var ecls = e.className || e.getAttribute('class') || '';"
    L"      var esty = (e.style && e.style.cssText) ? e.style.cssText : '';"
    L"      var ehtml = '<object id=\"'+esc(eid)+'\"';"
    L"      if(enm) ehtml += ' name=\"'+esc(enm)+'\"';"
    L"      if(ecls) ehtml += ' class=\"'+esc(ecls)+'\"';"
    L"      if(esty) ehtml += ' style=\"'+esc(esty)+'\"';"
    L"      ehtml += ' classid=\"clsid:43994399-AE6D-11CF-96B8-444553540001\" width=\"'+esc(ew)+'\" height=\"'+esc(eh)+'\">';"
    L"      for(var em=0;em<eParamOrder.length;em++){"
    L"        if(!eHasParam(eParamOrder[em])) continue;"
    L"        var eitem = eParamMap[eParamOrder[em]];"
    L"        ehtml += '<param name=\"'+esc(eitem.name)+'\" value=\"'+esc(eitem.value)+'\" />';}"
    L"      ehtml += '</object>';"
    L"      var eholder = doc.createElement('div');"
    L"      eholder.style.width = '100%'; eholder.style.height = '100%';"
    L"      eholder.innerHTML = ehtml;"
    L"      if(e.parentNode && eholder.firstChild){"
    L"        var erep = eholder.firstChild;"
    L"        try{ erep.__c4399Checked = 1; }catch(ex){}"
    L"        if(shouldWrapStage(doc, e, ew, eh)){"
    L"          eholder.id = '__c4399_stage_wrap';"
    L"          e.parentNode.replaceChild(eholder, e);"
    L"        }else{"
    L"          e.parentNode.replaceChild(erep, e);"
    L"        }"
    L"        replaced++;"
    L"      }else{"
    L"        allReady = false;"
    L"      }"
    L"    }"
    L"  }"
    L"  swapInDoc(document);"
    L"  window.__c4399FlashFound = (flashFound > 0 ? 1 : 0);"
    L"  window.__c4399AllReady = (allReady ? 1 : 0);"
    L"  window.__c4399Swapped = (flashFound > 0 && allReady);"
    L"  window.__c4399ReplacedNow = (replaced > 0 ? 1 : 0);"
    L"})();";

bool ReadWindowBoolProperty(IHTMLWindow2* win, LPCWSTR prop_name) {
    if (!win || !prop_name) {
        return false;
    }
    ScopedComPtr<IDispatch> disp;
    if (FAILED(win->QueryInterface(IID_IDispatch, disp.PutVoid())) || !disp) {
        return false;
    }
    LPOLESTR name = const_cast<LPOLESTR>(prop_name);
    DISPID dispid = DISPID_UNKNOWN;
    HRESULT hr = disp->GetIDsOfNames(IID_NULL, &name, 1, LOCALE_USER_DEFAULT, &dispid);
    bool result = false;
    if (SUCCEEDED(hr) && dispid != DISPID_UNKNOWN) {
        DISPPARAMS params = {nullptr, nullptr, 0, 0};
        VARIANT var_res;
        VariantInit(&var_res);
        hr = disp->Invoke(dispid, IID_NULL, LOCALE_USER_DEFAULT,
                          DISPATCH_PROPERTYGET, &params, &var_res, nullptr, nullptr);
        if (SUCCEEDED(hr)) {
            if (var_res.vt == VT_BOOL) {
                result = (var_res.boolVal != VARIANT_FALSE);
            } else if (var_res.vt == VT_I4) {
                result = (var_res.lVal != 0);
            }
        }
        VariantClear(&var_res);
    }
    return result;
}

bool ReadAndClearWindowBoolProperty(IHTMLWindow2* win, LPCWSTR prop_name) {
    if (!win || !prop_name) {
        return false;
    }
    ScopedComPtr<IDispatch> disp;
    if (FAILED(win->QueryInterface(IID_IDispatch, disp.PutVoid())) || !disp) {
        return false;
    }
    LPOLESTR name = const_cast<LPOLESTR>(prop_name);
    DISPID dispid = DISPID_UNKNOWN;
    HRESULT hr = disp->GetIDsOfNames(IID_NULL, &name, 1, LOCALE_USER_DEFAULT, &dispid);
    bool result = false;
    if (SUCCEEDED(hr) && dispid != DISPID_UNKNOWN) {
        DISPPARAMS get_params = {nullptr, nullptr, 0, 0};
        VARIANT var_res;
        VariantInit(&var_res);
        hr = disp->Invoke(dispid, IID_NULL, LOCALE_USER_DEFAULT,
                          DISPATCH_PROPERTYGET, &get_params, &var_res, nullptr, nullptr);
        if (SUCCEEDED(hr)) {
            if (var_res.vt == VT_BOOL) {
                result = (var_res.boolVal != VARIANT_FALSE);
            } else if (var_res.vt == VT_I4) {
                result = (var_res.lVal != 0);
            }
        }
        VariantClear(&var_res);

        if (result) {
            VARIANT zero_val;
            VariantInit(&zero_val);
            zero_val.vt = VT_I4;
            zero_val.lVal = 0;
            DISPID dispid_put = DISPID_PROPERTYPUT;
            DISPPARAMS put_params = {&zero_val, &dispid_put, 1, 1};
            disp->Invoke(dispid, IID_NULL, LOCALE_USER_DEFAULT,
                         DISPATCH_PROPERTYPUT, &put_params, nullptr, nullptr, nullptr);
        }
    }
    return result;
}

bool IsUncommittedFrameUrl(const std::wstring& url) {
    return url.empty() || _wcsicmp(url.c_str(), L"about:blank") == 0;
}

bool IsHtmlDocComplete(IHTMLDocument2* doc) {
    if (!doc) {
        return false;
    }
    ScopedBstr ready;
    if (SUCCEEDED(doc->get_readyState(ready.Put())) && ready) {
        return _wcsicmp(ready.Get(), L"complete") == 0;
    }
    return false;
}

struct KillBitProxyResult {
    bool found_any = false;
    bool all_ready = true;
};

KillBitProxyResult InjectKillBitProxyInDocumentImpl(IHTMLDocument2* doc, int depth,
                                                    const std::shared_ptr<bool>& alive,
                                                    BSTR bstr_code, BSTR bstr_lang,
                                                    bool* has_pending_trusted_frame,
                                                    bool* replaced_now) {
    KillBitProxyResult res;
    if (!doc || depth > 3 || !alive || !*alive || !bstr_code || !bstr_lang) {
        res.all_ready = false;
        return res;
    }

    {
        ScopedComPtr<IHTMLWindow2> win;
        if (SUCCEEDED(doc->get_parentWindow(win.Put())) && win) {
            if (!alive || !*alive) {
                res.all_ready = false;
                return res;
            }
            {
                VARIANT ret;
                VariantInit(&ret);
                HRESULT hr = win->execScript(bstr_code, bstr_lang, &ret);
                VariantClear(&ret);
                if (!alive || !*alive) {
                    res.all_ready = false;
                    return res;
                }
                if (SUCCEEDED(hr)) {
                    const bool doc_found = ReadWindowBoolProperty(win.Get(), L"__c4399FlashFound");
                    const bool doc_ready = ReadWindowBoolProperty(win.Get(), L"__c4399AllReady");
                    if (doc_found) {
                        res.found_any = true;
                        if (!doc_ready) {
                            res.all_ready = false;
                        }
                    }
                    if (ReadAndClearWindowBoolProperty(win.Get(), L"__c4399ReplacedNow") && replaced_now) {
                        *replaced_now = true;
                    }
                } else {
                    res.all_ready = false;
                }
            }
        }
    }

    if (!alive || !*alive) {
        res.all_ready = false;
        return res;
    }

    if (depth < 3) {
        ScopedComPtr<IOleContainer> container;
        if (SUCCEEDED(doc->QueryInterface(IID_IOleContainer, container.PutVoid())) && container) {
            ScopedComPtr<IEnumUnknown> enumerator;
            if (SUCCEEDED(container->EnumObjects(OLECONTF_EMBEDDINGS, enumerator.Put())) && enumerator) {
                ScopedComPtr<IUnknown> unk;
                ULONG fetched = 0;
                while (alive && *alive && enumerator->Next(1, unk.Put(), &fetched) == S_OK && fetched == 1) {
                    ScopedComPtr<IWebBrowser2> frame_wb;
                    if (SUCCEEDED(unk->QueryInterface(IID_IWebBrowser2, frame_wb.PutVoid())) && frame_wb) {
                        std::wstring frame_url;
                        ScopedBstr bstr_url;
                        if (SUCCEEDED(frame_wb->get_LocationURL(bstr_url.Put())) && bstr_url) {
                            frame_url = bstr_url.ToWString();
                        }

                        READYSTATE frame_rs = READYSTATE_UNINITIALIZED;
                        const HRESULT rs_hr = frame_wb->get_ReadyState(&frame_rs);
                        const bool wb_complete = SUCCEEDED(rs_hr) && frame_rs >= READYSTATE_COMPLETE;
                        const bool wb_interactive = SUCCEEDED(rs_hr) && frame_rs >= READYSTATE_INTERACTIVE;

                        if (wb_interactive) {
                            ScopedComPtr<IDispatch> frame_doc_disp;
                            bool got_frame_doc = false;
                            if (SUCCEEDED(frame_wb->get_Document(frame_doc_disp.Put())) && frame_doc_disp) {
                                ScopedComPtr<IHTMLDocument2> frame_doc;
                                if (SUCCEEDED(frame_doc_disp->QueryInterface(
                                        IID_IHTMLDocument2, frame_doc.PutVoid())) && frame_doc) {
                                    got_frame_doc = true;
                                    if (IsUncommittedFrameUrl(frame_url)) {
                                        ScopedBstr bstr_doc_url;
                                        if (SUCCEEDED(frame_doc->get_URL(bstr_doc_url.Put())) && bstr_doc_url) {
                                            std::wstring doc_url = bstr_doc_url.ToWString();
                                            if (!doc_url.empty()) {
                                                frame_url = std::move(doc_url);
                                            }
                                        }
                                    }
                                    if (IsTrusted4399Url(frame_url.c_str()) &&
                                        IsTrusted4399Document(frame_doc.Get())) {
                                        if (!alive || !*alive) {
                                            res.all_ready = false;
                                            return res;
                                        }
                                        if (has_pending_trusted_frame &&
                                            (!wb_complete || !IsHtmlDocComplete(frame_doc.Get()))) {
                                            *has_pending_trusted_frame = true;
                                        }
                                        const KillBitProxyResult child_res = InjectKillBitProxyInDocumentImpl(
                                            frame_doc.Get(), depth + 1, alive,
                                            bstr_code, bstr_lang,
                                            has_pending_trusted_frame, replaced_now);
                                        if (!alive || !*alive) {
                                            res.all_ready = false;
                                            return res;
                                        }
                                        if (child_res.found_any) {
                                            res.found_any = true;
                                        }
                                        if (!child_res.all_ready) {
                                            res.all_ready = false;
                                        }
                                    } else if (IsUncommittedFrameUrl(frame_url)) {
                                        if (has_pending_trusted_frame &&
                                            (!wb_complete || !IsHtmlDocComplete(frame_doc.Get()))) {
                                            *has_pending_trusted_frame = true;
                                        }
                                    }
                                }
                            }
                            if (!got_frame_doc && has_pending_trusted_frame &&
                                (IsTrusted4399Url(frame_url.c_str()) ||
                                 (!wb_complete && IsUncommittedFrameUrl(frame_url)))) {
                                *has_pending_trusted_frame = true;
                            }
                        } else if (has_pending_trusted_frame &&
                                   (IsTrusted4399Url(frame_url.c_str()) ||
                                    IsUncommittedFrameUrl(frame_url))) {
                            *has_pending_trusted_frame = true;
                        }
                    }
                    fetched = 0;
                }
            }
        }
    }

    return res;
}

KillBitProxyResult InjectKillBitProxyInDocument(IHTMLDocument2* doc, int depth,
                                                const std::shared_ptr<bool>& alive,
                                                bool* has_pending_trusted_frame,
                                                bool* replaced_now) {
    KillBitProxyResult res;
    if (!doc || depth > 3 || !alive || !*alive) {
        res.all_ready = false;
        return res;
    }
    ScopedBstr bstr_code(kKillBitProxyScript);
    ScopedBstr bstr_lang(L"JavaScript");
    if (!bstr_code || !bstr_lang) {
        res.all_ready = false;
        return res;
    }
    return InjectKillBitProxyInDocumentImpl(
        doc, depth, alive, bstr_code.Get(), bstr_lang.Get(),
        has_pending_trusted_frame, replaced_now);
}

// Idempotent runtime ScaleMode/SAlign watchdog (400ms base, 1000ms backoff after >=3 consecutive fight ticks, 2000ms steady-state backoff after >=5 consecutive stable ticks; never calls ExecWB).
#define C4399_SCALE_GUARD_JS \
    L"if(!window.__c4399ScaleGuardId){" \
    L"  window.__c4399ScaleGuardStopped=0;" \
    L"  window.__c4399ScaleFightCount=0;" \
    L"  window.__c4399ScaleStableTicks=0;" \
    L"  if(!window.__c4399ScaleGuardUnloadBound){" \
    L"    window.__c4399ScaleGuardUnloadBound=1;" \
    L"    var gcleanup=function(){" \
    L"      window.__c4399ScaleGuardStopped=1;" \
    L"      try{" \
    L"        if(window.__c4399ScaleGuardId){" \
    L"          window.clearTimeout(window.__c4399ScaleGuardId);" \
    L"          window.__c4399ScaleGuardId=0;" \
    L"        }" \
    L"      }catch(ge_u){}" \
    L"    };" \
    L"    try{" \
    L"      if(window.addEventListener){" \
    L"        window.addEventListener('unload',gcleanup,false);" \
    L"      }else if(window.attachEvent){" \
    L"        window.attachEvent('onunload',gcleanup);" \
    L"      }" \
    L"    }catch(ge_b){}" \
    L"  }" \
    L"  window.__c4399ScaleGuardRun=function(){" \
    L"    if(window.__c4399ScaleGuardStopped){return;}" \
    L"    window.__c4399ScaleGuardId=0;" \
    L"    var sawNoScale=false,sawShowAll=false,sawOtherScale=false,sawSAlignFix=false;" \
    L"    try{" \
    L"      var list=[];" \
    L"      var objs=document.getElementsByTagName('object');" \
    L"      for(var gi=0;gi<objs.length;gi++){" \
    L"        try{" \
    L"          var go=objs[gi];" \
    L"          var gcid=String(go.getAttribute('classid')||go.classid||'').toLowerCase();" \
    L"          var gtyp=String(go.getAttribute('type')||go.type||'').toLowerCase();" \
    L"          if(gcid.indexOf('43994399-ae6d-11cf-96b8-444553540001')>=0||" \
    L"             gcid.indexOf('d27cdb6e-ae6d-11cf-96b8-444553540000')>=0||" \
    L"             gtyp.indexOf('x-shockwave-flash')>=0){" \
    L"            list.push(go);" \
    L"          }" \
    L"        }catch(ge_o){}" \
    L"      }" \
    L"      var embs=document.getElementsByTagName('embed');" \
    L"      for(var gj=0;gj<embs.length;gj++){" \
    L"        try{" \
    L"          var ge=embs[gj];" \
    L"          var ganc=ge.parentNode;" \
    L"          var ginObj=false;" \
    L"          while(ganc){" \
    L"            if(ganc.tagName&&String(ganc.tagName).toUpperCase()==='OBJECT'){ginObj=true;break;}" \
    L"            ganc=ganc.parentNode;" \
    L"          }" \
    L"          if(ginObj) continue;" \
    L"          var getyp=String(ge.getAttribute('type')||ge.type||'').toLowerCase();" \
    L"          var gesrc=String(ge.getAttribute('src')||ge.src||'').toLowerCase();" \
    L"          if(getyp.indexOf('x-shockwave-flash')>=0||gesrc.indexOf('.swf')>=0){" \
    L"            list.push(ge);" \
    L"          }" \
    L"        }catch(ge_e){}" \
    L"      }" \
    L"      for(var gk=0;gk<list.length;gk++){" \
    L"        var gel=list[gk];" \
    L"        try{" \
    L"          if(gel.style&&(gel.style.display==='none'||gel.style.visibility==='hidden')) continue;" \
    L"          var gew=gel.offsetWidth||0,geh=gel.offsetHeight||0;" \
    L"          if(gew>0&&geh>0&&(gew<120||geh<120)) continue;" \
    L"          var gsm=gel.ScaleMode;" \
    L"          if(typeof gsm==='number'){" \
    L"            if(gsm===3){" \
    L"              sawNoScale=true;" \
    L"              gel.ScaleMode=0;" \
    L"              try{gel.SAlign='';}catch(ge3){}" \
    L"            }else if(gsm===0){" \
    L"              sawShowAll=true;" \
    L"              var gsa='';" \
    L"              try{gsa=String(gel.SAlign||'');}catch(ge2){}" \
    L"              if(gsa!==''){sawSAlignFix=true;try{gel.SAlign='';}catch(ge4){}}" \
    L"            }else{" \
    L"              sawOtherScale=true;" \
    L"            }" \
    L"          }else{" \
    L"            sawOtherScale=true;" \
    L"          }" \
    L"        }catch(ge1){sawOtherScale=true;}" \
    L"      }" \
    L"    }catch(ge0){}" \
    L"    try{" \
    L"      if(window.__c4399ScaleGuardStopped){return;}" \
    L"      if(sawNoScale){" \
    L"        window.__c4399ScaleFightCount=(window.__c4399ScaleFightCount||0)+1;" \
    L"        window.__c4399ScaleStableTicks=0;" \
    L"      }else if(sawShowAll&&!sawOtherScale&&!sawSAlignFix){" \
    L"        window.__c4399ScaleFightCount=0;" \
    L"        window.__c4399ScaleStableTicks=(window.__c4399ScaleStableTicks||0)+1;" \
    L"      }else{" \
    L"        if(sawShowAll){window.__c4399ScaleFightCount=0;}" \
    L"        window.__c4399ScaleStableTicks=0;" \
    L"      }" \
    L"      var gdelay=400;" \
    L"      if(window.__c4399ScaleFightCount>=3){gdelay=1000;}" \
    L"      else if(window.__c4399ScaleStableTicks>=5){gdelay=2000;}" \
    L"      window.__c4399ScaleGuardId=window.setTimeout(window.__c4399ScaleGuardRun,gdelay);" \
    L"    }catch(ge_t){}" \
    L"  };" \
    L"  try{window.__c4399ScaleGuardId=window.setTimeout(window.__c4399ScaleGuardRun,400);}catch(ge_i){}" \
    L"}"

const wchar_t* kCalibrateSubframeStageScript =
    L"(function(){try{"
    L"window.__c4399StageCalibrated=0;"
    L"var d=document.documentElement;"
    L"var refW=(d&&d.clientWidth>0)?d.clientWidth:950;"
    L"var refH=(d&&d.clientHeight>0)?d.clientHeight:600;"
    L"function parseDim(raw,ref){"
    L"  if(raw==null) return 0;"
    L"  var s=String(raw).replace(/^\\s+|\\s+$/g,'').toLowerCase();"
    L"  if(!s||s==='auto') return 0;"
    L"  var n=parseFloat(s);"
    L"  if(isNaN(n)||n<=0) return 0;"
    L"  if(s.charAt(s.length-1)==='%') return Math.floor(ref*n/100);"
    L"  return Math.floor(n);"
    L"}"
    L"function elemDim(el,isW,ref){"
    L"  var off=isW?el.offsetWidth:el.offsetHeight;"
    L"  if(off>0) return off;"
    L"  var attr='';"
    L"  try{attr=el.getAttribute(isW?'width':'height');}catch(e){}"
    L"  var v=parseDim(attr,ref);"
    L"  if(v>0) return v;"
    L"  var sty=el.style?(isW?el.style.width:el.style.height):'';"
    L"  return parseDim(sty,ref);"
    L"}"
    L"var best=null,bestArea=-1;"
    L"var objs=document.getElementsByTagName('object');"
    L"for(var i=0;i<objs.length;i++){"
    L"  try{"
    L"    var o=objs[i];"
    L"    var cid=String(o.getAttribute('classid')||o.classid||'').toLowerCase();"
    L"    var typ=String(o.getAttribute('type')||o.type||'').toLowerCase();"
    L"    if(cid.indexOf('43994399-ae6d-11cf-96b8-444553540001')>=0||"
    L"       cid.indexOf('d27cdb6e-ae6d-11cf-96b8-444553540000')>=0||"
    L"       typ.indexOf('x-shockwave-flash')>=0){"
    L"      var ow=elemDim(o,true,refW),oh=elemDim(o,false,refH);"
    L"      if(ow<120||oh<120) continue;"
    L"      var area=ow*oh;"
    L"      if(!best||area>bestArea){best=o;bestArea=area;}"
    L"    }"
    L"  }catch(eo){}"
    L"}"
    L"if(!best){"
    L"  var embs=document.getElementsByTagName('embed');"
    L"  for(var j=0;j<embs.length;j++){"
    L"    try{"
    L"      var e=embs[j];"
    L"      var anc=e.parentNode;"
    L"      var inObj=false;"
    L"      while(anc){"
    L"        if(anc.tagName&&String(anc.tagName).toUpperCase()==='OBJECT'){inObj=true;break;}"
    L"        anc=anc.parentNode;"
    L"      }"
    L"      if(inObj) continue;"
    L"      var etyp=String(e.getAttribute('type')||e.type||'').toLowerCase();"
    L"      var esrc=String(e.getAttribute('src')||e.src||'').toLowerCase();"
    L"      if(etyp.indexOf('x-shockwave-flash')>=0||esrc.indexOf('.swf')>=0){"
    L"        var ew=elemDim(e,true,refW),eh=elemDim(e,false,refH);"
    L"        if(ew<120||eh<120) continue;"
    L"        var earea=ew*eh;"
    L"        if(!best||earea>bestArea){best=e;bestArea=earea;}"
    L"      }"
    L"    }catch(ee){}"
    L"  }"
    L"}"
    L"if(best){"
    L"  try{"
    L"    var sm=best.ScaleMode;"
    L"    if(typeof sm==='number'){"
    L"      if(sm===3){best.ScaleMode=0;try{best.SAlign='';}catch(e3){}}"
    L"      else if(sm===0){var sa='';try{sa=String(best.SAlign||'');}catch(e2){}if(sa!==''){try{best.SAlign='';}catch(e4){}}}"
    L"      window.__c4399StageCalibrated=1;"
    L"    }"
    L"  }catch(e){window.__c4399StageCalibrated=0;}"
    C4399_SCALE_GUARD_JS
    L"}"
    L"}catch(e){window.__c4399StageCalibrated=0;}})();";

bool CalibrateStageInTrustedSubframesImpl(IHTMLDocument2* doc, int depth,
                                          const std::shared_ptr<bool>& alive,
                                          BSTR bstr_code, BSTR bstr_lang) {
    if (!doc || depth >= 3 || !alive || !*alive || !bstr_code || !bstr_lang) {
        return false;
    }

    ScopedComPtr<IOleContainer> container;
    if (FAILED(doc->QueryInterface(IID_IOleContainer, container.PutVoid())) || !container) {
        return false;
    }
    ScopedComPtr<IEnumUnknown> enumerator;
    if (FAILED(container->EnumObjects(OLECONTF_EMBEDDINGS, enumerator.Put())) || !enumerator) {
        return false;
    }

    ScopedComPtr<IUnknown> unk;
    ULONG fetched = 0;
    while (alive && *alive && enumerator->Next(1, unk.Put(), &fetched) == S_OK && fetched == 1) {
        ScopedComPtr<IWebBrowser2> frame_wb;
        if (SUCCEEDED(unk->QueryInterface(IID_IWebBrowser2, frame_wb.PutVoid())) && frame_wb) {
            std::wstring frame_url;
            ScopedBstr bstr_url;
            if (SUCCEEDED(frame_wb->get_LocationURL(bstr_url.Put())) && bstr_url) {
                frame_url = bstr_url.ToWString();
            }

            READYSTATE frame_rs = READYSTATE_UNINITIALIZED;
            const HRESULT rs_hr = frame_wb->get_ReadyState(&frame_rs);
            const bool wb_interactive = SUCCEEDED(rs_hr) && frame_rs >= READYSTATE_INTERACTIVE;

            if (wb_interactive) {
                ScopedComPtr<IDispatch> frame_doc_disp;
                if (SUCCEEDED(frame_wb->get_Document(frame_doc_disp.Put())) && frame_doc_disp) {
                    ScopedComPtr<IHTMLDocument2> frame_doc;
                    if (SUCCEEDED(frame_doc_disp->QueryInterface(
                            IID_IHTMLDocument2, frame_doc.PutVoid())) && frame_doc) {
                        if (IsUncommittedFrameUrl(frame_url)) {
                            ScopedBstr bstr_doc_url;
                            if (SUCCEEDED(frame_doc->get_URL(bstr_doc_url.Put())) && bstr_doc_url) {
                                std::wstring doc_url = bstr_doc_url.ToWString();
                                if (!doc_url.empty()) {
                                    frame_url = std::move(doc_url);
                                }
                            }
                        }
                        if (IsTrusted4399Url(frame_url.c_str()) &&
                            IsTrusted4399Document(frame_doc.Get())) {
                            bool calibrated = false;
                            ScopedComPtr<IHTMLWindow2> frame_win;
                            if (SUCCEEDED(frame_doc->get_parentWindow(frame_win.Put())) && frame_win) {
                                VARIANT ret;
                                VariantInit(&ret);
                                HRESULT hr = frame_win->execScript(bstr_code, bstr_lang, &ret);
                                VariantClear(&ret);
                                if (!alive || !*alive) {
                                    return false;
                                }
                                if (SUCCEEDED(hr)) {
                                    calibrated = ReadWindowBoolProperty(
                                        frame_win.Get(), L"__c4399StageCalibrated");
                                }
                            }
                            if (calibrated) {
                                return true;
                            }
                            if (CalibrateStageInTrustedSubframesImpl(
                                    frame_doc.Get(), depth + 1, alive, bstr_code, bstr_lang)) {
                                return true;
                            }
                        }
                    }
                }
            }
        }
        fetched = 0;
    }

    return false;
}

bool CalibrateStageInTrustedSubframes(IHTMLDocument2* doc, int depth,
                                      const std::shared_ptr<bool>& alive) {
    if (!doc || depth >= 3 || !alive || !*alive) {
        return false;
    }
    ScopedBstr bstr_code(kCalibrateSubframeStageScript);
    ScopedBstr bstr_lang(L"JavaScript");
    if (!bstr_code || !bstr_lang) {
        return false;
    }
    return CalibrateStageInTrustedSubframesImpl(doc, depth, alive, bstr_code.Get(), bstr_lang.Get());
}

const wchar_t* kResetFlashStageScaleScript =
    L"(function(){try{"
    L"  window.__c4399StageResetOk=0;"
    L"  window.__c4399ScaleFightCount=0;"
    L"  window.__c4399ScaleStableTicks=0;"
    L"  if(window.__c4399ScaleGuardId&&typeof window.__c4399ScaleGuardRun==='function'){"
    L"    try{window.clearTimeout(window.__c4399ScaleGuardId);}catch(e){}"
    L"    window.__c4399ScaleGuardId=0;"
    L"    try{window.__c4399ScaleGuardId=window.setTimeout(window.__c4399ScaleGuardRun,400);}catch(e){}"
    L"  }"
    L"  var list=[];"
    L"  var objs=document.getElementsByTagName('object');"
    L"  for(var i=0;i<objs.length;i++){"
    L"    try{"
    L"      var o=objs[i];"
    L"      var cid=String(o.getAttribute('classid')||o.classid||'').toLowerCase();"
    L"      var typ=String(o.getAttribute('type')||o.type||'').toLowerCase();"
    L"      if(cid.indexOf('43994399-ae6d-11cf-96b8-444553540001')>=0||"
    L"         cid.indexOf('d27cdb6e-ae6d-11cf-96b8-444553540000')>=0||"
    L"         typ.indexOf('x-shockwave-flash')>=0){"
    L"        list.push(o);"
    L"      }"
    L"    }catch(eo){}"
    L"  }"
    L"  var embs=document.getElementsByTagName('embed');"
    L"  for(var j=0;j<embs.length;j++){"
    L"    try{"
    L"      var e=embs[j];"
    L"      var anc=e.parentNode;"
    L"      var inObj=false;"
    L"      while(anc){"
    L"        if(anc.tagName&&String(anc.tagName).toUpperCase()==='OBJECT'){inObj=true;break;}"
    L"        anc=anc.parentNode;"
    L"      }"
    L"      if(inObj) continue;"
    L"      var etyp=String(e.getAttribute('type')||e.type||'').toLowerCase();"
    L"      var esrc=String(e.getAttribute('src')||e.src||'').toLowerCase();"
    L"      if(etyp.indexOf('x-shockwave-flash')>=0||esrc.indexOf('.swf')>=0){"
    L"        list.push(e);"
    L"      }"
    L"    }catch(ee){}"
    L"  }"
    L"  for(var k=0;k<list.length;k++){"
    L"    var el=list[k];"
    L"    try{"
    L"      if(el.style&&(el.style.display==='none'||el.style.visibility==='hidden')) continue;"
    L"      var ew=el.offsetWidth||0,eh=el.offsetHeight||0;"
    L"      if(ew>0&&eh>0&&(ew<120||eh<120)) continue;"
    L"      var sm=el.ScaleMode;"
    L"      if(typeof sm==='number'){"
    L"        if(sm!==0){"
    L"          el.ScaleMode=0;"
    L"        }"
    L"        var sa='';"
    L"        var saReadOk=false;"
    L"        try{sa=String(el.SAlign||'');saReadOk=true;}catch(e2){}"
    L"        if(!saReadOk||sa!==''){"
    L"          try{el.SAlign='';}catch(e3){}"
    L"        }"
    L"        window.__c4399StageResetOk=1;"
    L"      }"
    L"    }catch(e1){}"
    L"  }"
    L"  if(list.length>0){"
    C4399_SCALE_GUARD_JS
    L"  }"
    L"}catch(e0){}})();";

bool ResetFlashStageScaleInDocumentImpl(IHTMLDocument2* doc, int depth,
                                        const std::shared_ptr<bool>& alive,
                                        BSTR bstr_code, BSTR bstr_lang) {
    if (!doc || depth > 3 || !alive || !*alive || !bstr_code || !bstr_lang) {
        return false;
    }

    bool executed_any = false;
    {
        ScopedComPtr<IHTMLWindow2> win;
        if (SUCCEEDED(doc->get_parentWindow(win.Put())) && win) {
            if (!alive || !*alive) {
                return false;
            }
            {
                VARIANT ret;
                VariantInit(&ret);
                HRESULT hr = win->execScript(bstr_code, bstr_lang, &ret);
                VariantClear(&ret);
                if (!alive || !*alive) {
                    return false;
                }
                if (SUCCEEDED(hr)) {
                    if (ReadWindowBoolProperty(win.Get(), L"__c4399StageResetOk")) {
                        executed_any = true;
                    }
                    if (!alive || !*alive) {
                        return false;
                    }
                }
            }
        }
    }

    if (depth >= 3 || !alive || !*alive) {
        return executed_any;
    }

    ScopedComPtr<IOleContainer> container;
    if (FAILED(doc->QueryInterface(IID_IOleContainer, container.PutVoid())) || !container) {
        return executed_any;
    }
    ScopedComPtr<IEnumUnknown> enumerator;
    if (FAILED(container->EnumObjects(OLECONTF_EMBEDDINGS, enumerator.Put())) || !enumerator) {
        return executed_any;
    }

    ScopedComPtr<IUnknown> unk;
    ULONG fetched = 0;
    while (alive && *alive && enumerator->Next(1, unk.Put(), &fetched) == S_OK && fetched == 1) {
        ScopedComPtr<IWebBrowser2> frame_wb;
        if (SUCCEEDED(unk->QueryInterface(IID_IWebBrowser2, frame_wb.PutVoid())) && frame_wb) {
            std::wstring frame_url;
            ScopedBstr bstr_url;
            if (SUCCEEDED(frame_wb->get_LocationURL(bstr_url.Put())) && bstr_url) {
                frame_url = bstr_url.ToWString();
            }

            READYSTATE frame_rs = READYSTATE_UNINITIALIZED;
            const HRESULT rs_hr = frame_wb->get_ReadyState(&frame_rs);
            const bool wb_interactive = SUCCEEDED(rs_hr) && frame_rs >= READYSTATE_INTERACTIVE;

            if (wb_interactive) {
                ScopedComPtr<IDispatch> frame_doc_disp;
                if (SUCCEEDED(frame_wb->get_Document(frame_doc_disp.Put())) && frame_doc_disp) {
                    ScopedComPtr<IHTMLDocument2> frame_doc;
                    if (SUCCEEDED(frame_doc_disp->QueryInterface(
                            IID_IHTMLDocument2, frame_doc.PutVoid())) && frame_doc) {
                        if (IsUncommittedFrameUrl(frame_url)) {
                            ScopedBstr bstr_doc_url;
                            if (SUCCEEDED(frame_doc->get_URL(bstr_doc_url.Put())) && bstr_doc_url) {
                                std::wstring doc_url = bstr_doc_url.ToWString();
                                if (!doc_url.empty()) {
                                    frame_url = std::move(doc_url);
                                }
                            }
                        }
                        if (IsTrusted4399Url(frame_url.c_str()) &&
                            IsTrusted4399Document(frame_doc.Get())) {
                            if (ResetFlashStageScaleInDocumentImpl(
                                    frame_doc.Get(), depth + 1, alive, bstr_code, bstr_lang)) {
                                executed_any = true;
                            }
                        }
                    }
                }
            }
        }
        fetched = 0;
    }

    return executed_any;
}

bool ResetFlashStageScaleInDocument(IHTMLDocument2* doc, int depth,
                                    const std::shared_ptr<bool>& alive) {
    if (!doc || depth > 3 || !alive || !*alive) {
        return false;
    }
    ScopedBstr bstr_code(kResetFlashStageScaleScript);
    ScopedBstr bstr_lang(L"JavaScript");
    if (!bstr_code || !bstr_lang) {
        return false;
    }
    return ResetFlashStageScaleInDocumentImpl(doc, depth, alive, bstr_code.Get(), bstr_lang.Get());
}

} // namespace

class BrowserHost::EventSink final : public IDispatch {
public:
    explicit EventSink(BrowserHost* host)
        : ref_count_(1),
          host_(host) {}

    void DetachHost() {
        host_ = nullptr;
    }

    // IUnknown
    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID riid, void** ppvObject) override {
        if (!ppvObject) {
            return E_POINTER;
        }
        *ppvObject = nullptr;

        if (IsEqualIID(riid, IID_IUnknown) ||
            IsEqualIID(riid, IID_IDispatch) ||
            IsEqualIID(riid, DIID_DWebBrowserEvents2)) {
            *ppvObject = static_cast<IDispatch*>(this);
            AddRef();
            return S_OK;
        }
        return E_NOINTERFACE;
    }

    ULONG STDMETHODCALLTYPE AddRef() override {
        return static_cast<ULONG>(InterlockedIncrement(&ref_count_));
    }

    ULONG STDMETHODCALLTYPE Release() override {
        LONG count = InterlockedDecrement(&ref_count_);
        if (count == 0) {
            delete this;
            return 0;
        }
        return static_cast<ULONG>(count);
    }

    // IDispatch
    HRESULT STDMETHODCALLTYPE GetTypeInfoCount(UINT* pctinfo) override {
        if (!pctinfo) {
            return E_POINTER;
        }
        *pctinfo = 0;
        return S_OK;
    }

    HRESULT STDMETHODCALLTYPE GetTypeInfo(UINT, LCID, ITypeInfo** ppTInfo) override {
        if (ppTInfo) {
            *ppTInfo = nullptr;
        }
        return E_NOTIMPL;
    }

    HRESULT STDMETHODCALLTYPE GetIDsOfNames(REFIID, LPOLESTR*, UINT, LCID, DISPID*) override {
        return E_NOTIMPL;
    }

    HRESULT STDMETHODCALLTYPE Invoke(DISPID dispIdMember, REFIID, LCID, WORD,
                                     DISPPARAMS* pDispParams, VARIANT* pVarResult,
                                     EXCEPINFO*, UINT*) override {
        if (pVarResult) {
            VariantInit(pVarResult);
        }
        if (!host_ || !pDispParams || !pDispParams->rgvarg) {
            return S_OK;
        }

        switch (dispIdMember) {
            case DISPID_BEFORENAVIGATE2: {
                // BeforeNavigate2(pDisp[6], URL[5], Flags[4], TargetFrameName[3],
                //                 PostData[2], Headers[1], Cancel[0])
                if (pDispParams->cArgs >= 7) {
                    IDispatch* disp = ExtractDispatchArg(pDispParams->rgvarg[6]);
                    std::wstring url = ExtractBstrArg(pDispParams->rgvarg[5]);
                    VARIANT_BOOL* cancel = ExtractCancelFlag(pDispParams->rgvarg[0]);
                    host_->OnBeforeNavigate2(disp, url, cancel);
                }
                return S_OK;
            }
            case DISPID_DOCUMENTCOMPLETE: {
                // DocumentComplete(pDisp[1], URL[0])
                if (pDispParams->cArgs >= 2) {
                    IDispatch* disp = ExtractDispatchArg(pDispParams->rgvarg[1]);
                    std::wstring url = ExtractBstrArg(pDispParams->rgvarg[0]);
                    host_->OnDocumentComplete(disp, url);
                }
                return S_OK;
            }
            case DISPID_NAVIGATEERROR: {
                // NavigateError(pDisp[4], URL[3], TargetFrameName[2], StatusCode[1], Cancel[0])
                if (pDispParams->cArgs >= 5) {
                    IDispatch* disp = ExtractDispatchArg(pDispParams->rgvarg[4]);
                    std::wstring url = ExtractBstrArg(pDispParams->rgvarg[3]);
                    long status_code = ExtractLongArg(pDispParams->rgvarg[1]);
                    host_->OnNavigateError(disp, url, status_code);
                }
                return S_OK;
            }
            case DISPID_NEWWINDOW3: {
                // NewWindow3(ppDisp[4], Cancel[3], dwFlags[2], bstrUrlContext[1], bstrUrl[0])
                if (pDispParams->cArgs >= 5) {
                    VARIANT_BOOL* cancel = ExtractCancelFlag(pDispParams->rgvarg[3]);
                    std::wstring url_context = ExtractBstrArg(pDispParams->rgvarg[1]);
                    std::wstring url = ExtractBstrArg(pDispParams->rgvarg[0]);
                    if (cancel) {
                        host_->OnNewWindow3(url, url_context, cancel);
                    }
                }
                return S_OK;
            }
            case DISPID_NEWWINDOW2: {
                // NewWindow2(ppDisp[1], Cancel[0]) - no URL available.
                // Permit only the single paired NewWindow2 immediately following
                // an OAuth popup approved in NewWindow3 (within 1500ms); block all other popups.
                constexpr ULONGLONG kNewWindow2TokenTtlMs = 1500;
                const ULONGLONG now = GetTickCount64();
                const bool allow = host_->allow_next_newwindow2_ &&
                                   host_->allow_next_newwindow2_tick_ != 0 &&
                                   (now - host_->allow_next_newwindow2_tick_) <= kNewWindow2TokenTtlMs;
                host_->allow_next_newwindow2_ = false;
                host_->allow_next_newwindow2_tick_ = 0;
                if (pDispParams->cArgs >= 2) {
                    VARIANT_BOOL* cancel = ExtractCancelFlag(pDispParams->rgvarg[0]);
                    if (cancel) {
                        *cancel = allow ? VARIANT_FALSE : VARIANT_TRUE;
                    }
                }
                return S_OK;
            }
            default:
                return S_OK;
        }
    }

private:
    ~EventSink() = default;

    LONG ref_count_;
    BrowserHost* host_;
};

class BrowserHost::SiteImpl final
    : public IOleClientSite,
      public IOleInPlaceSite,
      public IOleInPlaceFrame,
      public IDocHostUIHandler,
      public IServiceProvider,
      public IInternetSecurityManager {
public:
    SiteImpl(HWND parent_hwnd, const RECT& bounds)
        : ref_count_(1),
          parent_hwnd_(parent_hwnd),
          bounds_(bounds) {}

    void SetBounds(const RECT& bounds) {
        bounds_ = bounds;
    }

    void SetStorage(IStorage* storage) {
        if (storage_.Get() == storage) {
            return;
        }
        if (storage) {
            storage->AddRef();
        }
        storage_.Reset(storage);
    }

    void DetachParent() {
        parent_hwnd_ = nullptr;
    }

    // IUnknown
    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID riid, void** ppvObject) override {
        if (!ppvObject) {
            return E_POINTER;
        }
        *ppvObject = nullptr;

        if (IsEqualIID(riid, IID_IUnknown) || IsEqualIID(riid, IID_IOleClientSite)) {
            *ppvObject = static_cast<IOleClientSite*>(this);
        } else if (IsEqualIID(riid, IID_IOleWindow) || IsEqualIID(riid, IID_IOleInPlaceSite)) {
            *ppvObject = static_cast<IOleInPlaceSite*>(this);
        } else if (IsEqualIID(riid, IID_IOleInPlaceUIWindow) || IsEqualIID(riid, IID_IOleInPlaceFrame)) {
            *ppvObject = static_cast<IOleInPlaceFrame*>(this);
        } else if (IsEqualIID(riid, IID_IDocHostUIHandler)) {
            *ppvObject = static_cast<IDocHostUIHandler*>(this);
        } else if (IsEqualIID(riid, IID_IServiceProvider)) {
            *ppvObject = static_cast<IServiceProvider*>(this);
        } else if (IsEqualIID(riid, IID_IInternetSecurityManager)) {
            *ppvObject = static_cast<IInternetSecurityManager*>(this);
        } else {
            return E_NOINTERFACE;
        }

        AddRef();
        return S_OK;
    }

    ULONG STDMETHODCALLTYPE AddRef() override {
        return static_cast<ULONG>(InterlockedIncrement(&ref_count_));
    }

    ULONG STDMETHODCALLTYPE Release() override {
        LONG count = InterlockedDecrement(&ref_count_);
        if (count == 0) {
            delete this;
            return 0;
        }
        return static_cast<ULONG>(count);
    }

    // IOleClientSite
    HRESULT STDMETHODCALLTYPE SaveObject() override { return E_NOTIMPL; }

    HRESULT STDMETHODCALLTYPE GetMoniker(DWORD /*dwAssign*/, DWORD /*dwWhichMoniker*/,
                                         IMoniker** ppmk) override {
        if (ppmk) {
            *ppmk = nullptr;
        }
        return E_NOTIMPL;
    }

    HRESULT STDMETHODCALLTYPE GetContainer(IOleContainer** ppContainer) override {
        if (ppContainer) {
            *ppContainer = nullptr;
        }
        return E_NOINTERFACE;
    }

    HRESULT STDMETHODCALLTYPE ShowObject() override { return S_OK; }

    HRESULT STDMETHODCALLTYPE OnShowWindow(BOOL /*fShow*/) override { return S_OK; }

    HRESULT STDMETHODCALLTYPE RequestNewObjectLayout() override { return E_NOTIMPL; }

    // IOleWindow (shared by IOleInPlaceSite and IOleInPlaceFrame)
    HRESULT STDMETHODCALLTYPE GetWindow(HWND* phwnd) override {
        if (!phwnd) {
            return E_POINTER;
        }
        *phwnd = parent_hwnd_;
        return parent_hwnd_ ? S_OK : E_FAIL;
    }

    HRESULT STDMETHODCALLTYPE ContextSensitiveHelp(BOOL /*fEnterMode*/) override {
        return E_NOTIMPL;
    }

    // IOleInPlaceSite
    HRESULT STDMETHODCALLTYPE CanInPlaceActivate() override { return S_OK; }

    HRESULT STDMETHODCALLTYPE OnInPlaceActivate() override { return S_OK; }

    HRESULT STDMETHODCALLTYPE OnUIActivate() override { return S_OK; }

    HRESULT STDMETHODCALLTYPE GetWindowContext(IOleInPlaceFrame** ppFrame,
                                               IOleInPlaceUIWindow** ppDoc,
                                               LPRECT lprcPosRect,
                                               LPRECT lprcClipRect,
                                               LPOLEINPLACEFRAMEINFO lpFrameInfo) override {
        if (!ppFrame || !lprcPosRect || !lprcClipRect || !lpFrameInfo) {
            return E_POINTER;
        }

        *ppFrame = static_cast<IOleInPlaceFrame*>(this);
        AddRef();

        if (ppDoc) {
            *ppDoc = nullptr;
        }

        *lprcPosRect = bounds_;
        *lprcClipRect = bounds_;

        lpFrameInfo->fMDIApp = FALSE;
        lpFrameInfo->hwndFrame = parent_hwnd_;
        lpFrameInfo->haccel = nullptr;
        lpFrameInfo->cAccelEntries = 0;

        return S_OK;
    }

    HRESULT STDMETHODCALLTYPE Scroll(SIZE /*scrollExtant*/) override { return E_NOTIMPL; }

    HRESULT STDMETHODCALLTYPE OnUIDeactivate(BOOL /*fUndoable*/) override { return S_OK; }

    HRESULT STDMETHODCALLTYPE OnInPlaceDeactivate() override { return S_OK; }

    HRESULT STDMETHODCALLTYPE DiscardUndoState() override { return E_NOTIMPL; }

    HRESULT STDMETHODCALLTYPE DeactivateAndUndo() override { return E_NOTIMPL; }

    HRESULT STDMETHODCALLTYPE OnPosRectChange(LPCRECT lprcPosRect) override {
        if (lprcPosRect) {
            bounds_ = *lprcPosRect;
        }
        return S_OK;
    }

    // IOleInPlaceUIWindow
    HRESULT STDMETHODCALLTYPE GetBorder(LPRECT /*lprectBorder*/) override { return E_NOTIMPL; }

    HRESULT STDMETHODCALLTYPE RequestBorderSpace(LPCBORDERWIDTHS /*pborderwidths*/) override {
        return E_NOTIMPL;
    }

    HRESULT STDMETHODCALLTYPE SetBorderSpace(LPCBORDERWIDTHS /*pborderwidths*/) override {
        return E_NOTIMPL;
    }

    HRESULT STDMETHODCALLTYPE SetActiveObject(IOleInPlaceActiveObject* /*pActiveObject*/,
                                              LPCOLESTR /*pszObjName*/) override {
        return S_OK;
    }

    // IOleInPlaceFrame
    HRESULT STDMETHODCALLTYPE InsertMenus(HMENU /*hmenuShared*/,
                                          LPOLEMENUGROUPWIDTHS /*lpMenuWidths*/) override {
        return E_NOTIMPL;
    }

    HRESULT STDMETHODCALLTYPE SetMenu(HMENU /*hmenuShared*/,
                                      HOLEMENU /*holemenu*/,
                                      HWND /*hwndActiveObject*/) override {
        return S_OK;
    }

    HRESULT STDMETHODCALLTYPE RemoveMenus(HMENU /*hmenuShared*/) override { return E_NOTIMPL; }

    HRESULT STDMETHODCALLTYPE SetStatusText(LPCOLESTR /*pszStatusText*/) override { return S_OK; }

    // Shared by IOleInPlaceFrame and IDocHostUIHandler
    HRESULT STDMETHODCALLTYPE EnableModeless(BOOL /*fEnable*/) override { return S_OK; }

    HRESULT STDMETHODCALLTYPE TranslateAccelerator(LPMSG /*lpmsg*/, WORD /*wID*/) override {
        return S_FALSE;
    }

    // IDocHostUIHandler
    HRESULT STDMETHODCALLTYPE ShowContextMenu(DWORD /*dwID*/,
                                              POINT* /*ppt*/,
                                              IUnknown* /*pcmdtReserved*/,
                                              IDispatch* /*pdispReserved*/) override {
        // Return S_FALSE so the embedded browser/Flash player handles context menus normally.
        return S_FALSE;
    }

    HRESULT STDMETHODCALLTYPE GetHostInfo(DOCHOSTUIINFO* pInfo) override {
        if (!pInfo) {
            return E_POINTER;
        }
        pInfo->cbSize = sizeof(DOCHOSTUIINFO);
        pInfo->dwFlags = DOCHOSTUIFLAG_NO3DBORDER | DOCHOSTUIFLAG_THEME;
        pInfo->dwDoubleClick = DOCHOSTUIDBLCLK_DEFAULT;
        pInfo->pchHostCss = nullptr;
        pInfo->pchHostNS = nullptr;
        return S_OK;
    }

    HRESULT STDMETHODCALLTYPE ShowUI(DWORD /*dwID*/,
                                     IOleInPlaceActiveObject* /*pActiveObject*/,
                                     IOleCommandTarget* /*pCommandTarget*/,
                                     IOleInPlaceFrame* /*pFrame*/,
                                     IOleInPlaceUIWindow* /*pDoc*/) override {
        return S_OK;
    }

    HRESULT STDMETHODCALLTYPE HideUI() override { return S_OK; }

    HRESULT STDMETHODCALLTYPE UpdateUI() override { return S_OK; }

    HRESULT STDMETHODCALLTYPE OnDocWindowActivate(BOOL /*fActivate*/) override { return S_OK; }

    HRESULT STDMETHODCALLTYPE OnFrameWindowActivate(BOOL /*fActivate*/) override { return S_OK; }

    HRESULT STDMETHODCALLTYPE ResizeBorder(LPCRECT /*prcBorder*/,
                                           IOleInPlaceUIWindow* /*pUIWindow*/,
                                           BOOL /*fRameWindow*/) override {
        return S_OK;
    }

    HRESULT STDMETHODCALLTYPE TranslateAccelerator(LPMSG /*lpMsg*/,
                                                   const GUID* /*pguidCmdGroup*/,
                                                   DWORD /*nCmdID*/) override {
        return S_FALSE;
    }

    HRESULT STDMETHODCALLTYPE GetOptionKeyPath(LPOLESTR* pchKey, DWORD /*dw*/) override {
        if (pchKey) {
            *pchKey = nullptr;
        }
        return S_FALSE;
    }

    HRESULT STDMETHODCALLTYPE GetDropTarget(IDropTarget* /*pDropTarget*/,
                                            IDropTarget** ppDropTarget) override {
        if (ppDropTarget) {
            *ppDropTarget = nullptr;
        }
        return E_NOTIMPL;
    }

    HRESULT STDMETHODCALLTYPE GetExternal(IDispatch** ppDispatch) override {
        if (ppDispatch) {
            *ppDispatch = nullptr;
        }
        return S_FALSE;
    }

    HRESULT STDMETHODCALLTYPE TranslateUrl(DWORD /*dwTranslate*/,
                                           LPWSTR /*pchURLIn*/,
                                           LPWSTR* ppchURLOut) override {
        if (ppchURLOut) {
            *ppchURLOut = nullptr;
        }
        return S_FALSE;
    }

    HRESULT STDMETHODCALLTYPE FilterDataObject(IDataObject* /*pDO*/,
                                               IDataObject** ppDORet) override {
        if (ppDORet) {
            *ppDORet = nullptr;
        }
        return S_FALSE;
    }

    // IServiceProvider
    HRESULT STDMETHODCALLTYPE QueryService(REFGUID guidService, REFIID riid, void** ppvObject) override {
        if (!ppvObject) return E_POINTER;
        *ppvObject = nullptr;
        if (IsEqualGUID(guidService, SID_SInternetSecurityManager)) {
            return QueryInterface(riid, ppvObject);
        }
        return E_NOINTERFACE;
    }

    // IInternetSecurityManager (scoped strictly to trusted 4399 domains and Flash CLSIDs)
    HRESULT STDMETHODCALLTYPE SetSecuritySite(IInternetSecurityMgrSite*) override { return INET_E_DEFAULT_ACTION; }
    HRESULT STDMETHODCALLTYPE GetSecuritySite(IInternetSecurityMgrSite**) override { return INET_E_DEFAULT_ACTION; }

    HRESULT STDMETHODCALLTYPE MapUrlToZone(LPCWSTR /*pwszUrl*/, DWORD* pdwZone, DWORD) override {
        if (!pdwZone) return E_POINTER;
        // Do not elevate 4399 domains (including plaintext http://) to URLZONE_TRUSTED;
        // Shockwave Flash ActiveX and JS execution are explicitly scoped in ProcessUrlAction.
        return INET_E_DEFAULT_ACTION;
    }

    HRESULT STDMETHODCALLTYPE GetSecurityId(LPCWSTR, BYTE*, DWORD*, DWORD_PTR) override { return INET_E_DEFAULT_ACTION; }

    HRESULT STDMETHODCALLTYPE ProcessUrlAction(LPCWSTR pwszUrl, DWORD dwAction, BYTE* pPolicy, DWORD cbPolicy,
                                               BYTE* pContext, DWORD cbContext, DWORD, DWORD) override {
        if (!pPolicy || cbPolicy < sizeof(DWORD)) return INET_E_DEFAULT_ACTION;

        auto write_policy = [&](DWORD policy) -> HRESULT {
            std::memcpy(pPolicy, &policy, sizeof(policy));
            return (policy == URLPOLICY_ALLOW) ? S_OK : S_FALSE;
        };

        switch (dwAction) {
            case URLACTION_DOWNLOAD_SIGNED_ACTIVEX:
            case URLACTION_DOWNLOAD_UNSIGNED_ACTIVEX:
                // Flash is loaded locally via COM; never allow ActiveX downloads from the web.
                return write_policy(URLPOLICY_DISALLOW);

#ifdef URLACTION_SHELL_MOVE_OR_COPY
            case URLACTION_SHELL_MOVE_OR_COPY:
#endif
#ifdef URLACTION_SHELL_VERB
            case URLACTION_SHELL_VERB:
#endif
#ifdef URLACTION_SHELL_WEBVIEW_VERB
            case URLACTION_SHELL_WEBVIEW_VERB:
#endif
#ifdef URLACTION_SHELL_SHELLEXECUTE
            case URLACTION_SHELL_SHELLEXECUTE:
#endif
#if defined(URLACTION_SHELL_EXECUTE_HIGHRISK) && \
    (!defined(URLACTION_SHELL_SHELLEXECUTE) || (URLACTION_SHELL_EXECUTE_HIGHRISK != URLACTION_SHELL_SHELLEXECUTE))
            case URLACTION_SHELL_EXECUTE_HIGHRISK:
#endif
#ifdef URLACTION_SHELL_ENHANCED_DRAGDROP_SECURITY
            case URLACTION_SHELL_ENHANCED_DRAGDROP_SECURITY:
#endif
                // Never allow web content to invoke dangerous Windows Shell actions.
                return write_policy(URLPOLICY_DISALLOW);

            case URLACTION_ACTIVEX_OVERRIDE_OBJECT_SAFETY:
            case URLACTION_ACTIVEX_OVERRIDE_DATA_SAFETY:
            case URLACTION_ACTIVEX_OVERRIDE_SCRIPT_SAFETY:
            case URLACTION_ACTIVEX_CONFIRM_NOOBJECTSAFETY: {
                if (IsTrusted4399Url(pwszUrl) && pContext && cbContext >= sizeof(CLSID)) {
                    CLSID ctx_clsid = {};
                    std::memcpy(&ctx_clsid, pContext, sizeof(CLSID));
                    if (IsAllowedFlashClsid(ctx_clsid)) {
                        return write_policy(URLPOLICY_ALLOW);
                    }
                }
                return write_policy(URLPOLICY_DISALLOW);
            }
            case URLACTION_ACTIVEX_RUN:
            case URLACTION_SCRIPT_SAFE_ACTIVEX: {
                if (IsTrusted4399Url(pwszUrl)) {
                    if (pContext && cbContext >= sizeof(CLSID)) {
                        CLSID ctx_clsid = {};
                        std::memcpy(&ctx_clsid, pContext, sizeof(CLSID));
                        if (IsAllowedFlashClsid(ctx_clsid)) {
                            return write_policy(URLPOLICY_ALLOW);
                        }
                        return write_policy(URLPOLICY_DISALLOW);
                    }
                    // Allow Trident zone-level pre-check without a specific CLSID to defer
                    // to default policy so Shockwave Flash instantiation can proceed.
                    return INET_E_DEFAULT_ACTION;
                }
                return write_policy(URLPOLICY_DISALLOW);
            }
            case URLACTION_SCRIPT_RUN: {
                if (!IsTrusted4399Url(pwszUrl)) {
                    return INET_E_DEFAULT_ACTION;
                }
                return write_policy(URLPOLICY_ALLOW);
            }
            default:
                return INET_E_DEFAULT_ACTION;
        }
    }

    HRESULT STDMETHODCALLTYPE QueryCustomPolicy(LPCWSTR, REFGUID, BYTE**, DWORD*, BYTE*, DWORD, DWORD) override {
        return INET_E_DEFAULT_ACTION;
    }
    HRESULT STDMETHODCALLTYPE SetZoneMapping(DWORD, LPCWSTR, DWORD) override { return INET_E_DEFAULT_ACTION; }
    HRESULT STDMETHODCALLTYPE GetZoneMappings(DWORD, IEnumString**, DWORD) override { return INET_E_DEFAULT_ACTION; }

private:
    ~SiteImpl() = default;

    LONG ref_count_;
    HWND parent_hwnd_;
    RECT bounds_;
    ScopedComPtr<IStorage> storage_;
};

BrowserHost::BrowserHost() = default;

BrowserHost::~BrowserHost() {
    if (alive_) {
        *alive_ = false;
    }
    Destroy();
}

void BrowserHost::OnBeforeNavigate2(IDispatch* disp, const std::wstring& url, VARIANT_BOOL* cancel) {
    if (!web_browser_ || !disp) {
        return;
    }
    if (!IsAllowedNavigationUrl(url)) {
        // Block non-allowlisted schemes (file:, mhtml:, mk:, its:, ms-its:, shell:,
        // vbscript:, etc.), UNC paths, and local drive paths in both top-level and
        // subframes without interfering with 4399 login, UniLogin, captcha, or OAuth.
        if (cancel) {
            *cancel = VARIANT_TRUE;
        }
        return;
    }

    ScopedComPtr<IUnknown> top_unk;
    ScopedComPtr<IUnknown> nav_unk;
    bool is_top_level = false;
    if (SUCCEEDED(web_browser_->QueryInterface(IID_IUnknown, top_unk.PutVoid())) &&
        SUCCEEDED(disp->QueryInterface(IID_IUnknown, nav_unk.PutVoid()))) {
        is_top_level = (top_unk.Get() == nav_unk.Get());
    }

    if (is_top_level) {
        if (IsJavaScriptSchemeUrl(url)) {
            return;
        }
        const std::wstring current_url = GetCurrentUrl();
        if (IsSamePageFragmentNavigation(current_url, url)) {
            return;
        }
        last_zoom_pct_ = 0;
        allow_next_newwindow2_ = false;
        allow_next_newwindow2_tick_ = 0;
        if (!IsResSchemeUrl(url)) {
            last_nav_error_code_ = 0;
            last_nav_error_url_.clear();
        }
    }
}

void BrowserHost::OnDocumentComplete(IDispatch* disp, const std::wstring& /*url*/) {
    if (!web_browser_ || !disp || doc_complete_msg_ == 0 || !parent_hwnd_) {
        return;
    }
    ScopedComPtr<IUnknown> top_unk;
    ScopedComPtr<IUnknown> nav_unk;
    bool is_top_level = false;
    if (SUCCEEDED(web_browser_->QueryInterface(IID_IUnknown, top_unk.PutVoid())) &&
        SUCCEEDED(disp->QueryInterface(IID_IUnknown, nav_unk.PutVoid()))) {
        is_top_level = (top_unk.Get() == nav_unk.Get());
    }
    if (is_top_level && IsWindow(parent_hwnd_)) {
        PostMessageW(parent_hwnd_, doc_complete_msg_, 0, 0);
    }
}

void BrowserHost::OnNavigateError(IDispatch* disp, const std::wstring& url, long status_code) {
    if (!web_browser_ || !disp) {
        return;
    }
    ScopedComPtr<IUnknown> top_unk;
    ScopedComPtr<IUnknown> nav_unk;
    bool is_top_level = false;
    if (SUCCEEDED(web_browser_->QueryInterface(IID_IUnknown, top_unk.PutVoid())) &&
        SUCCEEDED(disp->QueryInterface(IID_IUnknown, nav_unk.PutVoid()))) {
        is_top_level = (top_unk.Get() == nav_unk.Get());
    }
    if (is_top_level || last_nav_error_code_ == 0) {
        last_nav_error_code_ = status_code;
        last_nav_error_url_ = url;
    }
}

void BrowserHost::OnNewWindow3(const std::wstring& url,
                               const std::wstring& url_context,
                               VARIANT_BOOL* cancel) {
    if (!cancel) {
        return;
    }
    const bool direct_oauth = !url.empty() && IsTrustedOAuthPopupUrl(url.c_str());
    const bool two_step_oauth = IsUncommittedFrameUrl(url) &&
                                !url_context.empty() &&
                                (IsTrustedOAuthPopupUrl(url_context.c_str()) ||
                                 IsTrusted4399Url(url_context.c_str()));
    if (direct_oauth || two_step_oauth) {
        // Allow trusted 4399/QQ/WeChat/Weibo OAuth login popups (including
        // two-step about:blank popups initiated from trusted OAuth/4399 pages)
        // and permit the paired DISPID_NEWWINDOW2 event within 1500ms.
        allow_next_newwindow2_ = true;
        allow_next_newwindow2_tick_ = GetTickCount64();
        *cancel = VARIANT_FALSE;
        return;
    }
    // Block all non-OAuth popups (including generic *.4399.com popups) without
    // synchronously re-entering Navigate() to hijack the main game viewport.
    allow_next_newwindow2_ = false;
    allow_next_newwindow2_tick_ = 0;
    *cancel = VARIANT_TRUE;
}

bool BrowserHost::Create(HWND parent_hwnd, const RECT& bounds) {
    if (in_create_ || destroy_depth_ > 0) {
        return false;
    }
    std::shared_ptr<bool> alive = alive_;
    struct CreateGuard {
        BrowserHost* host;
        std::shared_ptr<bool> alive;
        ~CreateGuard() {
            if (alive && *alive) {
                host->in_create_ = false;
            }
        }
    };
    in_create_ = true;
    CreateGuard create_guard{this, alive};

    Destroy();
    if (!alive || !*alive) {
        return false;
    }
    if (site_ || ole_object_ || web_browser_) {
        return false;
    }

    if (!parent_hwnd || !IsWindow(parent_hwnd)) {
        return false;
    }

    parent_hwnd_ = parent_hwnd;
    site_ = new SiteImpl(parent_hwnd_, bounds);

    ScopedComPtr<ILockBytes> lock_bytes;
    ScopedComPtr<IStorage> storage;
    HRESULT hr = CreateILockBytesOnHGlobal(nullptr, TRUE, lock_bytes.Put());
    if (SUCCEEDED(hr) && lock_bytes) {
        hr = StgCreateDocfileOnILockBytes(
            lock_bytes.Get(),
            STGM_SHARE_EXCLUSIVE | STGM_CREATE | STGM_READWRITE,
            0,
            storage.Put());
        lock_bytes.Reset();
    }
    if (FAILED(hr) || !storage) {
        Destroy();
        return false;
    }
    site_->SetStorage(storage.Get());

    ScopedComPtr<SiteImpl> create_site = ScopedComPtr<SiteImpl>::AddRefFrom(site_);
    ScopedComPtr<IOleObject> created_ole;
    hr = OleCreate(
        CLSID_WebBrowser,
        IID_IOleObject,
        OLERENDER_DRAW,
        nullptr,
        static_cast<IOleClientSite*>(create_site.Get()),
        storage.Get(),
        created_ole.PutVoid());
    storage.Reset();
    const bool aborted = (!alive || !*alive || site_ != create_site.Get());
    if (aborted) {
        if (created_ole) {
            created_ole->Close(OLECLOSE_NOSAVE);
            created_ole->SetClientSite(nullptr);
            created_ole.Reset();
        }
        create_site.Reset();
        return false;
    }
    create_site.Reset();
    if (FAILED(hr) || !created_ole) {
        Destroy();
        return false;
    }
    ole_object_ = created_ole.Detach();

    ole_object_->SetHostNames(APP_NAME, nullptr);
    OleSetContainedObject(ole_object_, TRUE);
    ScopedComPtr<IOleObject> ole = ScopedComPtr<IOleObject>::AddRefFrom(ole_object_);
    ScopedComPtr<SiteImpl> site = ScopedComPtr<SiteImpl>::AddRefFrom(site_);
    RECT pos_rect = bounds;
    hr = ole->DoVerb(
        OLEIVERB_INPLACEACTIVATE,
        nullptr,
        static_cast<IOleClientSite*>(site.Get()),
        0,
        parent_hwnd_,
        &pos_rect);
    if (!alive || !*alive) {
        return false;
    }
    const bool same_ole = (ole_object_ == ole.Get());
    site.Reset();
    ole.Reset();
    if (!same_ole) {
        return false;
    }
    if (FAILED(hr)) {
        Destroy();
        return false;
    }

    hr = ole_object_->QueryInterface(IID_IOleInPlaceObject,
                                     reinterpret_cast<void**>(&inplace_object_));
    if (FAILED(hr) || !inplace_object_) {
        Destroy();
        return false;
    }
    ole_object_->QueryInterface(IID_IOleInPlaceActiveObject,
                                reinterpret_cast<void**>(&active_object_));

    hr = ole_object_->QueryInterface(IID_IWebBrowser2,
                                     reinterpret_cast<void**>(&web_browser_));
    if (FAILED(hr) || !web_browser_) {
        Destroy();
        return false;
    }

    // Silence JavaScript/script error dialogs.
    web_browser_->put_Silent(VARIANT_TRUE);
    web_browser_->put_RegisterAsDropTarget(VARIANT_FALSE);

    ScopedComPtr<IWebBrowser2> created_wb = ScopedComPtr<IWebBrowser2>::AddRefFrom(web_browser_);

    // Attach DWebBrowserEvents2 sink via IConnectionPointContainer (fail-closed).
    ScopedComPtr<IConnectionPointContainer> cpc;
    hr = created_wb->QueryInterface(IID_IConnectionPointContainer, cpc.PutVoid());
    if (!alive || !*alive || web_browser_ != created_wb.Get()) {
        return false;
    }
    if (FAILED(hr) || !cpc) {
        cpc.Reset();
        created_wb.Reset();
        Destroy();
        return false;
    }

    ScopedComPtr<IConnectionPoint> cp;
    hr = cpc->FindConnectionPoint(DIID_DWebBrowserEvents2, cp.Put());
    if (!alive || !*alive || web_browser_ != created_wb.Get()) {
        return false;
    }
    if (FAILED(hr) || !cp) {
        cp.Reset();
        cpc.Reset();
        created_wb.Reset();
        Destroy();
        return false;
    }

    ScopedComPtr<EventSink> sink(new EventSink(this));
    DWORD cookie = 0;
    hr = cp->Advise(static_cast<IDispatch*>(sink.Get()), &cookie);
    if (!alive || !*alive || web_browser_ != created_wb.Get()) {
        sink->DetachHost();
        if (SUCCEEDED(hr) && cookie != 0) {
            cp->Unadvise(cookie);
        }
        return false;
    }
    if (FAILED(hr) || cookie == 0) {
        sink->DetachHost();
        sink.Reset();
        cp.Reset();
        cpc.Reset();
        created_wb.Reset();
        Destroy();
        return false;
    }
    conn_point_ = cp.Detach();
    event_sink_ = sink.Detach();
    event_cookie_ = cookie;
    if (!has_bounds_) {
        Resize(bounds);
    } else if (inplace_object_) {
        const RECT current_bounds = last_bounds_;
        ScopedComPtr<IOleInPlaceObject> ipo = ScopedComPtr<IOleInPlaceObject>::AddRefFrom(inplace_object_);
        ipo->SetObjectRects(&current_bounds, &current_bounds);
    }
    if (!alive || !*alive || web_browser_ != created_wb.Get()) {
        return false;
    }
    return true;
}

void BrowserHost::Destroy() {
    std::shared_ptr<bool> alive = alive_;
    struct DestroyGuard {
        BrowserHost* host;
        std::shared_ptr<bool> alive;
        ~DestroyGuard() {
            if (alive && *alive) {
                --host->destroy_depth_;
            }
        }
    };
    ++destroy_depth_;
    DestroyGuard destroy_guard{this, alive};

    // Move all COM pointers into locals and nullify members first to prevent
    // re-entrancy UAF / double-release when COM teardown pumps Win32 messages.
    IConnectionPoint* conn_point = conn_point_;
    DWORD event_cookie = event_cookie_;
    EventSink* event_sink = event_sink_;
    IWebBrowser2* web_browser = web_browser_;
    IOleInPlaceActiveObject* active_object = active_object_;
    IOleInPlaceObject* inplace_object = inplace_object_;
    IOleObject* ole_object = ole_object_;
    SiteImpl* site = site_;

    conn_point_ = nullptr;
    event_cookie_ = 0;
    event_sink_ = nullptr;
    web_browser_ = nullptr;
    active_object_ = nullptr;
    inplace_object_ = nullptr;
    ole_object_ = nullptr;
    site_ = nullptr;
    parent_hwnd_ = nullptr;
    last_zoom_pct_ = 0;
    last_bounds_ = {0, 0, 0, 0};
    has_bounds_ = false;
    allow_next_newwindow2_ = false;
    allow_next_newwindow2_tick_ = 0;
    last_nav_error_code_ = 0;
    last_nav_error_url_.clear();

    // Detach and Unadvise DWebBrowserEvents2 sink FIRST.
    if (event_sink) {
        event_sink->DetachHost();
    }
    if (conn_point) {
        if (event_cookie != 0) {
            conn_point->Unadvise(event_cookie);
        }
        conn_point->Release();
    }
    if (event_sink) {
        event_sink->Release();
    }

    if (web_browser) {
        web_browser->Stop();
        web_browser->Release();
    }

    if (active_object) {
        active_object->Release();
    }
    if (inplace_object) {
        inplace_object->InPlaceDeactivate();
        inplace_object->Release();
    }

    if (ole_object) {
        ole_object->Close(OLECLOSE_NOSAVE);
        ole_object->SetClientSite(nullptr);
        ole_object->Release();
    }

    if (site) {
        site->DetachParent();
        site->Release();
    }
}

void BrowserHost::Resize(const RECT& rc, bool force_relayout) {
    if (!force_relayout && has_bounds_ && EqualRect(&last_bounds_, &rc)) {
        return;
    }
    last_bounds_ = rc;
    has_bounds_ = true;
    if (site_) {
        site_->SetBounds(rc);
    }
    if (inplace_object_) {
        ScopedComPtr<IOleInPlaceObject> ipo = ScopedComPtr<IOleInPlaceObject>::AddRefFrom(inplace_object_);
        ipo->SetObjectRects(&rc, &rc);
        if (force_relayout) {
            HWND browser_hwnd = nullptr;
            if (SUCCEEDED(ipo->GetWindow(&browser_hwnd)) && browser_hwnd) {
                SetWindowPos(browser_hwnd, nullptr, 0, 0, 0, 0,
                             SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED);
                RedrawWindow(browser_hwnd, nullptr, nullptr, RDW_INVALIDATE | RDW_ALLCHILDREN);
            }
        }
    }
}

bool BrowserHost::Navigate(const std::wstring& url, const std::wstring& referer, bool bypass_cache) {
    if (!web_browser_ || url.empty()) {
        return false;
    }

    std::shared_ptr<bool> alive = alive_;
    ScopedComPtr<IWebBrowser2> wb = ScopedComPtr<IWebBrowser2>::AddRefFrom(web_browser_);
    last_zoom_pct_ = 0;
    allow_next_newwindow2_ = false;
    allow_next_newwindow2_tick_ = 0;
    last_nav_error_code_ = 0;
    last_nav_error_url_.clear();

    ScopedBstr bstr_url(url.c_str());
    if (!bstr_url) {
        return false;
    }

    VARIANT empty;
    VariantInit(&empty);

    VARIANT flags;
    VariantInit(&flags);
    if (bypass_cache || !referer.empty()) {
        constexpr long kNavNoReadFromCache = 0x4;
        flags.vt = VT_I4;
        flags.lVal = kNavNoReadFromCache;
    }

    std::wstring hdr;
    if (!referer.empty()) {
        std::wstring safe_referer;
        safe_referer.reserve(referer.size());
        for (wchar_t ch : referer) {
            if (ch >= 0x20 && ch != 0x7F) {
                safe_referer.push_back(ch);
            }
        }
        if (!safe_referer.empty()) {
            hdr += L"Referer: " + safe_referer + L"\r\n";
        }
    }
    if (bypass_cache) {
        hdr += L"Cache-Control: no-cache\r\nPragma: no-cache\r\n";
    }

    VARIANT headers;
    VariantInit(&headers);
    if (!hdr.empty()) {
        ScopedBstr bstr_hdr(hdr.c_str());
        if (!bstr_hdr) {
            return false;
        }
        headers.vt = VT_BSTR;
        headers.bstrVal = bstr_hdr.Detach();
    }

    HRESULT hr = wb->Navigate(
        bstr_url.Get(),
        (flags.vt == VT_I4) ? &flags : &empty,
        &empty,
        &empty,
        (headers.vt == VT_BSTR) ? &headers : &empty);
    const bool same_browser = (alive && *alive && web_browser_ == wb.Get());
    if (headers.vt == VT_BSTR) {
        VariantClear(&headers);
    }
    if (!same_browser) {
        return false;
    }
    return SUCCEEDED(hr);
}

void BrowserHost::Refresh(bool hard_reload) {
    if (!web_browser_) {
        return;
    }

    last_zoom_pct_ = 0;
    allow_next_newwindow2_ = false;
    allow_next_newwindow2_tick_ = 0;
    last_nav_error_code_ = 0;
    last_nav_error_url_.clear();
    ScopedComPtr<IWebBrowser2> wb = ScopedComPtr<IWebBrowser2>::AddRefFrom(web_browser_);
    if (hard_reload) {
        VARIANT level;
        VariantInit(&level);
        level.vt = VT_I4;
        level.lVal = REFRESH_COMPLETELY;
        wb->Refresh2(&level);
    } else {
        wb->Refresh();
    }
}

void BrowserHost::Stop() {
    if (web_browser_) {
        ScopedComPtr<IWebBrowser2> wb = ScopedComPtr<IWebBrowser2>::AddRefFrom(web_browser_);
        wb->Stop();
    }
}

bool BrowserHost::SetZoomPercent(int percent, bool force) {
    if (!web_browser_) {
        return false;
    }

    const int clamped = std::clamp(percent, 10, 1000);
    const int tol = (std::max)(2, clamped / 50);

    std::shared_ptr<bool> alive = alive_;
    ScopedComPtr<IWebBrowser2> wb = ScopedComPtr<IWebBrowser2>::AddRefFrom(web_browser_);

    if (!force && clamped == last_zoom_pct_) {
        VARIANT cur_zoom;
        VariantInit(&cur_zoom);
        HRESULT qhr = wb->ExecWB(
            OLECMDID_OPTICAL_ZOOM,
            OLECMDEXECOPT_DONTPROMPTUSER,
            nullptr,
            &cur_zoom);
        const bool matches = SUCCEEDED(qhr) && cur_zoom.vt == VT_I4 &&
                             std::abs(static_cast<int>(cur_zoom.lVal) - clamped) <= tol;
        VariantClear(&cur_zoom);
        if (!alive || !*alive || web_browser_ != wb.Get()) {
            return false;
        }
        if (matches) {
            return true;
        }
    }

    READYSTATE rs = READYSTATE_UNINITIALIZED;
    const bool ready = SUCCEEDED(wb->get_ReadyState(&rs)) && rs >= READYSTATE_INTERACTIVE;
    if (!alive || !*alive || web_browser_ != wb.Get() || !ready) {
        return false;
    }

    VARIANT zoom_val;
    VariantInit(&zoom_val);
    zoom_val.vt = VT_I4;
    zoom_val.lVal = clamped;

    HRESULT hr = wb->ExecWB(
        OLECMDID_OPTICAL_ZOOM,
        OLECMDEXECOPT_DONTPROMPTUSER,
        &zoom_val,
        nullptr);
    if (!alive || !*alive || web_browser_ != wb.Get() || FAILED(hr)) {
        return false;
    }

    bool applied = true;
    VARIANT actual_zoom;
    VariantInit(&actual_zoom);
    HRESULT rhr = wb->ExecWB(
        OLECMDID_OPTICAL_ZOOM,
        OLECMDEXECOPT_DONTPROMPTUSER,
        nullptr,
        &actual_zoom);
    const bool still_same = (alive && *alive && web_browser_ == wb.Get());
    if (SUCCEEDED(rhr) && actual_zoom.vt == VT_I4) {
        applied = (std::abs(static_cast<int>(actual_zoom.lVal) - clamped) <= tol);
    }
    VariantClear(&actual_zoom);
    if (!still_same || !applied) {
        return false;
    }

    if (rs >= READYSTATE_COMPLETE) {
        last_zoom_pct_ = clamped;
    }
    return true;
}

void BrowserHost::SetDocumentCompleteMessage(UINT msg) {
    doc_complete_msg_ = msg;
}

bool BrowserHost::TranslateBrowserAccelerator(MSG* msg) {
    std::shared_ptr<bool> alive = alive_;
    if (!active_object_ || !msg) {
        return false;
    }
    if (msg->message < WM_KEYFIRST || msg->message > WM_KEYLAST) {
        return false;
    }
    HWND browser_hwnd = GetBrowserHwnd();
    HWND focus_hwnd = GetFocus();
    if (!browser_hwnd || !focus_hwnd ||
        (focus_hwnd != browser_hwnd && !IsChild(browser_hwnd, focus_hwnd))) {
        return false;
    }
    if (!msg->hwnd ||
        (msg->hwnd != browser_hwnd && !IsChild(browser_hwnd, msg->hwnd))) {
        return false;
    }
    if (!alive || !*alive || !active_object_) {
        return false;
    }
    ScopedComPtr<IOleInPlaceActiveObject> ao =
        ScopedComPtr<IOleInPlaceActiveObject>::AddRefFrom(active_object_);
    HRESULT hr = ao->TranslateAccelerator(msg);
    return hr == S_OK;
}

std::wstring BrowserHost::GetCurrentUrl() const {
    ScopedComPtr<IWebBrowser2> wb = ScopedComPtr<IWebBrowser2>::AddRefFrom(web_browser_);
    if (!wb) {
        return {};
    }

    ScopedBstr bstr_url;
    HRESULT hr = wb->get_LocationURL(bstr_url.Put());
    if (FAILED(hr) || !bstr_url) {
        return {};
    }

    return bstr_url.ToWString();
}

HWND BrowserHost::GetBrowserHwnd() const {
    std::shared_ptr<bool> alive = alive_;
    if (inplace_object_) {
        ScopedComPtr<IOleInPlaceObject> ipo =
            ScopedComPtr<IOleInPlaceObject>::AddRefFrom(inplace_object_);
        HWND hwnd = nullptr;
        HRESULT hr = ipo->GetWindow(&hwnd);
        if (SUCCEEDED(hr) && hwnd) {
            return hwnd;
        }
        if (!alive || !*alive) {
            return nullptr;
        }
    }

    if (web_browser_) {
        ScopedComPtr<IWebBrowser2> wb =
            ScopedComPtr<IWebBrowser2>::AddRefFrom(web_browser_);
        SHANDLE_PTR handle = 0;
        HRESULT hr = wb->get_HWND(&handle);
        if (SUCCEEDED(hr) && handle) {
            return reinterpret_cast<HWND>(handle);
        }
    }

    return nullptr;
}

bool BrowserHost::ActivateKillBitProxyIfNeeded(bool* out_replaced_now) {
    if (out_replaced_now) {
        *out_replaced_now = false;
    }
    if (!web_browser_) return false;
    std::shared_ptr<bool> alive = alive_;
    ScopedComPtr<IWebBrowser2> wb = ScopedComPtr<IWebBrowser2>::AddRefFrom(web_browser_);

    ScopedBstr bstr_url;
    HRESULT url_hr = wb->get_LocationURL(bstr_url.Put());
    const std::wstring current_url = (SUCCEEDED(url_hr) && bstr_url) ? bstr_url.ToWString() : std::wstring();
    bstr_url.Reset();
    if (!alive || !*alive || web_browser_ != wb.Get() || !IsTrusted4399Url(current_url.c_str())) {
        return false;
    }

    READYSTATE rs = READYSTATE_UNINITIALIZED;
    if (FAILED(wb->get_ReadyState(&rs)) || !alive || !*alive || web_browser_ != wb.Get() || rs < READYSTATE_COMPLETE) {
        return false;
    }
    ScopedComPtr<IDispatch> doc_disp;
    if (FAILED(wb->get_Document(doc_disp.Put())) || !alive || !*alive || web_browser_ != wb.Get() || !doc_disp) {
        return false;
    }
    ScopedComPtr<IHTMLDocument2> doc;
    HRESULT hr = doc_disp->QueryInterface(IID_IHTMLDocument2, doc.PutVoid());
    doc_disp.Reset();
    if (!alive || !*alive || web_browser_ != wb.Get() || FAILED(hr) || !doc) {
        return false;
    }
    const bool doc_trusted = IsTrusted4399Document(doc.Get());
    if (!alive || !*alive || web_browser_ != wb.Get() || !doc_trusted) {
        return false;
    }

    bool has_pending_trusted_frame = false;
    bool replaced_now = false;
    const KillBitProxyResult proxy_res = InjectKillBitProxyInDocument(
        doc.Get(), 0, alive, &has_pending_trusted_frame, &replaced_now);
    const bool swapped = proxy_res.found_any && proxy_res.all_ready;
    doc.Reset();
    const bool same_browser = (alive && *alive && web_browser_ == wb.Get());
    if (!same_browser) {
        return false;
    }
    if (replaced_now) {
        if (out_replaced_now) {
            *out_replaced_now = true;
        }
        last_zoom_pct_ = 0;
    }
    return swapped && !has_pending_trusted_frame;
}

std::wstring BrowserHost::GetFlashDiagnostics() const {
    const std::shared_ptr<bool> alive = alive_;
    if (!alive || !*alive) {
        return {};
    }

    auto fmt_hr = [](HRESULT h) -> std::wstring {
        wchar_t buf[32];
        wsprintfW(buf, L"0x%08X", static_cast<unsigned int>(h));
        return buf;
    };

    const std::wstring current_url = GetCurrentUrl();
    if (!alive || !*alive) {
        return {};
    }

    ScopedComPtr<IUnknown> unk1;
    HRESULT hr1 = CoCreateInstance(kClsidShockwaveFlash, nullptr, CLSCTX_INPROC_SERVER, IID_IUnknown, unk1.PutVoid());
    if (!alive || !*alive) {
        return {};
    }

    ScopedComPtr<IUnknown> unk2;
    HRESULT hr2 = CoCreateInstance(kClsidPrivateFlash, nullptr, CLSCTX_INPROC_SERVER, IID_IUnknown, unk2.PutVoid());
    if (!alive || !*alive) {
        return {};
    }

    DWORD killbit = 0;
    DWORD kb_sz = sizeof(killbit);
    LONG kb_rc = RegGetValueW(
        HKEY_LOCAL_MACHINE,
        L"SOFTWARE\\Microsoft\\Internet Explorer\\ActiveX Compatibility\\{D27CDB6E-AE6D-11CF-96B8-444553540000}",
        L"Compatibility Flags", RRF_RT_REG_DWORD, nullptr, &killbit, &kb_sz);

    std::wstring info = L"当前 URL: " + current_url + L"\n";
    info += L"CoCreateInstance(标准Flash): " + fmt_hr(hr1) + L"\n";
    info += L"CoCreateInstance(私有代理): " + fmt_hr(hr2) + L"\n";
    if (kb_rc == ERROR_SUCCESS) {
        info += L"HKLM Kill-Bit Flags: " + fmt_hr(static_cast<HRESULT>(killbit)) + L"\n";
    } else {
        info += L"HKLM Kill-Bit: 未设置\n";
    }
    if (last_nav_error_code_ != 0 || !last_nav_error_url_.empty()) {
        wchar_t nav_err_buf[32];
        if (last_nav_error_code_ >= 100 && last_nav_error_code_ <= 599) {
            swprintf(nav_err_buf, 32, L"HTTP %ld", last_nav_error_code_);
        } else {
            swprintf(nav_err_buf, 32, L"0x%08lX", static_cast<unsigned long>(last_nav_error_code_));
        }
        info += L"最近导航错误码: " + std::wstring(nav_err_buf) + L"\n";
        if (!last_nav_error_url_.empty()) {
            info += L"最近导航错误 URL: " + last_nav_error_url_ + L"\n";
        }
    }
    return info;
}

bool BrowserHost::FitGameToViewport(int client_w, int client_h, int base_w, int base_h, bool force_zoom) {
    if (!web_browser_ || client_w <= 0 || client_h <= 0) return false;
    if (base_w <= 0) base_w = 950;
    if (base_h <= 0) base_h = 600;

    std::shared_ptr<bool> alive = alive_;
    ScopedComPtr<IWebBrowser2> wb = ScopedComPtr<IWebBrowser2>::AddRefFrom(web_browser_);

    // 1. Only fit trusted 4399 pages; skip error pages such as res://ieframe.dll/navcancl.htm.
    {
        ScopedBstr bstr_url;
        HRESULT url_hr = wb->get_LocationURL(bstr_url.Put());
        const std::wstring current_url = (SUCCEEDED(url_hr) && bstr_url) ? bstr_url.ToWString() : std::wstring();
        bstr_url.Reset();
        if (!alive || !*alive || web_browser_ != wb.Get() || !IsTrusted4399Url(current_url.c_str())) {
            return false;
        }
    }

    // 2. Verify browser ReadyState before applying optical zoom (and caching last_zoom_pct_)
    //    or performing DOM manipulation.
    READYSTATE rs = READYSTATE_UNINITIALIZED;
    {
        HRESULT rs_hr = wb->get_ReadyState(&rs);
        if (!alive || !*alive || web_browser_ != wb.Get() || FAILED(rs_hr) || rs < READYSTATE_INTERACTIVE) {
            return false;
        }
    }

    // 3. Also verify IHTMLDocument2::get_URL() so IE virtual error pages (e.g.
    //    res://ieframe.dll/dnserrordiagoff.htm where get_LocationURL() still reports
    //    the original 4399 URL) are never zoomed or DOM-injected.
    ScopedComPtr<IDispatch> doc_disp;
    {
        HRESULT doc_hr = wb->get_Document(doc_disp.Put());
        if (!alive || !*alive || web_browser_ != wb.Get() || FAILED(doc_hr) || !doc_disp) {
            return false;
        }
    }
    ScopedComPtr<IHTMLDocument2> doc;
    HRESULT hr = doc_disp->QueryInterface(IID_IHTMLDocument2, doc.PutVoid());
    doc_disp.Reset();
    if (!alive || !*alive || web_browser_ != wb.Get() || FAILED(hr) || !doc) {
        return false;
    }
    {
        const bool doc_trusted = IsTrusted4399Document(doc.Get());
        if (!alive || !*alive || web_browser_ != wb.Get() || !doc_trusted) {
            return false;
        }
    }
    doc.Reset();

    // 4. Account for per-monitor Windows Display DPI scaling (e.g. 125% = 120 DPI, 150% = 144 DPI).
    //    In a PerMonitorV2 DPI-aware process, IE optical zoom scales relative to 96 DPI,
    //    so multiplying by (dpi / 96.0) fills 100% of the physical client viewport cleanly.
    const int dpi = GetWindowDpi(parent_hwnd_);
    const double dpi_scale = static_cast<double>(dpi) / 96.0;

    const double sx = static_cast<double>(client_w) / static_cast<double>(base_w);
    const double sy = static_cast<double>(client_h) / static_cast<double>(base_h);
    const double scale = (sx < sy) ? sx : sy;
    int zoom_pct = static_cast<int>(scale * dpi_scale * 100.0 + 0.5);
    if (zoom_pct < 25) zoom_pct = 25;
    if (zoom_pct > 1000) zoom_pct = 1000;

    const bool zoom_ok = SetZoomPercent(zoom_pct, force_zoom);
    if (!alive || !*alive || web_browser_ != wb.Get()) {
        return false;
    }

    // Re-fetch the current top-level document after SetZoomPercent() because ExecWB
    // can pump messages and allow a top-level navigation to replace the previous document.
    ScopedComPtr<IDispatch> current_doc_disp;
    {
        HRESULT doc_hr = wb->get_Document(current_doc_disp.Put());
        if (!alive || !*alive || web_browser_ != wb.Get() || FAILED(doc_hr) || !current_doc_disp) {
            return false;
        }
    }
    ScopedComPtr<IHTMLDocument2> current_doc;
    hr = current_doc_disp->QueryInterface(IID_IHTMLDocument2, current_doc.PutVoid());
    current_doc_disp.Reset();
    if (!alive || !*alive || web_browser_ != wb.Get() || FAILED(hr) || !current_doc) {
        return false;
    }
    {
        const bool doc_trusted = IsTrusted4399Document(current_doc.Get());
        if (!alive || !*alive || web_browser_ != wb.Get() || !doc_trusted) {
            return false;
        }
    }

    ScopedBstr doc_ready;
    bool doc_is_interactive = false;
    bool doc_is_complete = false;
    if (SUCCEEDED(current_doc->get_readyState(doc_ready.Put())) && doc_ready) {
        doc_is_complete = (_wcsicmp(doc_ready.Get(), L"complete") == 0);
        doc_is_interactive = (_wcsicmp(doc_ready.Get(), L"interactive") == 0);
    }
    if (!alive || !*alive || web_browser_ != wb.Get() || (!doc_is_interactive && !doc_is_complete)) {
        return false;
    }

    ScopedComPtr<IHTMLWindow2> win;
    hr = current_doc->get_parentWindow(win.Put());
    if (!alive || !*alive || web_browser_ != wb.Get() || FAILED(hr) || !win) {
        return false;
    }

    // Viewport stage lock & NO_SCALE calibration (never hides/removes sibling overlays
    // or iframes, and never raises z-index so 4399 UniLogin & captchas remain intact).
    wchar_t js_prefix[160];
    swprintf(js_prefix, 160,
        L"(function(){try{window.__c4399DomFitted=0;window.__c4399StageCalibrated=0;var bw=%d,bh=%d;",
        base_w, base_h);

    std::wstring js = js_prefix;
    js +=
        L"var d=document.documentElement,b=document.body;"
        L"if(d){d.style.margin='0';d.style.padding='0';d.style.width='100%';d.style.height='100%';d.style.overflow='hidden';d.style.backgroundColor='#000';}"
        L"if(b){b.style.margin='0';b.style.padding='0';b.style.width='100%';b.style.height='100%';b.style.overflow='hidden';b.style.backgroundColor='#000';b.scroll='no';}"
        L"function parseDim(raw,ref){"
        L"  if(raw==null) return 0;"
        L"  var s=String(raw).replace(/^\\s+|\\s+$/g,'').toLowerCase();"
        L"  if(!s||s==='auto') return 0;"
        L"  var n=parseFloat(s);"
        L"  if(isNaN(n)||n<=0) return 0;"
        L"  if(s.charAt(s.length-1)==='%') return Math.floor(ref*n/100);"
        L"  return Math.floor(n);"
        L"}"
        L"function elemDim(el,isW,ref){"
        L"  var off=isW?el.offsetWidth:el.offsetHeight;"
        L"  if(off>0) return off;"
        L"  var attr='';"
        L"  try{attr=el.getAttribute(isW?'width':'height');}catch(e){}"
        L"  var v=parseDim(attr,ref);"
        L"  if(v>0) return v;"
        L"  var sty=el.style?(isW?el.style.width:el.style.height):'';"
        L"  return parseDim(sty,ref);"
        L"}"
        L"function findFlash(root){"
        L"  if(!root) return null;"
        L"  var best=null,bestArea=-1;"
        L"  var objs=root.getElementsByTagName('object');"
        L"  for(var i=0;i<objs.length;i++){"
        L"    try{"
        L"      var o=objs[i];"
        L"      var cid=String(o.getAttribute('classid')||o.classid||'').toLowerCase();"
        L"      var typ=String(o.getAttribute('type')||o.type||'').toLowerCase();"
        L"      if(cid.indexOf('43994399-ae6d-11cf-96b8-444553540001')>=0||"
        L"         cid.indexOf('d27cdb6e-ae6d-11cf-96b8-444553540000')>=0||"
        L"         typ.indexOf('x-shockwave-flash')>=0){"
        L"        var ow=elemDim(o,true,bw),oh=elemDim(o,false,bh);"
        L"        if(ow<120||oh<120) continue;"
        L"        var area=ow*oh;"
        L"        if(!best||area>bestArea){best=o;bestArea=area;}"
        L"      }"
        L"    }catch(eo){}"
        L"  }"
        L"  if(best) return best;"
        L"  var embs=root.getElementsByTagName('embed');"
        L"  for(var j=0;j<embs.length;j++){"
        L"    try{"
        L"      var e=embs[j];"
        L"      var anc=e.parentNode;"
        L"      var inObj=false;"
        L"      while(anc){"
        L"        if(anc.tagName&&String(anc.tagName).toUpperCase()==='OBJECT'){inObj=true;break;}"
        L"        anc=anc.parentNode;"
        L"      }"
        L"      if(inObj) continue;"
        L"      var etyp=String(e.getAttribute('type')||e.type||'').toLowerCase();"
        L"      var esrc=String(e.getAttribute('src')||e.src||'').toLowerCase();"
        L"      if(etyp.indexOf('x-shockwave-flash')>=0||esrc.indexOf('.swf')>=0){"
        L"        var ew=elemDim(e,true,bw),eh=elemDim(e,false,bh);"
        L"        if(ew<120||eh<120) continue;"
        L"        var earea=ew*eh;"
        L"        if(!best||earea>bestArea){best=e;bestArea=earea;}"
        L"      }"
        L"    }catch(ee){}"
        L"  }"
        L"  return best;"
        L"}"
        L"function centerBox(el){"
        L"  el.style.position='absolute';"
        L"  el.style.left='50%';el.style.top='50%';"
        L"  el.style.width=bw+'px';el.style.height=bh+'px';"
        L"  el.style.marginLeft=(-Math.floor(bw/2))+'px';el.style.marginTop=(-Math.floor(bh/2))+'px';"
        L"  el.style.overflow='hidden';"
        L"}"
        L"function isSoleParent(p,child){"
        L"  if(!p||p.nodeType!==1) return false;"
        L"  var tag=String(p.tagName||'').toLowerCase();"
        L"  if(tag==='body'||tag==='html') return false;"
        L"  var cs=p.childNodes;"
        L"  if(!cs) return false;"
        L"  for(var i=0;i<cs.length;i++){"
        L"    var n=cs[i];"
        L"    if(n===child) continue;"
        L"    if(n.nodeType===8) continue;"
        L"    if(n.nodeType===3&&/^\\s*$/.test(n.nodeValue||'')) continue;"
        L"    return false;"
        L"  }"
        L"  return true;"
        L"}"
        L"var fitted=0,mainFlash=null;"
        L"var box=document.getElementById('left_box');"
        L"if(box){"
        L"  centerBox(box);"
        L"  mainFlash=findFlash(box)||findFlash(document);"
        L"  fitted=1;"
        L"}else{"
        L"  mainFlash=findFlash(document);"
        L"  if(mainFlash){"
        L"    var wrap=document.getElementById('__c4399_stage_wrap');"
        L"    if(wrap&&(mainFlash.parentNode===wrap||(wrap.contains&&wrap.contains(mainFlash)))){"
        L"      centerBox(wrap);"
        L"      mainFlash.style.width='100%';"
        L"      mainFlash.style.height='100%';"
        L"      fitted=1;"
        L"    }else{"
        L"      var p=mainFlash.parentNode;"
        L"      if(isSoleParent(p,mainFlash)){"
        L"        centerBox(p);"
        L"        mainFlash.style.width='100%';"
        L"        mainFlash.style.height='100%';"
        L"      }else{"
        L"        centerBox(mainFlash);"
        L"      }"
        L"      fitted=1;"
        L"    }"
        L"  }"
        L"}"
        L"var calibrated=0;"
        L"if(mainFlash){"
        L"  try{"
        L"    var sm=mainFlash.ScaleMode;"
        L"    if(typeof sm==='number'){"
        L"      if(sm===3){mainFlash.ScaleMode=0;try{mainFlash.SAlign='';}catch(e3){}}"
        L"      else if(sm===0){var sa='';try{sa=String(mainFlash.SAlign||'');}catch(e2){}if(sa!==''){try{mainFlash.SAlign='';}catch(e4){}}}"
        L"      calibrated=1;"
        L"    }"
        L"  }catch(e){calibrated=0;}"
        C4399_SCALE_GUARD_JS
        L"}"
        L"window.__c4399DomFitted=fitted;"
        L"window.__c4399StageCalibrated=calibrated;"
        L"}catch(e){window.__c4399StageCalibrated=0;}})();";

    ScopedBstr bstr_code(js.c_str());
    ScopedBstr bstr_lang(L"JavaScript");
    if (!bstr_code || !bstr_lang) {
        return false;
    }
    VARIANT ret;
    VariantInit(&ret);
    hr = win->execScript(bstr_code.Get(), bstr_lang.Get(), &ret);
    VariantClear(&ret);
    bool dom_hit = false;
    bool stage_calibrated = false;
    if (SUCCEEDED(hr)) {
        dom_hit = ReadWindowBoolProperty(win.Get(), L"__c4399DomFitted");
        stage_calibrated = ReadWindowBoolProperty(win.Get(), L"__c4399StageCalibrated");
    }
    win.Reset();
    if (!alive || !*alive || web_browser_ != wb.Get()) {
        return false;
    }
    if (SUCCEEDED(hr) && !stage_calibrated) {
        stage_calibrated = CalibrateStageInTrustedSubframes(current_doc.Get(), 0, alive);
    }
    current_doc.Reset();
    if (!alive || !*alive || web_browser_ != wb.Get()) {
        return false;
    }
    const bool fitted_ok = SUCCEEDED(hr) && zoom_ok && dom_hit && doc_is_complete;
    return fitted_ok && stage_calibrated;
}

bool BrowserHost::ResetFlashStageScale() {
    if (!web_browser_) {
        return false;
    }

    std::shared_ptr<bool> alive = alive_;
    ScopedComPtr<IWebBrowser2> wb = ScopedComPtr<IWebBrowser2>::AddRefFrom(web_browser_);

    {
        ScopedBstr bstr_url;
        HRESULT url_hr = wb->get_LocationURL(bstr_url.Put());
        const std::wstring current_url = (SUCCEEDED(url_hr) && bstr_url) ? bstr_url.ToWString() : std::wstring();
        bstr_url.Reset();
        if (!alive || !*alive || web_browser_ != wb.Get() || !IsTrusted4399Url(current_url.c_str())) {
            return false;
        }
    }

    READYSTATE rs = READYSTATE_UNINITIALIZED;
    if (FAILED(wb->get_ReadyState(&rs)) || !alive || !*alive || web_browser_ != wb.Get() ||
        rs < READYSTATE_INTERACTIVE) {
        return false;
    }

    ScopedComPtr<IDispatch> doc_disp;
    if (FAILED(wb->get_Document(doc_disp.Put())) || !alive || !*alive ||
        web_browser_ != wb.Get() || !doc_disp) {
        return false;
    }

    ScopedComPtr<IHTMLDocument2> doc;
    HRESULT hr = doc_disp->QueryInterface(IID_IHTMLDocument2, doc.PutVoid());
    doc_disp.Reset();
    if (!alive || !*alive || web_browser_ != wb.Get() || FAILED(hr) || !doc) {
        return false;
    }

    const bool doc_trusted = IsTrusted4399Document(doc.Get());
    if (!alive || !*alive || web_browser_ != wb.Get() || !doc_trusted) {
        return false;
    }

    const bool ok = ResetFlashStageScaleInDocument(doc.Get(), 0, alive);
    doc.Reset();
    if (!alive || !*alive || web_browser_ != wb.Get()) {
        return false;
    }
    return ok;
}

} // namespace clean4399
