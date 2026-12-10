#pragma once

#include <windows.h>
#include <wininet.h>

#include <cstddef>
#include <cwchar>
#include <string_view>

namespace c499 {

inline constexpr wchar_t ToLowerAsciiWide(wchar_t ch) noexcept {
    return (ch >= L'A' && ch <= L'Z')
               ? static_cast<wchar_t>(ch - L'A' + L'a')
               : ch;
}

inline bool EqualsAsciiCaseInsensitive(std::wstring_view a,
                                       std::wstring_view b) noexcept {
    if (a.size() != b.size()) {
        return false;
    }
    for (std::size_t i = 0; i < a.size(); ++i) {
        if (ToLowerAsciiWide(a[i]) != ToLowerAsciiWide(b[i])) {
            return false;
        }
    }
    return true;
}

inline bool Is4399DomainHost(std::wstring_view host) noexcept {
    // Strip at most one single trailing FQDN dot before strict DNS label validation.
    if (!host.empty() && host.back() == L'.') {
        host.remove_suffix(1);
    }
    if (host.empty() || host.size() > 253) {
        return false;
    }

    // Strict DNS label validation (aligned with game_resolver.cpp::IsAllowed4399Host):
    // - Total hostname length <= 253
    // - Labels separated by '.', each length in [1, 63]
    // - Only ASCII [a-zA-Z0-9-], no leading/trailing '-' per label, no empty labels
    std::size_t label_len = 0;
    wchar_t prev_ch = L'\0';
    for (wchar_t raw_ch : host) {
        const wchar_t ch = ToLowerAsciiWide(raw_ch);
        const bool is_alnum = (ch >= L'a' && ch <= L'z') || (ch >= L'0' && ch <= L'9');
        if (ch == L'.') {
            if (label_len == 0 || label_len > 63 || prev_ch == L'-') {
                return false;
            }
            label_len = 0;
        } else if (is_alnum) {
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
    static constexpr std::wstring_view kDomains[] = {
        L"4399.com", L"4399api.com", L"4399.cn",
        L"4399wan.com", L"1234399.com", L"4399pk.com",
        L"5054399.com", L"4399img.com", L"img4399.com", L"4399.net"
    };
    for (std::wstring_view domain : kDomains) {
        if (EqualsAsciiCaseInsensitive(host, domain)) {
            return true;
        }
        if (host.size() > domain.size() + 1 &&
            host[host.size() - domain.size() - 1] == L'.' &&
            EqualsAsciiCaseInsensitive(host.substr(host.size() - domain.size()), domain)) {
            return true;
        }
    }
    return false;
}

inline bool Is4399CacheUrl(const wchar_t* url) noexcept {
    if (!url || url[0] == L'\0') {
        return false;
    }
    // Fast zero-allocation pre-filter before URL cracking
    if (!std::wcsstr(url, L"4399")) {
        return false;
    }

    wchar_t host_buf[256] = {};
    constexpr DWORD kHostBufCount = static_cast<DWORD>(sizeof(host_buf) / sizeof(host_buf[0]));
    URL_COMPONENTSW comps = {};
    comps.dwStructSize = sizeof(comps);
    comps.lpszHostName = host_buf;
    comps.dwHostNameLength = kHostBufCount;
    // Request pointer-only userinfo detection so InternetCrackUrlW populates lengths.
    comps.lpszUserName = nullptr;
    comps.dwUserNameLength = 1;
    comps.lpszPassword = nullptr;
    comps.dwPasswordLength = 1;

    if (!InternetCrackUrlW(url, 0, 0, &comps)) {
        return false;
    }
    if (comps.nScheme != INTERNET_SCHEME_HTTP &&
        comps.nScheme != INTERNET_SCHEME_HTTPS) {
        return false;
    }
    if (comps.dwUserNameLength > 0 || comps.dwPasswordLength > 0) {
        return false;
    }
    if (comps.dwHostNameLength == 0 || comps.dwHostNameLength >= kHostBufCount) {
        return false;
    }

    // Inspect raw authority after "://" up to "/?#\\" to prevent backslash/userinfo
    // parser differentials (e.g. reject "https://evil.com\\@www.4399.com/...", while
    // accurately extracting "www.4399.com" from "https://www.4399.com\\a.swf").
    const wchar_t* scheme_sep = std::wcsstr(url, L"://");
    if (!scheme_sep) {
        return false;
    }
    const wchar_t* auth_start = scheme_sep + 3;
    const wchar_t* auth_end = auth_start;
    while (*auth_end != L'\0' &&
           *auth_end != L'/' &&
           *auth_end != L'?' &&
           *auth_end != L'#' &&
           *auth_end != L'\\') {
        if (*auth_end == L'@') {
            return false;
        }
        ++auth_end;
    }

    std::size_t host_len = static_cast<std::size_t>(comps.dwHostNameLength);
    for (std::size_t i = 0; i < host_len; ++i) {
        if (host_buf[i] == L'@') {
            return false;
        }
        if (host_buf[i] == L'\\') {
            host_len = i;
            break;
        }
    }

    // If a backslash followed ":port" (e.g. "https://www.4399.com:443\\a.swf"),
    // strip the trailing numeric port before matching against raw authority.
    const std::wstring_view host_pre_port(host_buf, host_len);
    const std::size_t colon_pos = host_pre_port.find(L':');
    if (colon_pos != std::wstring_view::npos) {
        const std::wstring_view port_part = host_pre_port.substr(colon_pos + 1);
        if (port_part.empty()) {
            return false;
        }
        for (wchar_t ch : port_part) {
            if (ch < L'0' || ch > L'9') {
                return false;
            }
        }
        host_len = colon_pos;
    }

    std::wstring_view raw_auth(auth_start, static_cast<std::size_t>(auth_end - auth_start));
    const std::size_t auth_colon = raw_auth.find(L':');
    if (auth_colon != std::wstring_view::npos) {
        raw_auth = raw_auth.substr(0, auth_colon);
    }
    const std::wstring_view host(host_buf, host_len);
    if (!EqualsAsciiCaseInsensitive(host, raw_auth)) {
        return false;
    }

    return Is4399DomainHost(host);
}

}  // namespace c499
