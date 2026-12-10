#include "game_resolver.h"
#include "game_tools.h"

#include <winhttp.h>
#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <cwctype>
#include <sstream>
#include <unordered_map>
#include <unordered_set>

#ifndef WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2
#define WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2 0x00000800
#endif
#ifndef WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_3
#define WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_3 0x00002000
#endif

namespace clean4399 {

namespace {

constexpr size_t kParseWindowBytes = 512;
constexpr size_t kMaxBodyBytes = 2 * 1024 * 1024; // 2 MiB cap
constexpr ULONGLONG kTotalDeadlineMs = 12000ULL;  // 12 seconds total wall-clock deadline

inline char AsciiLowerChar(char c) {
    return (c >= 'A' && c <= 'Z') ? static_cast<char>(c - 'A' + 'a') : c;
}

inline bool IsAsciiSpace(char c) {
    return c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\f' || c == '\v';
}

inline bool IsAsciiAlpha(char c) {
    unsigned char uc = static_cast<unsigned char>(c);
    return (uc >= 'A' && uc <= 'Z') || (uc >= 'a' && uc <= 'z');
}

inline bool IsAsciiIdentChar(char c) {
    unsigned char uc = static_cast<unsigned char>(c);
    return (uc >= 'A' && uc <= 'Z') ||
           (uc >= 'a' && uc <= 'z') ||
           (uc >= '0' && uc <= '9') ||
           uc == '_';
}

size_t FindCaseInsensitiveAscii(const std::string& haystack, const char* needle, size_t start = 0) {
    const size_t nlen = std::strlen(needle);
    if (nlen == 0 || start >= haystack.size() || nlen > haystack.size() - start) {
        return std::string::npos;
    }
    const char first_low = AsciiLowerChar(needle[0]);
    const size_t limit = haystack.size() - nlen;
    for (size_t i = start; i <= limit; ++i) {
        if (AsciiLowerChar(haystack[i]) != first_low) {
            continue;
        }
        size_t j = 1;
        while (j < nlen && AsciiLowerChar(haystack[i + j]) == AsciiLowerChar(needle[j])) {
            ++j;
        }
        if (j == nlen) {
            return i;
        }
    }
    return std::string::npos;
}

bool StartsWithAsciiCIAt(const std::string& s, size_t pos, const char* lit) {
    const size_t len = std::strlen(lit);
    if (pos + len > s.size()) {
        return false;
    }
    for (size_t i = 0; i < len; ++i) {
        if (AsciiLowerChar(s[pos + i]) != AsciiLowerChar(lit[i])) {
            return false;
        }
    }
    return true;
}

void BlankHtmlComments(std::string& s) {
    size_t i = 0;
    const size_t n = s.size();
    while (i + 3 < n) {
        if (s[i] == '<' && s[i + 1] == '!' && s[i + 2] == '-' && s[i + 3] == '-') {
            size_t end = s.find("-->", i + 4);
            size_t stop = (end == std::string::npos) ? n : (end + 3);
            for (size_t k = i; k < stop; ++k) {
                if (s[k] != '\n' && s[k] != '\r') {
                    s[k] = ' ';
                }
            }
            i = stop;
        } else {
            ++i;
        }
    }
}

constexpr size_t kMaxTagBytes = 2048;

enum class AttrScanState {
    kName,
    kExpectVal,
    kUnquotedVal,
};

inline void StepAttrScanState(char ch,
                              size_t pos,
                              AttrScanState& state,
                              char& quote,
                              size_t* quote_open_pos = nullptr) {
    if (quote != '\0') {
        if (ch == quote) {
            quote = '\0';
            state = AttrScanState::kName;
        }
        return;
    }
    switch (state) {
        case AttrScanState::kName:
            if (ch == '=') {
                state = AttrScanState::kExpectVal;
            }
            break;
        case AttrScanState::kExpectVal:
            if (!IsAsciiSpace(ch)) {
                if (ch == '"' || ch == '\'') {
                    quote = ch;
                    if (quote_open_pos != nullptr) {
                        *quote_open_pos = pos;
                    }
                } else {
                    state = AttrScanState::kUnquotedVal;
                }
            }
            break;
        case AttrScanState::kUnquotedVal:
            if (IsAsciiSpace(ch)) {
                state = AttrScanState::kName;
            }
            break;
    }
}

size_t FindHtmlOpenTagCloseGt(const std::string& html,
                              size_t tag_start,
                              size_t open_after,
                              size_t max_tag_bytes = kMaxTagBytes,
                              bool* no_more_gt = nullptr,
                              AttrScanState* out_end_state = nullptr) {
    const size_t n = html.size();
    const size_t tag_limit = std::min<size_t>(n, tag_start + max_tag_bytes);
    size_t tag_end = open_after;
    size_t quote_open_pos = open_after;
    char q = '\0';
    AttrScanState attr_state = AttrScanState::kName;
    while (tag_end < tag_limit) {
        const char c = html[tag_end];
        if (q == '\0' && c == '>') {
            if (out_end_state != nullptr) {
                *out_end_state = attr_state;
            }
            return tag_end;
        }
        StepAttrScanState(c, tag_end, attr_state, q, &quote_open_pos);
        ++tag_end;
    }
    if (q != '\0') {
        const char* gt_ptr = (quote_open_pos + 1 < tag_limit)
            ? static_cast<const char*>(std::memchr(
                  html.data() + quote_open_pos + 1, '>',
                  tag_limit - (quote_open_pos + 1)))
            : nullptr;
        if (gt_ptr != nullptr) {
            if (out_end_state != nullptr) {
                *out_end_state = AttrScanState::kName;
            }
            return static_cast<size_t>(gt_ptr - html.data());
        }
    }
    if (no_more_gt != nullptr && tag_limit == n) {
        *no_more_gt = true;
    }
    return std::string::npos;
}

std::string StripHtmlAndJsComments(std::string out, bool is_gbk = false) {
    const size_t n = out.size();
    if (n == 0) {
        return out;
    }

    auto blank_range = [&](size_t from, size_t to) {
        for (size_t k = from; k < to; ++k) {
            if (out[k] != '\n' && out[k] != '\r') {
                out[k] = ' ';
            }
        }
    };

    const bool has_html_markers = [&]() -> bool {
        for (size_t lt = out.find('<'); lt != std::string::npos; lt = out.find('<', lt + 1)) {
            if (StartsWithAsciiCIAt(out, lt, "<script") ||
                StartsWithAsciiCIAt(out, lt, "<html") ||
                StartsWithAsciiCIAt(out, lt, "<body") ||
                StartsWithAsciiCIAt(out, lt, "<head") ||
                StartsWithAsciiCIAt(out, lt, "<!doctype") ||
                StartsWithAsciiCIAt(out, lt, "<!--")) {
                return true;
            }
        }
        return false;
    }();

    auto is_script_close_tag = [&](size_t pos) -> bool {
        return has_html_markers &&
               pos < n &&
               out[pos] == '<' &&
               StartsWithAsciiCIAt(out, pos, "</script") &&
               (pos + 8 == n || IsAsciiSpace(out[pos + 8]) || out[pos + 8] == '>' || out[pos + 8] == '/');
    };

    size_t script_body_start = 0;
    size_t last_gbk_end = std::string::npos;

    auto can_start_regex = [&](size_t slash_pos) -> bool {
        size_t p = slash_pos;
        while (p > script_body_start && IsAsciiSpace(out[p - 1])) {
            --p;
        }
        if (p <= script_body_start) {
            return true;
        }
        if (is_gbk && p == last_gbk_end) {
            return false;
        }
        const char prev = out[p - 1];
        switch (prev) {
            case '=': case '(': case '[': case ',': case ':': case ';':
            case '!': case '&': case '|': case '?': case '{': case '}':
            case '~': case '^': case '*': case '%': case '<': case '>':
                return true;
            case '+':
            case '-':
                // Postfix ++ / -- is followed by division, not a regex literal.
                if (p - 1 > script_body_start && out[p - 2] == prev) {
                    return false;
                }
                return true;
            default:
                break;
        }
        if (IsAsciiIdentChar(prev) || prev == '$') {
            size_t ident_end = p;
            size_t ident_start = p - 1;
            while (ident_start > script_body_start &&
                   (IsAsciiIdentChar(out[ident_start - 1]) || out[ident_start - 1] == '$')) {
                --ident_start;
            }
            // Non-ASCII identifier prefix (e.g. 变量in / 2) is not a keyword.
            if (ident_start > script_body_start &&
                ((is_gbk && ident_start == last_gbk_end) ||
                 static_cast<unsigned char>(out[ident_start - 1]) >= 0x80u)) {
                return false;
            }
            // Property access (e.g. obj.return / 2) is not a keyword.
            size_t before = ident_start;
            while (before > script_body_start && IsAsciiSpace(out[before - 1])) {
                --before;
            }
            if (before > script_body_start && out[before - 1] == '.') {
                return false;
            }
            const size_t len = ident_end - ident_start;
            auto is_kw = [&](const char* kw) -> bool {
                return std::strlen(kw) == len &&
                       std::memcmp(out.data() + ident_start, kw, len) == 0;
            };
            return is_kw("return") || is_kw("case") || is_kw("typeof") ||
                   is_kw("void") || is_kw("delete") || is_kw("in") ||
                   is_kw("instanceof") || is_kw("new") || is_kw("throw") ||
                   is_kw("else") || is_kw("do") ||
                   is_kw("yield") || is_kw("await");
        }
        return false;
    };

    auto is_gbk_pair = [&](size_t pos) -> bool {
        if (!is_gbk || pos + 1 >= n) {
            return false;
        }
        const unsigned char lead = static_cast<unsigned char>(out[pos]);
        const unsigned char trail = static_cast<unsigned char>(out[pos + 1]);
        return lead >= 0x81u && lead <= 0xFEu &&
               ((trail >= 0x40u && trail <= 0x7Eu) || (trail >= 0x80u && trail <= 0xFEu));
    };

    bool in_script = !has_html_markers;
    size_t no_gt_until = 0;
    size_t tag_scan_budget = std::max<size_t>(2 * n, 4 * kMaxTagBytes);
    size_t failed_regex_until = 0;
    size_t i = 0;
    std::vector<int> tpl_brace_stack;

    auto scan_template_text = [&]() {
        while (i < n) {
            if (is_gbk_pair(i)) {
                i += 2;
                continue;
            }
            if (out[i] == '\\' && i + 1 < n) {
                i += is_gbk_pair(i + 1) ? 3 : 2;
                continue;
            }
            if (is_script_close_tag(i)) {
                break;
            }
            if (out[i] == '$' && i + 1 < n && out[i + 1] == '{') {
                tpl_brace_stack.push_back(0);
                i += 2;
                break;
            }
            if (out[i] == '`') {
                ++i;
                break;
            }
            ++i;
        }
    };

    while (i < n) {
        if (!in_script) {
            if (i + 3 < n && out[i] == '<' && out[i + 1] == '!' &&
                out[i + 2] == '-' && out[i + 3] == '-') {
                size_t end = out.find("-->", i + 4);
                size_t stop = (end == std::string::npos) ? n : (end + 3);
                blank_range(i, stop);
                i = stop;
                continue;
            }
            if (no_gt_until < n && tag_scan_budget > 0 && out[i] == '<' &&
                StartsWithAsciiCIAt(out, i, "<script") &&
                (i + 7 == n || IsAsciiSpace(out[i + 7]) || out[i + 7] == '>' || out[i + 7] == '/')) {
                const size_t open_after = i + 7;
                const size_t tag_limit = std::min<size_t>(n, i + kMaxTagBytes);
                if (tag_limit > no_gt_until) {
                    AttrScanState end_state = AttrScanState::kName;
                    const size_t tag_end = FindHtmlOpenTagCloseGt(
                        out, i, open_after, kMaxTagBytes, nullptr, &end_state);
                    const size_t scanned = (tag_end != std::string::npos)
                        ? ((tag_end >= open_after) ? (tag_end - open_after + 1) : 1)
                        : ((tag_limit > open_after) ? (tag_limit - open_after) : 1);
                    tag_scan_budget = (scanned >= tag_scan_budget) ? 0 : (tag_scan_budget - scanned);
                    if (tag_end != std::string::npos) {
                        bool self_closing = (tag_end > open_after &&
                                             out[tag_end - 1] == '/' &&
                                             end_state != AttrScanState::kUnquotedVal);
                        i = tag_end + 1;
                        if (!self_closing) {
                            in_script = true;
                            script_body_start = i;
                            last_gbk_end = std::string::npos;
                            tpl_brace_stack.clear();
                        }
                        continue;
                    }
                    const size_t next_gt = out.find('>', std::max(open_after, no_gt_until));
                    no_gt_until = (next_gt == std::string::npos) ? n : next_gt;
                }
            }
            ++i;
        } else {
            if (is_script_close_tag(i)) {
                size_t close_gt = out.find('>', i + 8);
                i = (close_gt == std::string::npos) ? n : (close_gt + 1);
                in_script = false;
                last_gbk_end = std::string::npos;
                tpl_brace_stack.clear();
                continue;
            }
            if (is_gbk_pair(i)) {
                i += 2;
                last_gbk_end = i;
                continue;
            }
            if (!tpl_brace_stack.empty()) {
                if (out[i] == '{') {
                    ++tpl_brace_stack.back();
                    ++i;
                    continue;
                }
                if (out[i] == '}') {
                    if (tpl_brace_stack.back() == 0) {
                        tpl_brace_stack.pop_back();
                        ++i;
                        scan_template_text();
                        continue;
                    }
                    --tpl_brace_stack.back();
                    ++i;
                    continue;
                }
            }
            if (out[i] == '\'' || out[i] == '"') {
                char quote = out[i++];
                while (i < n) {
                    if (is_gbk_pair(i)) {
                        i += 2;
                        continue;
                    }
                    if (out[i] == '\\' && i + 1 < n) {
                        if (i + 2 < n && out[i + 1] == '\r' && out[i + 2] == '\n') {
                            i += 3;
                        } else {
                            i += is_gbk_pair(i + 1) ? 3 : 2;
                        }
                        continue;
                    }
                    if (is_script_close_tag(i)) {
                        break;
                    }
                    if (out[i] == quote) {
                        ++i;
                        break;
                    }
                    if (out[i] == '\n' || out[i] == '\r') {
                        break;
                    }
                    ++i;
                }
                continue;
            }
            if (out[i] == '`') {
                ++i;
                scan_template_text();
                continue;
            }
            if (i + 1 < n && out[i] == '/' && out[i + 1] == '*') {
                size_t stop = i + 2;
                while (stop < n) {
                    if (stop + 1 < n && out[stop] == '*' && out[stop + 1] == '/') {
                        stop += 2;
                        break;
                    }
                    if (is_script_close_tag(stop)) {
                        break;
                    }
                    ++stop;
                }
                blank_range(i, stop);
                i = stop;
                continue;
            }
            auto is_http_scheme_slashes = [&]() -> bool {
                if (i <= script_body_start || out[i - 1] != ':') {
                    return false;
                }
                auto match_scheme = [&](const char* scheme, size_t len) -> bool {
                    if (i < script_body_start + len) {
                        return false;
                    }
                    const size_t start = i - len;
                    if (!StartsWithAsciiCIAt(out, start, scheme)) {
                        return false;
                    }
                    if (start > script_body_start) {
                        const char prev = out[start - 1];
                        if ((is_gbk && start == last_gbk_end) ||
                            IsAsciiIdentChar(prev) || prev == '$' ||
                            static_cast<unsigned char>(prev) >= 0x80u) {
                            return false;
                        }
                    }
                    return true;
                };
                return match_scheme("http:", 5) || match_scheme("https:", 6);
            };
            if (i + 1 < n && out[i] == '/' && out[i + 1] == '/' &&
                !is_http_scheme_slashes()) {
                size_t stop = i + 2;
                while (stop < n && out[stop] != '\n' && out[stop] != '\r') {
                    if (is_script_close_tag(stop)) {
                        break;
                    }
                    ++stop;
                }
                blank_range(i, stop);
                i = stop;
                continue;
            }
            if (out[i] == '/' && i + 1 < n &&
                out[i + 1] != '/' && out[i + 1] != '*' &&
                out[i + 1] != '\n' && out[i + 1] != '\r' &&
                can_start_regex(i)) {
                size_t r = i + 1;
                bool in_char_class = false;
                bool closed = false;
                while (r < n && out[r] != '\n' && out[r] != '\r') {
                    if (is_gbk_pair(r)) {
                        r += 2;
                        continue;
                    }
                    if (is_script_close_tag(r)) {
                        break;
                    }
                    if (out[r] == '\\') {
                        if (r + 1 < n && out[r + 1] != '\n' && out[r + 1] != '\r') {
                            r += is_gbk_pair(r + 1) ? 3 : 2;
                            continue;
                        }
                        break;
                    }
                    if (out[r] == '[') {
                        if (r < failed_regex_until) {
                            break;
                        }
                        in_char_class = true;
                        ++r;
                        continue;
                    }
                    if (out[r] == ']' && in_char_class) {
                        in_char_class = false;
                        ++r;
                        continue;
                    }
                    if (out[r] == '/' && !in_char_class) {
                        ++r;
                        while (r < n && IsAsciiIdentChar(out[r])) {
                            ++r;
                        }
                        closed = true;
                        break;
                    }
                    ++r;
                }
                if (closed) {
                    i = r;
                    continue;
                }
                if (r > failed_regex_until) {
                    failed_regex_until = r;
                }
            }
            if (i + 3 < n && out[i] == '<' && out[i + 1] == '!' &&
                out[i + 2] == '-' && out[i + 3] == '-') {
                size_t stop = i + 4;
                while (stop < n && out[stop] != '\n' && out[stop] != '\r') {
                    if (is_script_close_tag(stop)) {
                        break;
                    }
                    ++stop;
                }
                blank_range(i, stop);
                i = stop;
                continue;
            }
            ++i;
        }
    }
    return out;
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

inline wchar_t AsciiLowerWideChar(wchar_t ch) {
    return (ch >= L'A' && ch <= L'Z') ? static_cast<wchar_t>(ch - L'A' + L'a') : ch;
}

std::wstring ToLowerWide(const std::wstring& s) {
    std::wstring out = s;
    std::transform(out.begin(), out.end(), out.begin(), AsciiLowerWideChar);
    return out;
}

bool HasControlChars(const std::wstring& s) {
    for (wchar_t ch : s) {
        if (static_cast<unsigned int>(ch) < 0x20u || ch == 0x7Fu) {
            return true;
        }
    }
    return false;
}

bool StartsWithCaseInsensitive(const std::wstring& s, const std::wstring& prefix) {
    if (s.size() < prefix.size()) {
        return false;
    }
    for (size_t i = 0; i < prefix.size(); ++i) {
        if (AsciiLowerWideChar(s[i]) != AsciiLowerWideChar(prefix[i])) {
            return false;
        }
    }
    return true;
}

// Rejects userinfo '@' inside authority (before '/', '?', '#', or '\\').
bool HasUserInfoInAuthority(const std::wstring& authority_and_rest) {
    size_t end = authority_and_rest.find_first_of(L"/?#\\");
    size_t authority_len = (end == std::wstring::npos) ? authority_and_rest.size() : end;
    for (size_t i = 0; i < authority_len; ++i) {
        if (authority_and_rest[i] == L'@') {
            return true;
        }
    }
    return false;
}

bool StartsWithHostCaseInsensitive(const std::wstring& s, const std::wstring& host) {
    if (HasUserInfoInAuthority(s)) {
        return false;
    }
    if (!StartsWithCaseInsensitive(s, host)) {
        return false;
    }
    if (s.size() == host.size()) {
        return true;
    }
    wchar_t next = s[host.size()];
    return next == L'/' || next == L':' || next == L'?' || next == L'#';
}

bool IsAllowed4399Host(const std::wstring& host) {
    if (host.empty() || host.size() > 253) {
        return false;
    }
    std::wstring lower;
    lower.reserve(host.size());
    size_t label_len = 0;
    wchar_t prev_ch = L'\0';
    for (wchar_t ch : host) {
        if (ch >= L'A' && ch <= L'Z') {
            ch = static_cast<wchar_t>(ch - L'A' + L'a');
        }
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
        lower.push_back(ch);
    }
    if (label_len == 0 || label_len > 63 || prev_ch == L'-') {
        return false;
    }
    if (lower == L"4399.com") {
        return true;
    }
    const std::wstring suffix = L".4399.com";
    return lower.size() > suffix.size() &&
           lower.compare(lower.size() - suffix.size(), suffix.size(), suffix) == 0;
}

std::string WideToUtf8Local(const std::wstring& w) {
    if (w.empty()) {
        return {};
    }
    int len = WideCharToMultiByte(CP_UTF8, 0, w.c_str(), static_cast<int>(w.size()),
                                  nullptr, 0, nullptr, nullptr);
    if (len <= 0) {
        return {};
    }
    std::string out(static_cast<size_t>(len), '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.c_str(), static_cast<int>(w.size()),
                        &out[0], len, nullptr, nullptr);
    return out;
}

std::wstring DecodeBytesWithCodePage(const std::string& s, UINT codepage) {
    if (s.empty()) {
        return {};
    }
    auto try_decode = [&](UINT cp) -> std::wstring {
        int len = MultiByteToWideChar(cp, 0, s.c_str(), static_cast<int>(s.size()),
                                      nullptr, 0);
        if (len <= 0) {
            return {};
        }
        std::wstring out(static_cast<size_t>(len), L'\0');
        int written = MultiByteToWideChar(cp, 0, s.c_str(), static_cast<int>(s.size()),
                                          &out[0], len);
        if (written <= 0) {
            return {};
        }
        out.resize(static_cast<size_t>(written));
        return out;
    };

    std::wstring res = try_decode(codepage);
    if (!res.empty()) {
        return res;
    }
    if (codepage == 54936u) {
        res = try_decode(936u);
        if (!res.empty()) return res;
    }
    if (codepage != CP_ACP) {
        res = try_decode(CP_ACP);
        if (!res.empty()) return res;
    }
    if (codepage != CP_UTF8) {
        res = try_decode(CP_UTF8);
    }
    return res;
}

UINT ParseCharsetNameToCodePage(const std::string& raw_charset) {
    std::string cs;
    cs.reserve(raw_charset.size());
    for (char c : raw_charset) {
        if (!IsAsciiSpace(c) && c != '"' && c != '\'') {
            cs.push_back(AsciiLowerChar(c));
        }
    }
    if (cs == "gb18030") {
        return IsValidCodePage(54936u) ? 54936u : 936u;
    }
    if (cs == "gbk" || cs == "gb2312" || cs == "gb_2312" || cs == "gb_2312-80" ||
        cs == "cp936" || cs == "x-gbk" || cs == "ms936") {
        return 936u;
    }
    if (cs == "utf-8" || cs == "utf8") {
        return CP_UTF8;
    }
    return 0; // Unknown / unspecified
}

UINT DetectHtmlCodePage(const std::wstring& content_type, const std::string& raw_html) {
    auto is_charset_ident_char = [](char c) -> bool {
        return IsAsciiIdentChar(c) || c == '-';
    };

    // 1. Inspect HTTP Content-Type header for charset=...
    if (!content_type.empty()) {
        std::string ct = WideToUtf8Local(content_type);
        size_t search_pos = 0;
        while (search_pos < ct.size()) {
            size_t pos = FindCaseInsensitiveAscii(ct, "charset", search_pos);
            if (pos == std::string::npos) {
                break;
            }
            search_pos = pos + 7;
            if (pos > 0 && is_charset_ident_char(ct[pos - 1])) {
                continue;
            }
            size_t i = pos + 7;
            while (i < ct.size() && IsAsciiSpace(ct[i])) ++i;
            if (i < ct.size() && ct[i] == '=') {
                ++i;
                while (i < ct.size() && (IsAsciiSpace(ct[i]) || ct[i] == '"' || ct[i] == '\'')) ++i;
                size_t start = i;
                while (i < ct.size() && ct[i] != ';' && ct[i] != '"' && ct[i] != '\'' && !IsAsciiSpace(ct[i])) {
                    ++i;
                }
                UINT cp = ParseCharsetNameToCodePage(ct.substr(start, i - start));
                if (cp != 0) {
                    return cp;
                }
                search_pos = i;
            }
        }
    }

    // 2. Inspect <meta ... charset=...> within the first 4096 bytes of HTML (bounded linear scan)
    const size_t head_limit = std::min<size_t>(raw_html.size(), 4096);
    std::string head_prefix(raw_html.data(), head_limit);
    BlankHtmlComments(head_prefix);
    size_t meta_pos = 0;
    while (meta_pos < head_prefix.size()) {
        size_t hit = FindCaseInsensitiveAscii(head_prefix, "<meta", meta_pos);
        if (hit == std::string::npos) {
            break;
        }
        const size_t open_after = hit + 5;
        if (open_after >= head_prefix.size() ||
            !(IsAsciiSpace(head_prefix[open_after]) ||
              head_prefix[open_after] == '/' ||
              head_prefix[open_after] == '>')) {
            meta_pos = open_after;
            continue;
        }
        size_t tag_limit = std::min<size_t>(head_prefix.size(), hit + kParseWindowBytes);
        size_t tag_end = FindHtmlOpenTagCloseGt(head_prefix, hit, open_after, kParseWindowBytes);
        if (tag_end == std::string::npos || tag_end > tag_limit) {
            tag_end = tag_limit;
        }
        std::string meta_tag = head_prefix.substr(hit, tag_end - hit);
        size_t cs_search = 0;
        while (cs_search < meta_tag.size()) {
            size_t cs_pos = FindCaseInsensitiveAscii(meta_tag, "charset", cs_search);
            if (cs_pos == std::string::npos) {
                break;
            }
            cs_search = cs_pos + 7;
            if (cs_pos > 0 && is_charset_ident_char(meta_tag[cs_pos - 1])) {
                continue;
            }
            size_t i = cs_pos + 7;
            while (i < meta_tag.size() && IsAsciiSpace(meta_tag[i])) ++i;
            if (i < meta_tag.size() && meta_tag[i] == '=') {
                ++i;
                while (i < meta_tag.size() &&
                       (IsAsciiSpace(meta_tag[i]) || meta_tag[i] == '"' || meta_tag[i] == '\'')) {
                    ++i;
                }
                size_t start = i;
                while (i < meta_tag.size() &&
                       meta_tag[i] != '"' && meta_tag[i] != '\'' &&
                       meta_tag[i] != ';' && meta_tag[i] != '/' &&
                       meta_tag[i] != '>' && !IsAsciiSpace(meta_tag[i])) {
                    ++i;
                }
                UINT cp = ParseCharsetNameToCodePage(meta_tag.substr(start, i - start));
                if (cp != 0) {
                    return cp;
                }
                cs_search = i;
            }
        }
        meta_pos = (tag_end > hit) ? tag_end : (hit + 5);
    }

    // 3. Fallback: validate whether bytes are valid UTF-8; if not, default to GBK (CP 936)
    if (!raw_html.empty()) {
        size_t check_len = std::min<size_t>(raw_html.size(), 65536);
        if (raw_html.size() > check_len) {
            // Back up past any trailing incomplete UTF-8 sequence split at the 64 KiB boundary (up to 3 bytes)
            size_t back = 0;
            while (back < 3 && back < check_len &&
                   (static_cast<unsigned char>(raw_html[check_len - 1 - back]) & 0xC0u) == 0x80u) {
                ++back;
            }
            if (back < check_len) {
                unsigned char lead = static_cast<unsigned char>(raw_html[check_len - 1 - back]);
                size_t expected_len = 0;
                if ((lead & 0x80u) == 0x00u) {
                    expected_len = 1;
                } else if ((lead & 0xE0u) == 0xC0u) {
                    expected_len = 2;
                } else if ((lead & 0xF0u) == 0xE0u) {
                    expected_len = 3;
                } else if ((lead & 0xF8u) == 0xF0u) {
                    expected_len = 4;
                }
                const size_t available_len = back + 1;
                if (expected_len > available_len) {
                    check_len -= available_len;
                }
            }
        }
        if (check_len > 0) {
            int valid = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS,
                                            raw_html.c_str(), static_cast<int>(check_len), nullptr, 0);
            if (valid == 0 && GetLastError() == ERROR_NO_UNICODE_TRANSLATION) {
                return 936u;
            }
        }
    }
    return CP_UTF8;
}

bool IsAllowedHtmlContentType(const std::wstring& content_type) {
    std::wstring ct = ToLowerWide(TrimWide(content_type));
    if (ct.empty()) {
        return true; // Some legacy endpoints omit Content-Type
    }
    size_t semi = ct.find(L';');
    if (semi != std::wstring::npos) {
        ct = TrimWide(ct.substr(0, semi));
    }
    if (ct.empty()) {
        return true;
    }
    // Reject obvious non-HTML/non-text binary payloads
    if (ct == L"application/octet-stream" ||
        ct == L"application/x-shockwave-flash" ||
        StartsWithCaseInsensitive(ct, L"image/") ||
        StartsWithCaseInsensitive(ct, L"audio/") ||
        StartsWithCaseInsensitive(ct, L"video/") ||
        StartsWithCaseInsensitive(ct, L"font/")) {
        return false;
    }
    // Allow text/* and HTML/XML/JS/JSON text payloads
    if (StartsWithCaseInsensitive(ct, L"text/") ||
        ct == L"application/xhtml+xml" ||
        ct == L"application/xml" ||
        ct == L"application/javascript" ||
        ct == L"application/x-javascript" ||
        ct == L"application/json") {
        return true;
    }
    return false;
}

std::wstring UrlEncodeUtf8(const std::wstring& input) {
    std::string utf8 = WideToUtf8Local(input);
    std::wstring encoded;
    encoded.reserve(utf8.size() * 3);
    static const wchar_t kHex[] = L"0123456789ABCDEF";
    for (unsigned char c : utf8) {
        if ((c >= 'A' && c <= 'Z') ||
            (c >= 'a' && c <= 'z') ||
            (c >= '0' && c <= '9') ||
            c == '-' || c == '_' || c == '.' || c == '~') {
            encoded.push_back(static_cast<wchar_t>(c));
        } else {
            encoded.push_back(L'%');
            encoded.push_back(kHex[(c >> 4) & 0x0F]);
            encoded.push_back(kHex[c & 0x0F]);
        }
    }
    return encoded;
}

std::wstring QuoteWin32Arg(const std::wstring& arg) {
    std::wstring out;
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

struct WinHttpHandle {
    HINTERNET h = nullptr;
    WinHttpHandle() = default;
    explicit WinHttpHandle(HINTERNET handle) : h(handle) {}
    ~WinHttpHandle() {
        if (h) {
            WinHttpCloseHandle(h);
        }
    }
    void reset(HINTERNET new_handle = nullptr) {
        if (h) {
            WinHttpCloseHandle(h);
        }
        h = new_handle;
    }
    WinHttpHandle(const WinHttpHandle&) = delete;
    WinHttpHandle& operator=(const WinHttpHandle&) = delete;
    explicit operator bool() const { return h != nullptr; }
};

struct CrackedUrl {
    INTERNET_SCHEME scheme = INTERNET_SCHEME_HTTPS;
    std::wstring host;
    INTERNET_PORT port = INTERNET_DEFAULT_HTTPS_PORT;
    std::wstring path_and_query;
};

bool CrackHttpUrl(const std::wstring& url, CrackedUrl& out) {
    if (url.empty() || HasControlChars(url)) {
        return false;
    }

    size_t scheme_sep = url.find(L"://");
    if (scheme_sep == std::wstring::npos) {
        return false;
    }
    std::wstring after_scheme = url.substr(scheme_sep + 3);
    if (after_scheme.empty() || HasUserInfoInAuthority(after_scheme)) {
        return false;
    }
    size_t auth_end = after_scheme.find_first_of(L"/?#");
    size_t backslash_pos = after_scheme.find(L'\\');
    if (backslash_pos != std::wstring::npos &&
        (auth_end == std::wstring::npos || backslash_pos < auth_end)) {
        return false;
    }

    URL_COMPONENTS uc{};
    uc.dwStructSize = sizeof(uc);
    uc.dwSchemeLength = static_cast<DWORD>(-1);
    uc.dwHostNameLength = static_cast<DWORD>(-1);
    uc.dwUserNameLength = static_cast<DWORD>(-1);
    uc.dwPasswordLength = static_cast<DWORD>(-1);
    uc.dwUrlPathLength = static_cast<DWORD>(-1);
    uc.dwExtraInfoLength = static_cast<DWORD>(-1);

    if (!WinHttpCrackUrl(url.c_str(), static_cast<DWORD>(url.size()), 0, &uc)) {
        return false;
    }
    if (uc.nScheme != INTERNET_SCHEME_HTTP && uc.nScheme != INTERNET_SCHEME_HTTPS) {
        return false;
    }
    if (uc.dwUserNameLength > 0 || uc.dwPasswordLength > 0) {
        return false;
    }
    if (!uc.lpszHostName || uc.dwHostNameLength == 0) {
        return false;
    }

    out.scheme = uc.nScheme;
    out.host.assign(uc.lpszHostName, uc.dwHostNameLength);
    if (out.host.empty() ||
        out.host.find(L'@') != std::wstring::npos ||
        out.host.find(L'\\') != std::wstring::npos) {
        return false;
    }
    out.port = uc.nPort;
    out.path_and_query.clear();
    if (uc.lpszUrlPath && uc.dwUrlPathLength > 0) {
        out.path_and_query.append(uc.lpszUrlPath, uc.dwUrlPathLength);
    } else {
        out.path_and_query = L"/";
    }
    if (uc.lpszExtraInfo && uc.dwExtraInfoLength > 0) {
        std::wstring extra(uc.lpszExtraInfo, uc.dwExtraInfoLength);
        size_t hash_pos = extra.find(L'#');
        if (hash_pos != std::wstring::npos) extra.resize(hash_pos);
        out.path_and_query.append(extra);
    }
    return true;
}

bool IsHostPortPrefix(const std::wstring& s, size_t colon_pos, size_t delim_pos) {
    // Distinguish "www.4399.com:8080/..." from schemes like "javascript:..." or "file:..."
    std::wstring before = s.substr(0, colon_pos);
    if (before.find(L'.') == std::wstring::npos || before.find(L'@') != std::wstring::npos) {
        return false;
    }
    size_t port_end = (delim_pos == std::wstring::npos) ? s.size() : delim_pos;
    if (port_end <= colon_pos + 1 || port_end - (colon_pos + 1) > 5) {
        return false;
    }
    unsigned int port_val = 0;
    for (size_t i = colon_pos + 1; i < port_end; ++i) {
        if (s[i] < L'0' || s[i] > L'9') {
            return false;
        }
        port_val = port_val * 10u + static_cast<unsigned int>(s[i] - L'0');
    }
    return port_val >= 1u && port_val <= 65535u;
}

std::wstring NormalizeUrlPath(const std::wstring& raw_path) {
    if (raw_path.empty()) {
        return L"/";
    }
    std::vector<std::wstring> segments;
    bool trailing_slash = (raw_path.back() == L'/');
    size_t i = 0;
    const size_t n = raw_path.size();
    while (i < n) {
        while (i < n && raw_path[i] == L'/') {
            ++i;
        }
        if (i >= n) {
            break;
        }
        size_t start = i;
        while (i < n && raw_path[i] != L'/') {
            ++i;
        }
        std::wstring seg = raw_path.substr(start, i - start);
        if (seg == L".") {
            if (i == n) {
                trailing_slash = true;
            }
        } else if (seg == L"..") {
            if (!segments.empty()) {
                segments.pop_back();
            }
            if (i == n) {
                trailing_slash = true;
            }
        } else {
            segments.push_back(std::move(seg));
        }
    }
    std::wstring out = L"/";
    for (size_t idx = 0; idx < segments.size(); ++idx) {
        if (idx > 0) {
            out.push_back(L'/');
        }
        out += segments[idx];
    }
    if (trailing_slash && out.size() > 1) {
        out.push_back(L'/');
    }
    return out;
}

bool IsStandardHttpPort(const CrackedUrl& u) {
    return (u.scheme == INTERNET_SCHEME_HTTP && u.port == INTERNET_DEFAULT_HTTP_PORT) ||
           (u.scheme == INTERNET_SCHEME_HTTPS && u.port == INTERNET_DEFAULT_HTTPS_PORT);
}

bool IsAllowed4399HttpUrl(const CrackedUrl& u) {
    return IsAllowed4399Host(u.host) && IsStandardHttpPort(u);
}

std::wstring NormalizeHttpUrlPath(const std::wstring& url) {
    CrackedUrl check;
    if (!CrackHttpUrl(url, check)) {
        return {};
    }
    size_t scheme_sep = url.find(L"://");
    if (scheme_sep == std::wstring::npos) {
        return {};
    }
    size_t path_start = url.find_first_of(L"/?#\\", scheme_sep + 3);
    if (path_start == std::wstring::npos) {
        return url;
    }
    if (url[path_start] == L'\\') {
        return {};
    }
    std::wstring origin = url.substr(0, path_start);
    if (url[path_start] != L'/') {
        return origin + L"/" + url.substr(path_start);
    }
    size_t suffix_pos = url.find_first_of(L"?#", path_start);
    std::wstring raw_path = (suffix_pos == std::wstring::npos)
        ? url.substr(path_start)
        : url.substr(path_start, suffix_pos - path_start);
    std::wstring suffix = (suffix_pos == std::wstring::npos)
        ? std::wstring()
        : url.substr(suffix_pos);
    return origin + NormalizeUrlPath(raw_path) + suffix;
}

std::wstring ResolveRelativeUrl(const CrackedUrl& base, const std::wstring& location) {
    std::wstring loc = TrimWide(location);
    if (loc.empty() || HasControlChars(loc)) {
        return {};
    }
    if (StartsWithCaseInsensitive(loc, L"http://") || StartsWithCaseInsensitive(loc, L"https://")) {
        CrackedUrl check;
        return CrackHttpUrl(loc, check) ? loc : std::wstring();
    }
    // Reject explicit non-HTTP(S) schemes in relative Location headers
    size_t colon_pos = loc.find(L':');
    size_t delim_pos = loc.find_first_of(L"/?#");
    if (colon_pos != std::wstring::npos && (delim_pos == std::wstring::npos || colon_pos < delim_pos)) {
        return {};
    }

    std::wstring scheme_str = (base.scheme == INTERNET_SCHEME_HTTPS) ? L"https:" : L"http:";
    if (loc.size() >= 2 && loc[0] == L'/' && loc[1] == L'/') {
        std::wstring rest = loc.substr(2);
        if (rest.empty() || HasUserInfoInAuthority(rest)) {
            return {};
        }
        if (StartsWithHostCaseInsensitive(rest, L"sbai.4399.com")) {
            return L"http:" + loc;
        }
        return scheme_str + loc;
    }
    std::wstring origin = scheme_str + L"//" + base.host;
    if ((base.scheme == INTERNET_SCHEME_HTTPS && base.port != INTERNET_DEFAULT_HTTPS_PORT) ||
        (base.scheme == INTERNET_SCHEME_HTTP && base.port != INTERNET_DEFAULT_HTTP_PORT)) {
        origin += L":" + std::to_wstring(base.port);
    }

    // Split base path and query (base.path_and_query has no fragment)
    size_t qpos = base.path_and_query.find_first_of(L"?#");
    std::wstring base_path = (qpos == std::wstring::npos)
        ? base.path_and_query
        : base.path_and_query.substr(0, qpos);
    if (base_path.empty()) {
        base_path = L"/";
    }
    std::wstring base_query;
    if (qpos != std::wstring::npos && base.path_and_query[qpos] == L'?') {
        size_t hpos = base.path_and_query.find(L'#', qpos);
        base_query = (hpos == std::wstring::npos)
            ? base.path_and_query.substr(qpos)
            : base.path_and_query.substr(qpos, hpos - qpos);
    }

    // Preserve current filename for fragment-only or query-only relative URLs
    if (loc[0] == L'#') {
        return origin + NormalizeUrlPath(base_path) + base_query + loc;
    }
    if (loc[0] == L'?') {
        return origin + NormalizeUrlPath(base_path) + loc;
    }

    size_t loc_suffix_pos = loc.find_first_of(L"?#");
    std::wstring loc_path = (loc_suffix_pos == std::wstring::npos)
        ? loc
        : loc.substr(0, loc_suffix_pos);
    std::wstring loc_suffix = (loc_suffix_pos == std::wstring::npos)
        ? std::wstring()
        : loc.substr(loc_suffix_pos);

    if (loc_path[0] == L'/') {
        return origin + NormalizeUrlPath(loc_path) + loc_suffix;
    }

    // Resolve relative to base directory and normalize dot-segments
    size_t slash = base_path.find_last_of(L'/');
    std::wstring base_dir = (slash == std::wstring::npos)
        ? L"/"
        : base_path.substr(0, slash + 1);
    return origin + NormalizeUrlPath(base_dir + loc_path) + loc_suffix;
}

std::wstring QueryWinHttpHeaderString(HINTERNET request, DWORD query_flag) {
    DWORD size = 0;
    WinHttpQueryHeaders(request, query_flag, WINHTTP_HEADER_NAME_BY_INDEX,
                        nullptr, &size, WINHTTP_NO_HEADER_INDEX);
    if (size == 0 || GetLastError() != ERROR_INSUFFICIENT_BUFFER) {
        return {};
    }
    const size_t wchar_count = (static_cast<size_t>(size) + sizeof(wchar_t) - 1) / sizeof(wchar_t);
    std::wstring buf(wchar_count + 1, L'\0');
    DWORD cb_buf = static_cast<DWORD>(wchar_count * sizeof(wchar_t));
    if (!WinHttpQueryHeaders(request, query_flag, WINHTTP_HEADER_NAME_BY_INDEX,
                             &buf[0], &cb_buf, WINHTTP_NO_HEADER_INDEX)) {
        return {};
    }
    const size_t chars_written = std::min<size_t>(
        (static_cast<size_t>(cb_buf) + sizeof(wchar_t) - 1) / sizeof(wchar_t),
        wchar_count);
    buf.resize(chars_written);
    while (!buf.empty() && buf.back() == L'\0') {
        buf.pop_back();
    }
    return buf;
}

bool ParseUint64Wide(const std::wstring& s, uint64_t& out_val) {
    std::wstring t = TrimWide(s);
    if (t.empty()) {
        return false;
    }
    uint64_t val = 0;
    for (wchar_t ch : t) {
        if (ch < L'0' || ch > L'9') {
            return false;
        }
        uint64_t digit = static_cast<uint64_t>(ch - L'0');
        if (val > (UINT64_MAX - digit) / 10ULL) {
            return false;
        }
        val = val * 10ULL + digit;
    }
    out_val = val;
    return true;
}

void TrimTruncatedHtmlSafely(std::string& html) {
    if (html.empty()) {
        return;
    }
    // If truncated mid-tag (last '<' appears after last '>'), trim before that incomplete tag
    size_t last_lt = html.rfind('<');
    size_t last_gt = html.rfind('>');
    if (last_lt != std::string::npos && (last_gt == std::string::npos || last_lt > last_gt)) {
        html.resize(last_lt);
        return;
    }
    // Otherwise trim any potentially half-cut trailing token back to the last safe delimiter
    size_t cut = html.find_last_of(" \t\r\n>;\"'");
    if (cut != std::string::npos && cut + 1 < html.size()) {
        html.resize(cut + 1);
    }
}

struct FetchedHtmlPage {
    std::string html;
    CrackedUrl final_url;
    UINT codepage = CP_UTF8;
    bool truncated = false;
};

INIT_ONCE g_http_session_init_once = INIT_ONCE_STATIC_INIT;

BOOL CALLBACK InitSharedWinHttpSessionCallback(PINIT_ONCE /*init_once*/,
                                               PVOID /*param*/,
                                               PVOID* context) {
    std::wstring user_agent =
        std::wstring(L"Mozilla/5.0 (Windows NT 10.0; Win64; x64) Clean4399Launcher/") + APP_VERSION;
    HINTERNET h = WinHttpOpen(
        user_agent.c_str(),
        WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
        WINHTTP_NO_PROXY_NAME,
        WINHTTP_NO_PROXY_BYPASS,
        0);
    if (!h) {
        h = WinHttpOpen(
            user_agent.c_str(),
            WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
            WINHTTP_NO_PROXY_NAME,
            WINHTTP_NO_PROXY_BYPASS,
            0);
    }
    if (!h) {
        return FALSE;
    }
    WinHttpSetTimeouts(h, 3000, 3000, 5000, 5000);
    // Enforce TLS 1.2+ (try TLS 1.2 | TLS 1.3 first, fall back to TLS 1.2)
    DWORD tls_protocols = WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2 | WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_3;
    if (!WinHttpSetOption(h, WINHTTP_OPTION_SECURE_PROTOCOLS,
                          &tls_protocols, sizeof(tls_protocols))) {
        tls_protocols = WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2;
        if (!WinHttpSetOption(h, WINHTTP_OPTION_SECURE_PROTOCOLS,
                              &tls_protocols, sizeof(tls_protocols))) {
            WinHttpCloseHandle(h);
            return FALSE;
        }
    }
#ifdef WINHTTP_OPTION_DECOMPRESSION
    DWORD decomp = WINHTTP_DECOMPRESSION_FLAG_ALL;
    WinHttpSetOption(h, WINHTTP_OPTION_DECOMPRESSION, &decomp, sizeof(decomp));
#endif
    if (context) {
        *context = h;
    }
    return TRUE;
}

HINTERNET GetSharedWinHttpSession() {
    PVOID ctx = nullptr;
    if (!InitOnceExecuteOnce(&g_http_session_init_once, InitSharedWinHttpSessionCallback, nullptr, &ctx)) {
        return nullptr;
    }
    return static_cast<HINTERNET>(ctx);
}

bool Fetch4399PageHtml(const std::wstring& page_url, FetchedHtmlPage& out_page) {
    out_page = FetchedHtmlPage{};
    std::wstring current_url = NormalizeGameUrl(page_url);
    if (current_url.empty()) {
        return false;
    }
    current_url = NormalizeHttpUrlPath(current_url);
    if (current_url.empty()) {
        return false;
    }

    HINTERNET shared_session = GetSharedWinHttpSession();
    if (!shared_session) {
        return false;
    }

    constexpr int kMaxRedirects = 3;
    const ULONGLONG deadline_ms = GetTickCount64() + kTotalDeadlineMs;
    auto make_visit_key = [](const CrackedUrl& u) -> std::wstring {
        return (u.scheme == INTERNET_SCHEME_HTTPS ? L"https://" : L"http://") +
               ToLowerWide(u.host) + L":" + std::to_wstring(u.port) + u.path_and_query;
    };
    std::vector<std::wstring> visited_urls;
    visited_urls.reserve(kMaxRedirects + 1);

    for (int hop = 0; hop <= kMaxRedirects; ++hop) {
        ULONGLONG now_ms = GetTickCount64();
        if (now_ms >= deadline_ms) {
            return false;
        }

        CrackedUrl cracked;
        if (!CrackHttpUrl(current_url, cracked)) {
            return false;
        }

        // Strict allowlist: only official 4399.com domain/subdomains on standard ports 80/443
        if (!IsAllowed4399HttpUrl(cracked)) {
            return false;
        }

        const std::wstring cur_visit_key = make_visit_key(cracked);
        if (std::find(visited_urls.begin(), visited_urls.end(), cur_visit_key) != visited_urls.end()) {
            return false;
        }
        visited_urls.push_back(cur_visit_key);

        auto is_transient_winhttp_error = [](DWORD err) -> bool {
            switch (err) {
                case ERROR_WINHTTP_TIMEOUT:
                case ERROR_WINHTTP_CONNECTION_ERROR:
                case ERROR_WINHTTP_CANNOT_CONNECT:
                case ERROR_WINHTTP_NAME_NOT_RESOLVED:
#ifdef ERROR_WINHTTP_RESEND_REQUEST
                case ERROR_WINHTTP_RESEND_REQUEST:
#endif
                    return true;
                default:
                    return false;
            }
        };

        constexpr int kMaxTransientRetries = 2;
        WinHttpHandle connect;
        WinHttpHandle request;
        bool response_received = false;
        int rem_ms = 5000;

        for (int attempt = 0; attempt <= kMaxTransientRetries; ++attempt) {
            ULONGLONG attempt_now_ms = GetTickCount64();
            if (attempt_now_ms >= deadline_ms) {
                return false;
            }

            request.reset();
            connect.reset(WinHttpConnect(shared_session, cracked.host.c_str(), cracked.port, 0));
            if (!connect) {
                return false;
            }

            DWORD flags = (cracked.scheme == INTERNET_SCHEME_HTTPS) ? WINHTTP_FLAG_SECURE : 0;
            if (attempt > 0) {
                flags |= WINHTTP_FLAG_REFRESH;
            }
            request.reset(WinHttpOpenRequest(
                connect.h,
                L"GET",
                cracked.path_and_query.c_str(),
                nullptr,
                WINHTTP_NO_REFERER,
                WINHTTP_DEFAULT_ACCEPT_TYPES,
                flags));
            if (!request) {
                return false;
            }

            // Bound per-request timeouts by remaining wall-clock deadline
            ULONGLONG remaining_ms = deadline_ms - attempt_now_ms;
            rem_ms = static_cast<int>(std::min<ULONGLONG>(remaining_ms, 5000ULL));
            if (rem_ms < 1) rem_ms = 1;
            int conn_ms = std::min(rem_ms, 3000);
            WinHttpSetTimeouts(request.h, conn_ms, conn_ms, rem_ms, rem_ms);

            // C-08: Strictly disable automatic redirects; abort immediately if WinHttpSetOption fails.
            DWORD redirect_policy = WINHTTP_OPTION_REDIRECT_POLICY_NEVER;
            if (!WinHttpSetOption(request.h, WINHTTP_OPTION_REDIRECT_POLICY,
                                  &redirect_policy, sizeof(redirect_policy))) {
                return false;
            }

            // On retries, disable Keep-Alive connection reuse to avoid stale/reset sockets
            if (attempt > 0) {
                DWORD disable_keep_alive = WINHTTP_DISABLE_KEEP_ALIVE;
                WinHttpSetOption(
                    request.h,
                    WINHTTP_OPTION_DISABLE_FEATURE,
                    &disable_keep_alive,
                    sizeof(disable_keep_alive));
                WinHttpAddRequestHeaders(
                    request.h,
                    L"Connection: close\r\n",
                    static_cast<DWORD>(-1L),
                    WINHTTP_ADDREQ_FLAG_ADD | WINHTTP_ADDREQ_FLAG_REPLACE);
            }

            if (WinHttpSendRequest(request.h, WINHTTP_NO_ADDITIONAL_HEADERS, 0,
                                   WINHTTP_NO_REQUEST_DATA, 0, 0, 0) &&
                WinHttpReceiveResponse(request.h, nullptr)) {
                response_received = true;
                break;
            }

            const DWORD last_err = GetLastError();
            if (attempt >= kMaxTransientRetries || !is_transient_winhttp_error(last_err)) {
                return false;
            }

            ULONGLONG after_fail_ms = GetTickCount64();
            if (after_fail_ms >= deadline_ms) {
                return false;
            }
            ULONGLONG rem_after = deadline_ms - after_fail_ms;
            if (rem_after <= 150ULL) {
                return false;
            }
            DWORD backoff_ms = static_cast<DWORD>(std::min<ULONGLONG>(
                150ULL * static_cast<ULONGLONG>(attempt + 1),
                rem_after - 100ULL));
            if (backoff_ms > 0) {
                Sleep(backoff_ms);
            }
        }

        if (!response_received) {
            return false;
        }

        if (GetTickCount64() >= deadline_ms) {
            return false;
        }

        DWORD status_code = 0;
        DWORD status_size = sizeof(status_code);
        if (!WinHttpQueryHeaders(request.h,
                                 WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                                 WINHTTP_HEADER_NAME_BY_INDEX,
                                 &status_code, &status_size, WINHTTP_NO_HEADER_INDEX)) {
            return false;
        }

        if (status_code == 301 || status_code == 302 || status_code == 303 ||
            status_code == 307 || status_code == 308) {
            if (hop == kMaxRedirects) {
                return false;
            }
            std::wstring loc_buf = QueryWinHttpHeaderString(request.h, WINHTTP_QUERY_LOCATION);
            if (loc_buf.empty()) {
                return false;
            }
            std::wstring next_url = ResolveRelativeUrl(cracked, loc_buf);
            if (next_url.empty()) {
                return false;
            }
            next_url = NormalizeHttpUrlPath(next_url);
            if (next_url.empty()) {
                return false;
            }
            CrackedUrl next_cracked;
            if (!CrackHttpUrl(next_url, next_cracked) ||
                !IsAllowed4399HttpUrl(next_cracked)) {
                return false;
            }
            // Block HTTPS-to-HTTP redirect downgrades
            if (cracked.scheme == INTERNET_SCHEME_HTTPS &&
                next_cracked.scheme == INTERNET_SCHEME_HTTP) {
                return false;
            }
            // Reject self-loop or multi-hop redirect cycles
            const std::wstring next_visit_key = make_visit_key(next_cracked);
            if (std::find(visited_urls.begin(), visited_urls.end(), next_visit_key) != visited_urls.end()) {
                return false;
            }
            current_url = next_url;
            continue;
        }

        if (status_code != 200) {
            return false;
        }

        // Validate Content-Type header (reject binary payloads such as SWF, octet-stream, images)
        std::wstring content_type = QueryWinHttpHeaderString(request.h, WINHTTP_QUERY_CONTENT_TYPE);
        if (!IsAllowedHtmlContentType(content_type)) {
            return false;
        }

        // Pre-allocate response buffer from Content-Length (capped at 2 MiB)
        uint64_t declared_length = 0;
        bool has_content_length = false;
        std::wstring cl_str = QueryWinHttpHeaderString(request.h, WINHTTP_QUERY_CONTENT_LENGTH);
        if (!cl_str.empty() && ParseUint64Wide(cl_str, declared_length)) {
            has_content_length = true;
            if (declared_length > 0) {
                out_page.html.reserve(static_cast<size_t>(
                    std::min<uint64_t>(declared_length, static_cast<uint64_t>(kMaxBodyBytes))));
            }
        }

        out_page.html.clear();
        bool truncated = false;
        int last_applied_recv_ms = rem_ms;
        for (;;) {
            ULONGLONG loop_now_ms = GetTickCount64();
            if (loop_now_ms >= deadline_ms) {
                out_page.html.clear();
                return false;
            }
            ULONGLONG loop_rem_ms = deadline_ms - loop_now_ms;
            if (loop_rem_ms < 5000ULL) {
                int recv_ms = static_cast<int>(loop_rem_ms);
                if (recv_ms < 1) recv_ms = 1;
                if (recv_ms != last_applied_recv_ms &&
                    (last_applied_recv_ms - recv_ms >= 200 || recv_ms <= 250)) {
                    int loop_conn_ms = std::min(recv_ms, 3000);
                    WinHttpSetTimeouts(request.h, loop_conn_ms, loop_conn_ms, recv_ms, recv_ms);
                    last_applied_recv_ms = recv_ms;
                }
            }

            DWORD avail = 0;
            if (!WinHttpQueryDataAvailable(request.h, &avail)) {
                out_page.html.clear();
                return false;
            }
            if (avail == 0) {
                break;
            }
            size_t remaining_cap = kMaxBodyBytes - out_page.html.size();
            if (remaining_cap == 0) {
                truncated = true;
                break;
            }
            size_t to_read = std::min<size_t>(static_cast<size_t>(avail), remaining_cap);
            bool avail_exceeded_cap = (static_cast<size_t>(avail) > remaining_cap);

            size_t old_size = out_page.html.size();
            out_page.html.resize(old_size + to_read);
            DWORD bytes_read = 0;
            if (!WinHttpReadData(request.h, &out_page.html[old_size], static_cast<DWORD>(to_read), &bytes_read)) {
                out_page.html.clear();
                return false;
            }
            out_page.html.resize(old_size + bytes_read);
            if (bytes_read == 0) {
                break;
            }
            if (out_page.html.size() >= kMaxBodyBytes) {
                if (avail_exceeded_cap || (has_content_length && declared_length > kMaxBodyBytes)) {
                    truncated = true;
                } else {
                    DWORD more_avail = 0;
                    if (WinHttpQueryDataAvailable(request.h, &more_avail) && more_avail > 0) {
                        truncated = true;
                    }
                }
                break;
            }
        }

        if (truncated) {
            TrimTruncatedHtmlSafely(out_page.html);
            out_page.truncated = true;
        }
        if (out_page.html.empty()) {
            return false;
        }

        out_page.final_url = cracked;
        out_page.codepage = DetectHtmlCodePage(content_type, out_page.html);
        return true;
    }

    return false;
}

bool FileExistsRegular(const std::wstring& path) {
    if (path.empty()) {
        return false;
    }
    DWORD attrs = GetFileAttributesW(path.c_str());
    return attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_DIRECTORY) == 0;
}

struct ScopedRegKey {
    HKEY h = nullptr;
    ScopedRegKey() = default;
    explicit ScopedRegKey(HKEY key) : h(key) {}
    ~ScopedRegKey() {
        if (h) {
            RegCloseKey(h);
        }
    }
    ScopedRegKey(const ScopedRegKey&) = delete;
    ScopedRegKey& operator=(const ScopedRegKey&) = delete;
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

std::wstring QueryRegistryAppPath(HKEY root, const wchar_t* subkey, REGSAM wow64_flag) {
    ScopedRegKey key;
    if (RegOpenKeyExW(root, subkey, 0, KEY_READ | wow64_flag, &key.h) != ERROR_SUCCESS) {
        return {};
    }
    DWORD type = 0;
    DWORD cbData = 0;
    std::wstring result;
    if (RegQueryValueExW(key.h, nullptr, nullptr, &type, nullptr, &cbData) == ERROR_SUCCESS &&
        (type == REG_SZ || type == REG_EXPAND_SZ) &&
        cbData >= sizeof(wchar_t) && cbData <= 65536) {
        const size_t wchar_count = (static_cast<size_t>(cbData) + sizeof(wchar_t) - 1) / sizeof(wchar_t);
        std::wstring buf(wchar_count + 1, L'\0');
        DWORD buf_bytes = static_cast<DWORD>(wchar_count * sizeof(wchar_t));
        if (RegQueryValueExW(key.h, nullptr, nullptr, &type,
                             reinterpret_cast<LPBYTE>(&buf[0]), &buf_bytes) == ERROR_SUCCESS &&
            (type == REG_SZ || type == REG_EXPAND_SZ)) {
            const size_t written_wchars = std::min<size_t>(
                (static_cast<size_t>(buf_bytes) + sizeof(wchar_t) - 1) / sizeof(wchar_t),
                wchar_count);
            buf.resize(written_wchars + 1);
            buf[written_wchars] = L'\0';
            const size_t nul_pos = buf.find(L'\0');
            if (nul_pos != std::wstring::npos) {
                buf.resize(nul_pos);
            }
            if (type == REG_EXPAND_SZ) {
                DWORD expanded_len = ExpandEnvironmentStringsW(buf.c_str(), nullptr, 0);
                if (expanded_len == 0 || expanded_len > 32768) {
                    return {};
                }
                std::wstring expanded(expanded_len, L'\0');
                DWORD written = ExpandEnvironmentStringsW(buf.c_str(), &expanded[0], expanded_len);
                if (written == 0 || written > expanded_len) {
                    return {};
                }
                expanded.resize(written);
                const size_t expanded_nul_pos = expanded.find(L'\0');
                if (expanded_nul_pos != std::wstring::npos) {
                    expanded.resize(expanded_nul_pos);
                }
                buf = expanded;
            }
            result = TrimWide(buf);
            if (result.size() >= 2 && result.front() == L'"' && result.back() == L'"') {
                result = TrimWide(result.substr(1, result.size() - 2));
            }
            if (result.empty() || !IsLocalDriveAbsolutePath(result)) {
                return {};
            }
        }
    }
    return result;
}

std::wstring GetEnvVarWide(const wchar_t* name) {
    DWORD len = GetEnvironmentVariableW(name, nullptr, 0);
    if (len == 0) {
        return {};
    }
    std::wstring out(len, L'\0');
    DWORD written = GetEnvironmentVariableW(name, &out[0], len);
    if (written == 0 || written >= len) {
        return {};
    }
    out.resize(written);
    return out;
}

std::wstring FindBrowserExecutable() {
    const wchar_t* reg_keys[] = {
        L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\App Paths\\msedge.exe",
        L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\App Paths\\chrome.exe"
    };
    const HKEY roots[] = { HKEY_LOCAL_MACHINE, HKEY_CURRENT_USER };
    const REGSAM flags[] = { KEY_WOW64_64KEY, KEY_WOW64_32KEY };

    for (const wchar_t* key : reg_keys) {
        for (HKEY root : roots) {
            for (REGSAM flag : flags) {
                std::wstring candidate = QueryRegistryAppPath(root, key, flag);
                if (FileExistsRegular(candidate) && IsAllowedBrowserExecutablePath(candidate)) {
                    return candidate;
                }
            }
        }
    }

    const std::wstring pf86 = GetEnvVarWide(L"ProgramFiles(x86)");
    const std::wstring pf64 = GetEnvVarWide(L"ProgramW6432");
    const std::wstring pf = GetEnvVarWide(L"ProgramFiles");
    const std::wstring local_app = GetEnvVarWide(L"LOCALAPPDATA");

    std::vector<std::wstring> candidates;
    candidates.reserve(8);
    auto add_candidate = [&candidates](const std::wstring& base, const wchar_t* rel) {
        if (base.empty()) {
            return;
        }
        std::wstring full = base + rel;
        if (std::find(candidates.begin(), candidates.end(), full) == candidates.end()) {
            candidates.push_back(std::move(full));
        }
    };

    add_candidate(pf86, L"\\Microsoft\\Edge\\Application\\msedge.exe");
    add_candidate(pf64, L"\\Microsoft\\Edge\\Application\\msedge.exe");
    add_candidate(pf, L"\\Microsoft\\Edge\\Application\\msedge.exe");
    add_candidate(local_app, L"\\Microsoft\\Edge\\Application\\msedge.exe");
    add_candidate(pf64, L"\\Google\\Chrome\\Application\\chrome.exe");
    add_candidate(pf, L"\\Google\\Chrome\\Application\\chrome.exe");
    add_candidate(pf86, L"\\Google\\Chrome\\Application\\chrome.exe");
    add_candidate(local_app, L"\\Google\\Chrome\\Application\\chrome.exe");

    for (const auto& path : candidates) {
        if (FileExistsRegular(path)) {
            return path;
        }
    }

    return {};
}

std::string UnescapeJsonSlashes(const std::string& s) {
    if (s.find("\\/") == std::string::npos) {
        return s;
    }
    std::string out;
    out.reserve(s.size());
    for (size_t i = 0; i < s.size(); ++i) {
        if (s[i] == '\\' && i + 1 < s.size() && s[i + 1] == '/') {
            out.push_back('/');
            ++i;
        } else {
            out.push_back(s[i]);
        }
    }
    return out;
}

// Linear-time bounded-window extractor for upload_swf/ URL tokens (no std::regex)
void ExtractUploadSwfTokens(const std::string& html, std::vector<std::string>& out_tokens) {
    auto is_common_delim = [](unsigned char c) {
        return c <= 0x20 || c == '"' || c == '\'' || c == '`' || c == '<' || c == '>' ||
               c == '(' || c == ')' || c == ';' || c == ',' || c == ']' || c == '}';
    };
    size_t scan_pos = 0;
    while (scan_pos < html.size()) {
        size_t hit = FindCaseInsensitiveAscii(html, "upload_swf", scan_pos);
        if (hit == std::string::npos) {
            break;
        }
        size_t match_end = hit + 10;
        if (match_end < html.size() && html[match_end] == '/') {
            match_end += 1;
        } else if (match_end + 1 < html.size() && html[match_end] == '\\' && html[match_end + 1] == '/') {
            match_end += 2;
        } else {
            scan_pos = hit + 10;
            continue;
        }

        const size_t min_left = (hit > kParseWindowBytes) ? (hit - kParseWindowBytes) : 0;
        size_t left = hit;
        while (left > min_left) {
            unsigned char c = static_cast<unsigned char>(html[left - 1]);
            if (is_common_delim(c) || c == '=') {
                break;
            }
            --left;
        }
        const size_t max_right = std::min<size_t>(html.size(), match_end + kParseWindowBytes);
        size_t right = match_end;
        bool seen_query = false;
        while (right < max_right) {
            unsigned char c = static_cast<unsigned char>(html[right]);
            if (is_common_delim(c) || (!seen_query && c == '=')) {
                break;
            }
            if (c == '?') {
                seen_query = true;
            }
            ++right;
        }
        size_t tok_end = right;
        while (tok_end > left) {
            unsigned char tail = static_cast<unsigned char>(html[tok_end - 1]);
            if (tail == '\\' || tail == ',' || tail == ']' || tail == '}') {
                --tok_end;
            } else {
                break;
            }
        }
        if (tok_end > left) {
            out_tokens.push_back(UnescapeJsonSlashes(html.substr(left, tok_end - left)));
        }
        scan_pos = (right > match_end) ? right : match_end;
    }
}

// Linear-time bounded-window extractor for JS string assignments: varName = '...' or "..."
void ExtractJsStringAssignments(const std::string& html,
                                const char* var_name,
                                std::vector<std::string>& out_values) {
    const size_t vlen = std::strlen(var_name);
    if (vlen == 0) {
        return;
    }
    size_t scan_pos = 0;
    while (scan_pos < html.size()) {
        size_t hit = FindCaseInsensitiveAscii(html, var_name, scan_pos);
        if (hit == std::string::npos) {
            break;
        }
        size_t end = hit + vlen;
        bool left_ok = (hit == 0) || !IsAsciiIdentChar(html[hit - 1]);
        bool right_ok = (end == html.size()) || !IsAsciiIdentChar(html[end]);
        if (left_ok && right_ok) {
            const size_t win_end = std::min<size_t>(html.size(), end + kParseWindowBytes);
            size_t i = end;
            while (i < win_end && IsAsciiSpace(html[i])) ++i;
            if (i < win_end && html[i] == '=') {
                ++i;
                while (i < win_end && IsAsciiSpace(html[i])) ++i;
                if (i < win_end && html[i] == '\\' && i + 1 < win_end &&
                    (html[i + 1] == '\'' || html[i + 1] == '"')) {
                    ++i;
                }
                if (i < win_end && (html[i] == '\'' || html[i] == '"')) {
                    char quote = html[i++];
                    size_t val_start = i;
                    bool valid = true;
                    while (i < win_end && html[i] != quote) {
                        unsigned char c = static_cast<unsigned char>(html[i]);
                        if (c <= 0x20 || c == '<' || c == '>') {
                            valid = false;
                            break;
                        }
                        ++i;
                    }
                    if (valid && i < win_end && html[i] == quote && i > val_start) {
                        size_t val_end = i;
                        while (val_end > val_start && html[val_end - 1] == '\\') {
                            --val_end;
                        }
                        if (val_end > val_start) {
                            out_values.push_back(UnescapeJsonSlashes(html.substr(val_start, val_end - val_start)));
                        }
                    }
                }
            }
        }
        scan_pos = end;
    }
}

constexpr int kMinGameDim = 200;
constexpr int kMaxGameWidth = 3840;
constexpr int kMaxGameHeight = 2160;

bool ParseHtmlDimSlice(const std::string& s,
                       size_t start,
                       size_t end,
                       int max_val,
                       int& out_val,
                       bool allow_important = false) {
    size_t i = start;
    while (i < end && IsAsciiSpace(s[i])) {
        ++i;
    }
    const size_t num_start = i;
    int val = 0;
    while (i < end && s[i] >= '0' && s[i] <= '9' && (i - num_start) <= 4) {
        val = val * 10 + (s[i] - '0');
        ++i;
    }
    const size_t digits = i - num_start;
    const bool next_is_digit = (i < end && s[i] >= '0' && s[i] <= '9');
    if (digits < 3 || digits > 4 || next_is_digit || val < kMinGameDim || val > max_val) {
        return false;
    }
    if (i < end && s[i] == '.') {
        ++i;
        while (i < end && s[i] >= '0' && s[i] <= '9') {
            ++i;
        }
    }
    while (i < end && IsAsciiSpace(s[i])) {
        ++i;
    }
    if (i + 1 < end &&
        AsciiLowerChar(s[i]) == 'p' &&
        AsciiLowerChar(s[i + 1]) == 'x' &&
        (i + 2 >= end || !IsAsciiIdentChar(s[i + 2]))) {
        i += 2;
        while (i < end && IsAsciiSpace(s[i])) {
            ++i;
        }
    }
    if (allow_important && i < end && s[i] == '!') {
        ++i;
        while (i < end && IsAsciiSpace(s[i])) {
            ++i;
        }
        if (i + 9 <= end && StartsWithAsciiCIAt(s, i, "important") &&
            (i + 9 == end || !IsAsciiIdentChar(s[i + 9]))) {
            i += 9;
            while (i < end && IsAsciiSpace(s[i])) {
                ++i;
            }
        } else {
            return false;
        }
    }
    if (i != end) {
        return false;
    }
    out_val = val;
    return true;
}

// Linear-time bounded-window extractor for numeric width/height values (kMinGameDim..max_val)
bool FindDimensionByKeys(const std::string& html,
                         const char* const* keys,
                         size_t key_count,
                         bool allow_colon,
                         int max_val,
                         int& out_val) {
    constexpr size_t kDimWindowBytes = 64;
    for (size_t k = 0; k < key_count; ++k) {
        const char* key = keys[k];
        const size_t klen = std::strlen(key);
        size_t scan_pos = 0;
        while (scan_pos < html.size()) {
            size_t hit = FindCaseInsensitiveAscii(html, key, scan_pos);
            if (hit == std::string::npos) {
                break;
            }
            size_t end = hit + klen;
            bool left_ok = (hit == 0) || (!IsAsciiIdentChar(html[hit - 1]) && html[hit - 1] != '-');
            bool right_ok = (end == html.size()) || !IsAsciiIdentChar(html[end]);
            if (left_ok && right_ok) {
                const bool quoted_key = allow_colon && hit > 0 && end < html.size() &&
                                        (html[hit - 1] == '"' || html[hit - 1] == '\'') &&
                                        html[end] == html[hit - 1];
                size_t i = quoted_key ? (end + 1) : end;
                const size_t win_end = std::min<size_t>(html.size(), i + kDimWindowBytes);
                while (i < win_end && IsAsciiSpace(html[i])) ++i;
                if (i < win_end && (quoted_key ? (html[i] == ':')
                                               : (html[i] == '=' || (allow_colon && html[i] == ':')))) {
                    ++i;
                    while (i < win_end && IsAsciiSpace(html[i])) ++i;
                    if (i < win_end && (html[i] == '\'' || html[i] == '"')) {
                        const char quote = html[i++];
                        const size_t val_start = i;
                        while (i < win_end && html[i] != quote) {
                            ++i;
                        }
                        if (i < win_end && html[i] == quote) {
                            int val = 0;
                            if (ParseHtmlDimSlice(html, val_start, i, max_val, val)) {
                                out_val = val;
                                return true;
                            }
                        }
                    } else {
                        size_t num_start = i;
                        int val = 0;
                        while (i < win_end && html[i] >= '0' && html[i] <= '9' && (i - num_start) <= 4) {
                            val = val * 10 + (html[i] - '0');
                            ++i;
                        }
                        size_t digits = i - num_start;
                        bool next_is_digit = (i < html.size() && html[i] >= '0' && html[i] <= '9');
                        size_t after_num = i;
                        bool suffix_ok = true;
                        if (!next_is_digit) {
                            if (after_num < win_end && html[after_num] == '.') {
                                ++after_num;
                                while (after_num < win_end && html[after_num] >= '0' && html[after_num] <= '9') {
                                    ++after_num;
                                }
                            }
                            if (after_num + 1 < win_end &&
                                AsciiLowerChar(html[after_num]) == 'p' &&
                                AsciiLowerChar(html[after_num + 1]) == 'x' &&
                                (after_num + 2 >= html.size() || !IsAsciiIdentChar(html[after_num + 2]))) {
                                after_num += 2;
                            }
                            if (after_num < html.size() &&
                                (html[after_num] == '%' || IsAsciiIdentChar(html[after_num]))) {
                                suffix_ok = false;
                            } else {
                                size_t after_ws = after_num;
                                while (after_ws < win_end && IsAsciiSpace(html[after_ws])) ++after_ws;
                                if (after_ws < html.size() && html[after_ws] == '%') {
                                    suffix_ok = false;
                                }
                            }
                        }
                        if (digits >= 3 && digits <= 4 && !next_is_digit && suffix_ok &&
                            val >= kMinGameDim && val <= max_val) {
                            out_val = val;
                            return true;
                        }
                    }
                }
            }
            scan_pos = end;
        }
    }
    return false;
}

// Single-pass '<'-jumping attribute-aware extractor for <iframe, <embed, <object width/height.
bool FindHtmlTagDimension(const std::string& html,
                          int max_width,
                          int max_height,
                          int& out_width,
                          int& out_height) {
    if (out_width > 0 && out_height > 0) {
        return true;
    }
    const size_t n = html.size();
    const int preset_w = (out_width > 0) ? out_width : 0;
    const int preset_h = (out_height > 0) ? out_height : 0;
    const bool need_both_initially = (preset_w == 0 && preset_h == 0);
    int fallback_w = 0;
    int fallback_h = 0;
    size_t no_gt_until = 0;
    size_t tag_scan_budget = std::max<size_t>(2 * n, 4 * kMaxTagBytes);
    size_t scan_pos = 0;
    while (scan_pos < n && (out_width <= 0 || out_height <= 0)) {
        const size_t hit = html.find('<', scan_pos);
        if (hit == std::string::npos) {
            break;
        }

        // Skip <script ...>...</script> and <style ...>...</style> blocks cleanly
        // so JS template fake tags or CSS snippets cannot interfere.
        const bool is_script = StartsWithAsciiCIAt(html, hit, "<script") &&
            (hit + 7 < n) &&
            (IsAsciiSpace(html[hit + 7]) || html[hit + 7] == '>' || html[hit + 7] == '/');
        const bool is_style = !is_script && StartsWithAsciiCIAt(html, hit, "<style") &&
            (hit + 6 < n) &&
            (IsAsciiSpace(html[hit + 6]) || html[hit + 6] == '>' || html[hit + 6] == '/');
        if (is_script || is_style) {
            const char* close_tag = is_script ? "</script" : "</style";
            const size_t close_len = is_script ? 8 : 7;
            const size_t open_after = hit + (is_script ? 7 : 6);
            const size_t tag_limit = std::min<size_t>(n, hit + kMaxTagBytes);
            AttrScanState end_state = AttrScanState::kName;
            size_t tag_end = std::string::npos;
            if (no_gt_until < n && tag_scan_budget > 0 && tag_limit > no_gt_until) {
                tag_end = FindHtmlOpenTagCloseGt(
                    html, hit, open_after, kMaxTagBytes, nullptr, &end_state);
                const size_t scanned = (tag_end != std::string::npos)
                    ? ((tag_end >= open_after) ? (tag_end - open_after + 1) : 1)
                    : ((tag_limit > open_after) ? (tag_limit - open_after) : 1);
                tag_scan_budget = (scanned >= tag_scan_budget) ? 0 : (tag_scan_budget - scanned);
                if (tag_end == std::string::npos) {
                    const size_t next_gt = html.find('>', std::max(open_after, no_gt_until));
                    no_gt_until = (next_gt == std::string::npos) ? n : next_gt;
                }
            }
            if (tag_end == std::string::npos) {
                scan_pos = open_after;
                continue;
            }
            const bool self_closing = (tag_end > open_after &&
                                       html[tag_end - 1] == '/' &&
                                       end_state != AttrScanState::kUnquotedVal);
            if (self_closing) {
                scan_pos = tag_end + 1;
                continue;
            }
            size_t search_from = tag_end + 1;
            size_t close_pos = std::string::npos;
            while (search_from < n) {
                const size_t cand = FindCaseInsensitiveAscii(html, close_tag, search_from);
                if (cand == std::string::npos) {
                    break;
                }
                const size_t after_close = cand + close_len;
                if (after_close >= n ||
                    IsAsciiSpace(html[after_close]) ||
                    html[after_close] == '>' ||
                    html[after_close] == '/') {
                    const size_t gt = html.find('>', after_close);
                    close_pos = (gt != std::string::npos) ? (gt + 1) : n;
                    break;
                }
                search_from = after_close;
            }
            if (close_pos == std::string::npos) {
                break;
            }
            scan_pos = close_pos;
            continue;
        }

        size_t after_tag = 0;
        if (StartsWithAsciiCIAt(html, hit, "<iframe")) {
            after_tag = hit + 7;
        } else if (StartsWithAsciiCIAt(html, hit, "<embed")) {
            after_tag = hit + 6;
        } else if (StartsWithAsciiCIAt(html, hit, "<object")) {
            after_tag = hit + 7;
        } else {
            scan_pos = hit + 1;
            continue;
        }

        if (after_tag >= n ||
            !(IsAsciiSpace(html[after_tag]) || html[after_tag] == '>' || html[after_tag] == '/')) {
            scan_pos = after_tag;
            continue;
        }

        const size_t limit = std::min<size_t>(n, hit + kMaxTagBytes);
        size_t pos = after_tag;
        bool unclosed_quote = false;
        int tag_w = 0;
        int tag_h = 0;
        while (pos < limit && (tag_w <= 0 || tag_h <= 0)) {
            while (pos < limit && (IsAsciiSpace(html[pos]) || html[pos] == '/')) {
                ++pos;
            }
            if (pos >= limit || html[pos] == '>' || html[pos] == '<') {
                break;
            }

            const size_t name_start = pos;
            while (pos < limit && !IsAsciiSpace(html[pos]) &&
                   html[pos] != '=' && html[pos] != '>' && html[pos] != '/' &&
                   html[pos] != '<' && html[pos] != '"' && html[pos] != '\'') {
                ++pos;
            }
            const size_t name_end = pos;
            if (name_end == name_start) {
                if (html[pos] == '"' || html[pos] == '\'') {
                    const char q = html[pos++];
                    while (pos < limit && html[pos] != q) {
                        ++pos;
                    }
                    if (pos < limit && html[pos] == q) {
                        ++pos;
                    } else {
                        unclosed_quote = true;
                        break;
                    }
                } else {
                    ++pos;
                }
                continue;
            }

            while (pos < limit && IsAsciiSpace(html[pos])) {
                ++pos;
            }
            if (pos >= limit || html[pos] != '=') {
                continue;
            }
            ++pos; // consume '='
            while (pos < limit && IsAsciiSpace(html[pos])) {
                ++pos;
            }

            size_t val_start = pos;
            size_t val_end = pos;
            if (pos < limit && (html[pos] == '"' || html[pos] == '\'')) {
                const char q = html[pos++];
                val_start = pos;
                while (pos < limit && html[pos] != q) {
                    ++pos;
                }
                val_end = pos;
                if (pos < limit && html[pos] == q) {
                    ++pos;
                } else {
                    unclosed_quote = true;
                    break;
                }
            } else {
                val_start = pos;
                while (pos < limit && !IsAsciiSpace(html[pos]) &&
                       html[pos] != '>' && html[pos] != '<') {
                    if (html[pos] == '/' && pos + 1 < limit && html[pos + 1] == '>') {
                        break;
                    }
                    ++pos;
                }
                val_end = pos;
            }

            auto attr_name_equals = [&](const char* lit) -> bool {
                const size_t len = std::strlen(lit);
                if (name_end - name_start != len) {
                    return false;
                }
                for (size_t k = 0; k < len; ++k) {
                    if (AsciiLowerChar(html[name_start + k]) != lit[k]) {
                        return false;
                    }
                }
                return true;
            };

            if (val_end <= val_start) {
                continue;
            }
            if (tag_w <= 0 && attr_name_equals("width")) {
                ParseHtmlDimSlice(html, val_start, val_end, max_width, tag_w);
            } else if (tag_h <= 0 && attr_name_equals("height")) {
                ParseHtmlDimSlice(html, val_start, val_end, max_height, tag_h);
            } else if (attr_name_equals("style")) {
                size_t s = val_start;
                while (s < val_end && (tag_w <= 0 || tag_h <= 0)) {
                    while (s < val_end && (IsAsciiSpace(html[s]) || html[s] == ';')) {
                        ++s;
                    }
                    size_t decl_end = s;
                    while (decl_end < val_end && html[decl_end] != ';') {
                        ++decl_end;
                    }
                    size_t colon = s;
                    while (colon < decl_end && html[colon] != ':') {
                        ++colon;
                    }
                    if (colon < decl_end) {
                        size_t p_end = colon;
                        while (p_end > s && IsAsciiSpace(html[p_end - 1])) {
                            --p_end;
                        }
                        auto prop_equals = [&](const char* lit) -> bool {
                            const size_t len = std::strlen(lit);
                            if (p_end - s != len) {
                                return false;
                            }
                            for (size_t k = 0; k < len; ++k) {
                                if (AsciiLowerChar(html[s + k]) != lit[k]) {
                                    return false;
                                }
                            }
                            return true;
                        };
                        if (tag_w <= 0 && prop_equals("width")) {
                            ParseHtmlDimSlice(html, colon + 1, decl_end, max_width, tag_w, true);
                        } else if (tag_h <= 0 && prop_equals("height")) {
                            ParseHtmlDimSlice(html, colon + 1, decl_end, max_height, tag_h, true);
                        }
                    }
                    s = (decl_end < val_end) ? (decl_end + 1) : val_end;
                }
            }
        }

        if (need_both_initially) {
            if (tag_w > 0 && tag_h > 0) {
                out_width = tag_w;
                out_height = tag_h;
                return true;
            }
            if (fallback_w <= 0 && tag_w > 0) {
                fallback_w = tag_w;
            }
            if (fallback_h <= 0 && tag_h > 0) {
                fallback_h = tag_h;
            }
        } else if (preset_w > 0) {
            if (tag_h > 0) {
                if (tag_w == preset_w) {
                    out_height = tag_h;
                    return true;
                }
                if (fallback_h <= 0) {
                    fallback_h = tag_h;
                }
            }
        } else if (preset_h > 0) {
            if (tag_w > 0) {
                if (tag_h == preset_h) {
                    out_width = tag_w;
                    return true;
                }
                if (fallback_w <= 0) {
                    fallback_w = tag_w;
                }
            }
        }
        if (!unclosed_quote && pos < limit && html[pos] != '>' && html[pos] != '<') {
            // Fast-forward past remaining attributes of the current tag (quote-aware)
            // when single-axis pre-set early-exits the attribute loop.
            char q = '\0';
            AttrScanState attr_state = AttrScanState::kName;
            while (pos < limit) {
                const char c = html[pos];
                if (q == '\0' && (c == '>' || c == '<')) {
                    break;
                }
                StepAttrScanState(c, pos, attr_state, q, nullptr);
                ++pos;
            }
            if (q != '\0') {
                unclosed_quote = true;
            }
        }
        if (unclosed_quote) {
            scan_pos = after_tag;
        } else if (pos < limit && html[pos] == '>') {
            scan_pos = pos + 1;
        } else if (pos < limit && html[pos] == '<') {
            scan_pos = pos;
        } else {
            scan_pos = (pos > after_tag) ? pos : after_tag;
        }
    }
    if (out_width <= 0 && fallback_w > 0) {
        out_width = fallback_w;
    }
    if (out_height <= 0 && fallback_h > 0) {
        out_height = fallback_h;
    }
    return out_width > 0 || out_height > 0;
}

} // namespace

std::wstring NormalizeGameUrl(const std::wstring& raw_url) {
    std::wstring s = TrimWide(raw_url);
    if (s.empty() || HasControlChars(s)) {
        return {};
    }

    // Strictly allow ONLY http:// and https:// schemes (reject file://, javascript:, about:, data:, etc.)
    if (StartsWithCaseInsensitive(s, L"https://") ||
        StartsWithCaseInsensitive(s, L"http://")) {
        size_t sep = s.find(L"://");
        std::wstring rest = s.substr(sep + 3);
        if (rest.empty() || HasUserInfoInAuthority(rest)) {
            return {};
        }
        CrackedUrl check;
        return CrackHttpUrl(s, check) ? s : std::wstring();
    }

    // Protocol-relative URL (e.g. //sda.4399.com/... or //sbai.4399.com/...)
    if (s.size() >= 2 && s[0] == L'/' && s[1] == L'/') {
        std::wstring rest = s.substr(2);
        if (rest.empty() || HasUserInfoInAuthority(rest)) {
            return {};
        }
        std::wstring candidate = StartsWithHostCaseInsensitive(rest, L"sbai.4399.com")
            ? (L"http:" + s)
            : (L"https:" + s);
        CrackedUrl check;
        return CrackHttpUrl(candidate, check) ? candidate : std::wstring();
    }

    // Root-relative path on 4399
    if (s[0] == L'/') {
        std::wstring candidate = StartsWithCaseInsensitive(s, L"/upload_swf/")
            ? (L"https://sda.4399.com/4399swf" + s)
            : (L"https://www.4399.com" + s);
        CrackedUrl check;
        return CrackHttpUrl(candidate, check) ? candidate : std::wstring();
    }

    // Reject any explicit non-HTTP(S) scheme before prepending a scheme
    size_t colon_pos = s.find(L':');
    size_t delim_pos = s.find_first_of(L"/?#");
    if (colon_pos != std::wstring::npos && (delim_pos == std::wstring::npos || colon_pos < delim_pos)) {
        if (!IsHostPortPrefix(s, colon_pos, delim_pos)) {
            return {};
        }
    }

    if (HasUserInfoInAuthority(s)) {
        return {};
    }

    // Reject scheme-less relative paths (e.g. "foo/bar", "swf/game") whose host segment lacks '.'
    const size_t host_end = (colon_pos != std::wstring::npos &&
                             (delim_pos == std::wstring::npos || colon_pos < delim_pos))
        ? colon_pos
        : ((delim_pos == std::wstring::npos) ? s.size() : delim_pos);
    const std::wstring host_part = s.substr(0, host_end);
    if (host_part.empty() ||
        host_part.find(L'.') == std::wstring::npos ||
        host_part.front() == L'.' ||
        host_part.back() == L'.') {
        return {};
    }

    // Scheme-less host/path (e.g. sbai.4399.com/... or www.4399.com/flash/...)
    std::wstring candidate = StartsWithHostCaseInsensitive(s, L"sbai.4399.com")
        ? (L"http://" + s)
        : (L"https://" + s);
    CrackedUrl check;
    return CrackHttpUrl(candidate, check) ? candidate : std::wstring();
}

namespace {

// Playable URL priority for IE WebBrowser hosting:
//   2 = .htm/.html wrapper page (preferred so IE exposes IHTMLDocument2 for crop/zoom)
//   1 = other dynamic HTML wrapper (.php/.asp/.aspx)
//   0 = bare .swf (fallback only; IE DocObject hosting bare .swf lacks IHTMLDocument2)
//  -1 = not a playable game file URL
int GetPlayableUrlPriority(const std::wstring& u) {
    std::wstring low = ToLowerWide(TrimWide(u));
    if (low.empty()) return -1;
    size_t cut = low.find_first_of(L"?#");
    std::wstring path = (cut == std::wstring::npos) ? low : low.substr(0, cut);
    if (path.empty() || path.back() == L'/') return -1;
    auto ends_with = [&](const wchar_t* ext) {
        std::wstring e(ext);
        return path.size() >= e.size() &&
               path.compare(path.size() - e.size(), e.size(), e) == 0;
    };
    if (ends_with(L".htm") || ends_with(L".html")) return 2;
    if (ends_with(L".php") || ends_with(L".asp") || ends_with(L".aspx")) return 1;
    if (ends_with(L".swf")) return 0;
    return -1;
}

bool LooksLikePlayableFileUrl(const std::wstring& u) {
    return GetPlayableUrlPriority(u) >= 0;
}

std::string ExtractUploadSwfPrefixHint(const std::wstring& raw) {
    std::string u = WideToUtf8Local(TrimWide(raw));
    std::string low = u;
    std::transform(low.begin(), low.end(), low.begin(), AsciiLowerChar);
    size_t pos = low.find("upload_swf/");
    if (pos == std::string::npos) return {};
    std::string sub = low.substr(pos);
    while (!sub.empty() && sub.back() == '/') sub.pop_back();
    return sub;
}

bool MatchesPrefixHintBoundary(const std::wstring& candidate_url, const std::string& prefix_hint) {
    if (prefix_hint.empty()) return false;
    std::string low_f = WideToUtf8Local(candidate_url);
    std::transform(low_f.begin(), low_f.end(), low_f.begin(), AsciiLowerChar);
    size_t pos = low_f.find(prefix_hint);
    while (pos != std::string::npos) {
        const size_t end_pos = pos + prefix_hint.size();
        const bool left_ok = (pos == 0 || low_f[pos - 1] == '/');
        const bool right_ok = (end_pos == low_f.size() ||
                               low_f[end_pos] == '/' ||
                               low_f[end_pos] == '.' ||
                               low_f[end_pos] == '?' ||
                               low_f[end_pos] == '#');
        if (left_ok && right_ok) {
            return true;
        }
        pos = low_f.find(prefix_hint, pos + 1);
    }
    return false;
}

std::wstring ResolveExtractedGamePath(const std::wstring& raw_path,
                                      const CrackedUrl& page_url,
                                      const std::wstring& web_server = {}) {
    std::wstring rel = TrimWide(raw_path);
    if (rel.empty()) return {};

    if (StartsWithCaseInsensitive(rel, L"http://") ||
        StartsWithCaseInsensitive(rel, L"https://") ||
        (rel.size() >= 2 && rel[0] == L'/' && rel[1] == L'/')) {
        std::wstring norm = NormalizeGameUrl(rel);
        return norm.empty() ? std::wstring() : NormalizeHttpUrlPath(norm);
    }

    // Reject explicit non-HTTP(S) schemes before web_server concatenation
    size_t colon_pos = rel.find(L':');
    size_t delim_pos = rel.find_first_of(L"/?#");
    if (colon_pos != std::wstring::npos && (delim_pos == std::wstring::npos || colon_pos < delim_pos)) {
        return {};
    }

    // Normalize leading-slash relative paths up front so /./upload_swf/... cannot bypass prefix checks
    if (rel[0] == L'/') {
        size_t suffix_pos = rel.find_first_of(L"?#");
        std::wstring path_part = (suffix_pos == std::wstring::npos) ? rel : rel.substr(0, suffix_pos);
        std::wstring suffix_part = (suffix_pos == std::wstring::npos) ? std::wstring() : rel.substr(suffix_pos);
        rel = NormalizeUrlPath(path_part) + suffix_part;
    }

    auto ends_with_ci = [](const std::wstring& s, const std::wstring& suffix) {
        return s.size() >= suffix.size() &&
               StartsWithCaseInsensitive(s.substr(s.size() - suffix.size()), suffix);
    };

    if (!web_server.empty()) {
        std::wstring base = web_server;
        while (!base.empty() && base.back() == L'/') {
            base.pop_back();
        }
        std::wstring rel_part = rel;
        if (ends_with_ci(base, L"/4399swf/upload_swf")) {
            if (StartsWithCaseInsensitive(rel_part, L"/4399swf/upload_swf/")) {
                rel_part = rel_part.substr(19);
            } else if (StartsWithCaseInsensitive(rel_part, L"4399swf/upload_swf/")) {
                rel_part = rel_part.substr(18);
            } else if (StartsWithCaseInsensitive(rel_part, L"/upload_swf/")) {
                rel_part = rel_part.substr(11);
            } else if (StartsWithCaseInsensitive(rel_part, L"upload_swf/")) {
                rel_part = rel_part.substr(10);
            }
        } else if (ends_with_ci(base, L"/upload_swf")) {
            if (StartsWithCaseInsensitive(rel_part, L"/upload_swf/")) {
                rel_part = rel_part.substr(11);
            } else if (StartsWithCaseInsensitive(rel_part, L"upload_swf/")) {
                rel_part = rel_part.substr(10);
            }
        } else if (ends_with_ci(base, L"/4399swf")) {
            if (StartsWithCaseInsensitive(rel_part, L"/4399swf/")) {
                rel_part = rel_part.substr(8);
            } else if (StartsWithCaseInsensitive(rel_part, L"4399swf/")) {
                rel_part = rel_part.substr(7);
            }
        }
        std::wstring joined = (!rel_part.empty() && rel_part[0] == L'/')
            ? (base + rel_part)
            : (base + L"/" + rel_part);
        std::wstring norm = NormalizeGameUrl(joined);
        if (!norm.empty()) {
            norm = NormalizeHttpUrlPath(norm);
            CrackedUrl check;
            if (!norm.empty() && CrackHttpUrl(norm, check) && IsAllowed4399HttpUrl(check)) {
                return norm;
            }
        }
    }
    if (StartsWithCaseInsensitive(rel, L"/upload_swf/")) {
        return NormalizeHttpUrlPath(L"https://sda.4399.com/4399swf" + rel);
    }
    if (StartsWithCaseInsensitive(rel, L"upload_swf/")) {
        return NormalizeHttpUrlPath(L"https://sda.4399.com/4399swf/" + rel);
    }
    if (StartsWithCaseInsensitive(rel, L"/4399swf/upload_swf/")) {
        return NormalizeHttpUrlPath(L"https://sda.4399.com" + rel);
    }
    if (StartsWithCaseInsensitive(rel, L"4399swf/upload_swf/")) {
        return NormalizeHttpUrlPath(L"https://sda.4399.com/" + rel);
    }
    if (!rel.empty() && rel[0] == L'/' &&
        !StartsWithCaseInsensitive(rel, L"/upload_swf/") &&
        !StartsWithCaseInsensitive(rel, L"/4399swf/") &&
        !StartsWithCaseInsensitive(rel, L"/flash/")) {
        return NormalizeHttpUrlPath(L"https://sda.4399.com/4399swf/upload_swf" + rel);
    }
    std::wstring resolved = ResolveRelativeUrl(page_url, rel);
    return resolved.empty() ? std::wstring() : NormalizeHttpUrlPath(resolved);
}

std::wstring ExtractPrimaryWebServer(const std::string& html, UINT codepage) {
    std::vector<std::string> servers;
    ExtractJsStringAssignments(html, "webServer", servers);
    for (const auto& s : servers) {
        std::wstring norm = NormalizeGameUrl(DecodeBytesWithCodePage(s, codepage));
        CrackedUrl check;
        if (!norm.empty() && CrackHttpUrl(norm, check) && IsAllowed4399HttpUrl(check)) {
            return norm;
        }
    }
    return {};
}

constexpr int kPreferredPlayableWrapperPriority = 2;

// Prefer .htm/.html wrapper pages (2) > .php/.asp (1) > bare .swf (0) so IE exposes
// IHTMLDocument2 for stage cropping and optical zoom; fall back to bare .swf only if
// no wrapper exists. Returns true once a preferred wrapper is selected for early stop.
bool TryUpdateBestPlayable4399Candidate(const std::wstring& candidate,
                                        const std::string& prefix_hint,
                                        std::wstring& best_url,
                                        int& best_priority) {
    if (candidate.empty()) {
        return false;
    }
    const int priority = GetPlayableUrlPriority(candidate);
    if (priority <= best_priority) {
        return false;
    }
    if (!prefix_hint.empty() && !MatchesPrefixHintBoundary(candidate, prefix_hint)) {
        return false;
    }
    CrackedUrl check;
    if (!CrackHttpUrl(candidate, check) || !IsAllowed4399HttpUrl(check)) {
        return false;
    }
    best_url = candidate;
    best_priority = priority;
    return best_priority >= kPreferredPlayableWrapperPriority;
}

bool ExtractBestPlayable4399UrlFromHtml(const std::string& clean_html,
                                        UINT codepage,
                                        const CrackedUrl& final_url,
                                        const std::wstring& web_server,
                                        const std::string& prefix_hint,
                                        bool prefer_full_upload_swf_tiebreak,
                                        std::wstring& out_url) {
    out_url.clear();

    std::wstring best_url;
    int best_priority = -1;

    auto scan_game_paths = [&]() {
        std::vector<std::string> game_paths;
        ExtractJsStringAssignments(clean_html, "_strGamePath", game_paths);
        for (const auto& raw_path : game_paths) {
            std::wstring decoded = DecodeBytesWithCodePage(raw_path, codepage);
            std::wstring candidate = ResolveExtractedGamePath(decoded, final_url, web_server);
            if (TryUpdateBestPlayable4399Candidate(candidate, prefix_hint, best_url, best_priority)) {
                break;
            }
        }
    };

    auto scan_upload_swf_tokens = [&]() {
        std::vector<std::string> swf_tokens;
        ExtractUploadSwfTokens(clean_html, swf_tokens);

        if (!prefer_full_upload_swf_tiebreak) {
            for (const auto& raw_tok : swf_tokens) {
                std::wstring decoded = DecodeBytesWithCodePage(raw_tok, codepage);
                std::wstring candidate = ResolveExtractedGamePath(decoded, final_url, web_server);
                if (TryUpdateBestPlayable4399Candidate(candidate, prefix_hint, best_url, best_priority)) {
                    break;
                }
            }
            return;
        }

        // Tie-break full/protocol-relative upload_swf/ URLs over relative paths at equal priority.
        std::wstring full_candidate;
        int full_priority = -1;
        std::wstring rel_candidate;
        int rel_priority = -1;
        for (const auto& raw_tok : swf_tokens) {
            std::wstring decoded = DecodeBytesWithCodePage(raw_tok, codepage);
            if (decoded.empty()) {
                continue;
            }
            const bool is_full_or_proto_rel =
                StartsWithCaseInsensitive(decoded, L"http://") ||
                StartsWithCaseInsensitive(decoded, L"https://") ||
                (decoded.size() >= 2 && decoded[0] == L'/' && decoded[1] == L'/');

            if (is_full_or_proto_rel) {
                std::wstring candidate = NormalizeGameUrl(decoded);
                if (!candidate.empty()) {
                    candidate = NormalizeHttpUrlPath(candidate);
                }
                if (TryUpdateBestPlayable4399Candidate(candidate, prefix_hint, full_candidate, full_priority)) {
                    break;
                }
            } else if (rel_priority < kPreferredPlayableWrapperPriority) {
                std::wstring candidate = ResolveExtractedGamePath(decoded, final_url, web_server);
                TryUpdateBestPlayable4399Candidate(candidate, prefix_hint, rel_candidate, rel_priority);
            }
        }

        if (full_priority >= rel_priority && full_priority > best_priority) {
            best_url = std::move(full_candidate);
            best_priority = full_priority;
        } else if (rel_priority > best_priority) {
            best_url = std::move(rel_candidate);
            best_priority = rel_priority;
        }
    };

    if (prefix_hint.empty()) {
        // Without prefix_hint, prioritize the page's primary _strGamePath assignment so
        // sidebar/recommendation upload_swf/ links cannot short-circuit and shadow the game.
        // Fall back to page-wide upload_swf/ scanning only if _strGamePath misses or has
        // lower priority than a .htm/.html wrapper.
        scan_game_paths();
        if (best_priority < kPreferredPlayableWrapperPriority) {
            scan_upload_swf_tokens();
        }
    } else {
        // With prefix_hint, scan boundary-matched upload_swf/ tokens first, then fall back
        // to _strGamePath if no preferred wrapper matched yet.
        // When prefix_hint is non-empty and fails to match any candidate (e.g. on shared
        // collection pages like zmhj.htm / yzzrhj.htm), do NOT blindly fall back to an
        // unhinted candidate.
        scan_upload_swf_tokens();
        if (best_priority < kPreferredPlayableWrapperPriority) {
            scan_game_paths();
        }
    }

    if (!best_url.empty()) {
        out_url = std::move(best_url);
        return true;
    }
    return false;
}

bool FetchLive4399UrlWithHint(const std::wstring& page_url,
                              const std::string& prefix_hint,
                              std::wstring& out_url) {
    out_url.clear();
    FetchedHtmlPage page;
    if (!Fetch4399PageHtml(page_url, page)) {
        return false;
    }

    const std::string clean_html = StripHtmlAndJsComments(std::move(page.html), page.codepage == 936 || page.codepage == 54936);
    const std::wstring web_server = ExtractPrimaryWebServer(clean_html, page.codepage);
    return ExtractBestPlayable4399UrlFromHtml(
        clean_html, page.codepage, page.final_url, web_server, prefix_hint, false, out_url);
}

constexpr size_t kMaxUrlCacheEntries = 256;
constexpr ULONGLONG kPositiveCacheTtlMs = 20ULL * 60ULL * 1000ULL; // 20 minutes
constexpr ULONGLONG kNegativeCacheTtlMs = 30ULL * 1000ULL;         // 30 seconds

class ScopedSrwLockExclusive {
public:
    explicit ScopedSrwLockExclusive(SRWLOCK& lock) : lock_(lock) {
        AcquireSRWLockExclusive(&lock_);
    }
    ~ScopedSrwLockExclusive() {
        ReleaseSRWLockExclusive(&lock_);
    }
    ScopedSrwLockExclusive(const ScopedSrwLockExclusive&) = delete;
    ScopedSrwLockExclusive& operator=(const ScopedSrwLockExclusive&) = delete;
private:
    SRWLOCK& lock_;
};

class ScopedSrwLockShared {
public:
    explicit ScopedSrwLockShared(SRWLOCK& lock) : lock_(lock) {
        AcquireSRWLockShared(&lock_);
    }
    ~ScopedSrwLockShared() {
        ReleaseSRWLockShared(&lock_);
    }
    ScopedSrwLockShared(const ScopedSrwLockShared&) = delete;
    ScopedSrwLockShared& operator=(const ScopedSrwLockShared&) = delete;
private:
    SRWLOCK& lock_;
};

struct CachedLaunchUrl {
    std::wstring url;
    ULONGLONG ts_ms = 0;
    bool is_negative = false;
};

struct UrlCacheState {
    SRWLOCK lock = SRWLOCK_INIT;
    CONDITION_VARIABLE cv = CONDITION_VARIABLE_INIT;
    std::unordered_map<std::wstring, CachedLaunchUrl> cache;
    std::unordered_set<std::wstring> inflight;
    uint64_t generation = 0;
};

UrlCacheState& GetUrlCacheState() {
    static UrlCacheState* const state = new UrlCacheState();
    return *state;
}

void PutUrlCacheEntryLocked(UrlCacheState& state,
                            const std::wstring& key,
                            const std::wstring& url,
                            bool is_negative,
                            ULONGLONG now_ms) {
    auto existing = state.cache.find(key);
    if (existing != state.cache.end()) {
        if (is_negative && !existing->second.is_negative) {
            if (now_ms >= existing->second.ts_ms &&
                (now_ms - existing->second.ts_ms) < kPositiveCacheTtlMs) {
                return;
            }
        }
        existing->second = { url, now_ms, is_negative };
        return;
    }

    if (state.cache.size() >= kMaxUrlCacheEntries) {
        // First purge expired entries
        for (auto it = state.cache.begin(); it != state.cache.end(); ) {
            ULONGLONG ttl = it->second.is_negative ? kNegativeCacheTtlMs : kPositiveCacheTtlMs;
            if (now_ms >= it->second.ts_ms && (now_ms - it->second.ts_ms) >= ttl) {
                it = state.cache.erase(it);
            } else {
                ++it;
            }
        }
    }

    // If still at capacity, evict the oldest entry
    while (state.cache.size() >= kMaxUrlCacheEntries && !state.cache.empty()) {
        auto oldest = state.cache.begin();
        for (auto it = std::next(oldest); it != state.cache.end(); ++it) {
            if (it->second.ts_ms < oldest->second.ts_ms) {
                oldest = it;
            }
        }
        state.cache.erase(oldest);
    }

    state.cache[key] = { url, now_ms, is_negative };
}

} // namespace

void ClearLaunchUrlCache() {
    UrlCacheState& state = GetUrlCacheState();
    ScopedSrwLockExclusive guard(state.lock);
    state.cache.clear();
    ++state.generation;
}

std::wstring ResolveLaunchUrl(const GameEntry& game, bool* out_degraded_to_portal) {
    if (out_degraded_to_portal) {
        *out_degraded_to_portal = false;
    }
    std::wstring real_u = TrimWide(game.real_url);
    std::wstring src_u = TrimWide(game.src);

    // 1. Fast-path direct playable file URL (e.g. .htm / .html / .swf) before acquiring cache lock.
    //    When both real_url and src are valid playable URLs, compare via GetPlayableUrlPriority()
    //    (.htm/.html > .php/.asp/.aspx > bare .swf) so a bare .swf never shadows a wrapper page;
    //    real_url wins ties.
    std::wstring fast_best;
    int fast_best_priority = -1;
    auto consider_fast_candidate = [&](const std::wstring& raw_u) {
        if (!LooksLikePlayableFileUrl(raw_u)) {
            return;
        }
        std::wstring norm = NormalizeGameUrl(raw_u);
        if (norm.empty()) {
            return;
        }
        const int priority = GetPlayableUrlPriority(norm);
        if (priority > fast_best_priority) {
            fast_best = std::move(norm);
            fast_best_priority = priority;
        }
    };
    consider_fast_candidate(real_u);
    consider_fast_candidate(src_u);
    if (!fast_best.empty()) {
        return fast_best;
    }

    std::wstring page_u = TrimWide(game.url);
    if (page_u.empty()) {
        if (!real_u.empty()) {
            std::wstring norm = NormalizeGameUrl(real_u);
            if (!norm.empty()) return norm;
        }
        if (!src_u.empty()) {
            std::wstring norm = NormalizeGameUrl(src_u);
            if (!norm.empty()) return norm;
        }
        return {};
    }

    std::wstring cache_key;
    cache_key.reserve(page_u.size() + real_u.size() + src_u.size() + 2);
    cache_key.append(page_u);
    cache_key.push_back(L'\0');
    cache_key.append(real_u);
    cache_key.push_back(L'\0');
    cache_key.append(src_u);
    UrlCacheState& cache_state = GetUrlCacheState();
    auto find_valid_cache_locked = [&](ULONGLONG ts_ms, bool positive_only, std::wstring& out_val) -> bool {
        auto cit = cache_state.cache.find(cache_key);
        if (cit == cache_state.cache.end()) {
            return false;
        }
        if (positive_only && cit->second.is_negative) {
            return false;
        }
        ULONGLONG ttl = cit->second.is_negative ? kNegativeCacheTtlMs : kPositiveCacheTtlMs;
        if (ts_ms >= cit->second.ts_ms && (ts_ms - cit->second.ts_ms) < ttl) {
            out_val = cit->second.url;
            return true;
        }
        return false;
    };

    // Fast shared-lock cache lookup
    {
        std::wstring cached;
        bool hit = false;
        {
            ScopedSrwLockShared guard(cache_state.lock);
            hit = find_valid_cache_locked(GetTickCount64(), false, cached);
        }
        if (hit) {
            return cached;
        }
    }

    // Per-cache_key singleflight: coalesce concurrent uncached fetches
    uint64_t fetch_generation = 0;
    {
        ScopedSrwLockExclusive guard(cache_state.lock);
        for (;;) {
            std::wstring cached;
            if (find_valid_cache_locked(GetTickCount64(), false, cached)) {
                return cached;
            }
            if (cache_state.inflight.find(cache_key) == cache_state.inflight.end()) {
                cache_state.inflight.insert(cache_key);
                fetch_generation = cache_state.generation;
                break;
            }
            SleepConditionVariableSRW(&cache_state.cv, &cache_state.lock, INFINITE, 0);
        }
    }

    struct InflightGuard {
        UrlCacheState& state;
        const std::wstring& key;
        bool active = true;
        ~InflightGuard() {
            if (active) {
                {
                    ScopedSrwLockExclusive guard(state.lock);
                    state.inflight.erase(key);
                }
                WakeAllConditionVariable(&state.cv);
            }
        }
    } inflight_guard{ cache_state, cache_key };

    // 2. Directory prefix in realURL/src + 4399 page URL:
    //    Dynamically fetch the live .htm/.swf URL from the official 4399 page matching the prefix.
    std::string hint = ExtractUploadSwfPrefixHint(src_u);
    if (hint.empty()) {
        hint = ExtractUploadSwfPrefixHint(real_u);
    }
    std::wstring live_url;
    if (FetchLive4399UrlWithHint(page_u, hint, live_url) && !live_url.empty()) {
        {
            ScopedSrwLockExclusive guard(cache_state.lock);
            if (cache_state.generation == fetch_generation) {
                PutUrlCacheEntryLocked(cache_state, cache_key, live_url, false, GetTickCount64());
            }
            cache_state.inflight.erase(cache_key);
            inflight_guard.active = false;
        }
        WakeAllConditionVariable(&cache_state.cv);
        return live_url;
    }

    // Fetch failed: re-check positive cache before returning degraded fallback; never cache empty URLs
    std::wstring fallback_url = NormalizeGameUrl(page_u);
    std::wstring result_url = fallback_url;
    bool used_positive_cache = false;
    {
        ScopedSrwLockExclusive guard(cache_state.lock);
        const ULONGLONG finish_ms = GetTickCount64();
        std::wstring positive_cached;
        if (find_valid_cache_locked(finish_ms, true, positive_cached) && !positive_cached.empty()) {
            result_url = positive_cached;
            used_positive_cache = true;
        } else if (hint.empty() && !fallback_url.empty() && cache_state.generation == fetch_generation) {
            // Do not write 30s negative cache for directory-prefix games (!hint.empty())
            // so retries and F5 immediately re-resolve against the live 4399 page.
            PutUrlCacheEntryLocked(cache_state, cache_key, fallback_url, true, finish_ms);
        }
        cache_state.inflight.erase(cache_key);
        inflight_guard.active = false;
    }
    WakeAllConditionVariable(&cache_state.cv);
    if (!used_positive_cache && !hint.empty() && out_degraded_to_portal) {
        *out_degraded_to_portal = true;
    }
    return result_url;
}

bool Fetch4399GameMetadata(const std::wstring& page_url,
                           std::wstring& out_swf_url,
                           int& out_width,
                           int& out_height) {
    out_swf_url.clear();

    FetchedHtmlPage page;
    if (!Fetch4399PageHtml(page_url, page)) {
        return false;
    }

    const std::string clean_html = StripHtmlAndJsComments(std::move(page.html), page.codepage == 936 || page.codepage == 54936);

    const std::wstring web_server = ExtractPrimaryWebServer(clean_html, page.codepage);

    // 1 & 2. Reuse the shared 4399 playable URL scanner (no prefix_hint: prioritize _strGamePath,
    //        then fall back to page-wide upload_swf/ scan with full-URL tie-breaking at equal priority).
    ExtractBestPlayable4399UrlFromHtml(
        clean_html, page.codepage, page.final_url, web_server, std::string(), true, out_swf_url);

    // 3. Extract width and height via linear-time bounded-window scan (4399 JS vars first, then <iframe/embed/object> attrs)
    static const char* const kJsWidthKeys[] = { "_nGameWidth", "gameWidth", "swfWidth", "flashWidth" };
    static const char* const kJsHeightKeys[] = { "_nGameHeight", "gameHeight", "swfHeight", "flashHeight" };

    int parsed_w = 0;
    int parsed_h = 0;
    FindDimensionByKeys(clean_html, kJsWidthKeys, 4, true, kMaxGameWidth, parsed_w);
    FindDimensionByKeys(clean_html, kJsHeightKeys, 4, true, kMaxGameHeight, parsed_h);
    if (parsed_w <= 0 || parsed_h <= 0) {
        FindHtmlTagDimension(clean_html, kMaxGameWidth, kMaxGameHeight, parsed_w, parsed_h);
    }

    if (parsed_w > 0) {
        out_width = parsed_w;
    }
    if (parsed_h > 0) {
        out_height = parsed_h;
    }

    return !out_swf_url.empty();
}

bool LaunchInEdgeAppMode(const std::wstring& url, int width, int height) {
    std::wstring target_url = NormalizeGameUrl(url);
    if (target_url.empty()) {
        return false;
    }

    // Strictly validate URL scheme is http:// or https://
    if (!StartsWithCaseInsensitive(target_url, L"http://") &&
        !StartsWithCaseInsensitive(target_url, L"https://")) {
        return false;
    }
    if (HasControlChars(target_url)) {
        return false;
    }
    CrackedUrl cracked;
    if (!CrackHttpUrl(target_url, cracked)) {
        return false;
    }

    std::wstring browser_path = FindBrowserExecutable();
    if (browser_path.empty() || !IsAllowedBrowserExecutablePath(browser_path)) {
        return false;
    }

    int w = (width >= kMinGameDim && width <= kMaxGameWidth) ? width : 950;
    int h = (height >= kMinGameDim && height <= kMaxGameHeight) ? height : 600;

    std::wostringstream cmd;
    cmd << QuoteWin32Arg(browser_path) << L' '
        << L"--app=" << QuoteWin32Arg(target_url) << L' '
        << L"--window-size=" << w << L',' << h;

    std::wstring cmd_str = cmd.str();
    std::vector<wchar_t> env_block = BuildRestoredTempEnvironmentBlock();
    LPVOID env_ptr = env_block.empty() ? nullptr : static_cast<LPVOID>(env_block.data());
    const DWORD env_flag = env_block.empty() ? 0u : CREATE_UNICODE_ENVIRONMENT;
    const std::wstring safe_cwd = ResolveSafeExternalWorkingDirectory(browser_path);
    const wchar_t* cwd_ptr = safe_cwd.empty() ? nullptr : safe_cwd.c_str();
    PROCESS_INFORMATION pi{};

    auto launch_browser = [&](DWORD creation_flags) -> BOOL {
        std::vector<wchar_t> cmd_buf(cmd_str.begin(), cmd_str.end());
        cmd_buf.push_back(L'\0');
        STARTUPINFOW si{};
        si.cb = sizeof(si);
        pi = PROCESS_INFORMATION{};
        return CreateProcessW(
            browser_path.c_str(),
            cmd_buf.data(),
            nullptr,
            nullptr,
            FALSE,
            creation_flags | env_flag,
            env_ptr,
            cwd_ptr,
            &si,
            &pi);
    };

    BOOL ok = launch_browser(CREATE_BREAKAWAY_FROM_JOB);
    if (!ok && GetLastError() == ERROR_ACCESS_DENIED) {
        ok = launch_browser(0);
    }

    if (!ok) {
        return false;
    }

    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return true;
}

std::wstring Get4399LoginUrl() {
    return L"https://ptlogin.4399.com/ptlogin/loginFrame.do?appId=www_home&v=1&redirectUrl=https%3A%2F%2Fwww.4399.com%2F";
}

std::wstring Get4399QQOAuthUrl() {
    return L"https://ptlogin.4399.com/oauth2/loginAndReg.do?channel=qq&appId=www_home&redirectUrl=https%3A%2F%2Fwww.4399.com%2F";
}

std::wstring Get4399WeChatOAuthUrl() {
    return L"https://ptlogin.4399.com/oauth2/loginAndReg.do?channel=weixin&appId=www_home&redirectUrl=https%3A%2F%2Fwww.4399.com%2F";
}

std::wstring Get4399LogoutUrl() {
    return L"https://ptlogin.4399.com/ptlogin/logout.do?redirectUrl=https%3A%2F%2Fwww.4399.com%2F";
}

std::wstring Get4399ForumUrl(const std::wstring& bbs_id) {
    static const std::wstring kDefaultForumUrl = L"https://my.4399.com/forums/";
    constexpr size_t kMaxExternalUrlLen = 8192;
    auto has_invalid_external_url_chars = [](const std::wstring& s) -> bool {
        for (wchar_t ch : s) {
            if (static_cast<unsigned int>(ch) <= 0x20u || ch == 0x7Fu || ch == L'"') {
                return true;
            }
        }
        return false;
    };

    std::wstring id = TrimWide(bbs_id);
    if (id.empty() || id.size() > kMaxExternalUrlLen || has_invalid_external_url_chars(id)) {
        return kDefaultForumUrl;
    }

    auto is_all_ascii_digits = [](const std::wstring& s) -> bool {
        if (s.empty()) return false;
        for (wchar_t ch : s) {
            if (ch < L'0' || ch > L'9') {
                return false;
            }
        }
        return true;
    };

    // Full or protocol-relative 4399 forum URL (e.g. https://my.4399.com/forums/...)
    if (StartsWithCaseInsensitive(id, L"http://") ||
        StartsWithCaseInsensitive(id, L"https://") ||
        (id.size() >= 2 && id[0] == L'/' && id[1] == L'/') ||
        StartsWithCaseInsensitive(id, L"my.4399.com/")) {
        std::wstring norm = NormalizeGameUrl(id);
        if (!norm.empty()) {
            norm = NormalizeHttpUrlPath(norm);
        }
        CrackedUrl cracked;
        if (!norm.empty() && CrackHttpUrl(norm, cracked) && IsAllowed4399HttpUrl(cracked)) {
            const std::wstring host_lower = ToLowerWide(cracked.host);
            const std::wstring& path_q = cracked.path_and_query;
            const size_t path_end = path_q.find(L'?');
            const std::wstring path_only_lower = ToLowerWide(
                path_end == std::wstring::npos ? path_q : path_q.substr(0, path_end));
            if (path_q.find(L'\\') != std::wstring::npos ||
                path_only_lower.find(L"%2e") != std::wstring::npos ||
                path_only_lower.find(L"%2f") != std::wstring::npos ||
                path_only_lower.find(L"%5c") != std::wstring::npos) {
                return kDefaultForumUrl;
            }
            const bool is_forum_path =
                StartsWithCaseInsensitive(path_q, L"/forums/") ||
                (path_q.size() == 7 && StartsWithCaseInsensitive(path_q, L"/forums")) ||
                (path_q.size() > 7 && StartsWithCaseInsensitive(path_q, L"/forums") &&
                 path_q[7] == L'?');
            if (host_lower == L"my.4399.com" && is_forum_path) {
                std::wstring result = L"https://my.4399.com" + path_q;
                if (result.size() <= kMaxExternalUrlLen && !has_invalid_external_url_chars(result)) {
                    return result;
                }
            }
        }
        return kDefaultForumUrl;
    }

    constexpr size_t kMaxForumTagDigits = 20;

    // "mtag-<digits>" prefix form
    if (StartsWithCaseInsensitive(id, L"mtag-")) {
        std::wstring digits = id.substr(5);
        if (digits.size() <= kMaxForumTagDigits && is_all_ascii_digits(digits)) {
            std::wstring result = L"https://my.4399.com/forums/mtag-" + digits;
            if (result.size() <= kMaxExternalUrlLen) {
                return result;
            }
        }
        return kDefaultForumUrl;
    }

    // Pure numeric forum tag ID (e.g. "82186")
    if (id.size() <= kMaxForumTagDigits && is_all_ascii_digits(id)) {
        std::wstring result = L"https://my.4399.com/forums/mtag-" + id;
        if (result.size() <= kMaxExternalUrlLen) {
            return result;
        }
    }

    return kDefaultForumUrl;
}

std::wstring Get4399SearchUrl(const std::wstring& keyword) {
    static const std::wstring kDefaultSearchUrl = L"https://so2.4399.com/search/search.php";
    static const std::wstring kSearchPrefix = L"https://so2.4399.com/search/search.php?k=";
    constexpr size_t kMaxSearchKeywordLen = 512;
    constexpr size_t kMaxExternalUrlLen = 8192;

    auto truncate_utf16 = [](std::wstring& s, size_t max_units) {
        if (s.size() <= max_units) {
            return;
        }
        size_t cut = max_units;
        if (cut > 0) {
            unsigned int last = static_cast<unsigned int>(s[cut - 1]);
            if (last >= 0xD800u && last <= 0xDBFFu) {
                --cut;
            }
        }
        s.resize(cut);
    };

    std::wstring kw = TrimWide(keyword);
    if (kw.empty()) {
        return kDefaultSearchUrl;
    }
    if (kw.size() > kMaxSearchKeywordLen) {
        truncate_utf16(kw, kMaxSearchKeywordLen);
        kw = TrimWide(kw);
        if (kw.empty()) {
            return kDefaultSearchUrl;
        }
    }

    std::wstring result = kSearchPrefix + UrlEncodeUtf8(kw);
    while (result.size() > kMaxExternalUrlLen && !kw.empty()) {
        truncate_utf16(kw, kw.size() / 2);
        kw = TrimWide(kw);
        if (kw.empty()) {
            return kDefaultSearchUrl;
        }
        result = kSearchPrefix + UrlEncodeUtf8(kw);
    }
    if (result.size() > kMaxExternalUrlLen) {
        return kDefaultSearchUrl;
    }
    return result;
}

} // namespace clean4399
