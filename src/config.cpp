#include "config.h"
#include "cross_il_mutex.h"

#include <algorithm>
#include <atomic>
#include <cctype>
#include <cerrno>
#include <climits>
#include <clocale>
#include <cmath>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <limits>
#include <locale>
#include <memory>
#include <sstream>
#include <unordered_map>
#include <unordered_set>
#include <utility>

namespace clean4399 {

namespace {

constexpr UINT kCodePageGbk = 936;
constexpr int kMaxJsonDepth = 64;
constexpr size_t kMaxJsonNodes = 200000u;
constexpr size_t kMaxConfigFileBytes = 4u * 1024u * 1024u;
constexpr int kMaxGameDimension = 16384;
constexpr DWORD kConfigMutexTimeoutMs = 5000u;
constexpr const wchar_t* kConfigMutexName = L"Local\\Clean4399_ConfigLock";

class ScopedConfigMutex {
public:
    ScopedConfigMutex() {
        mutex_ = Clean4399::CreateOrOpenCrossIlMutex(kConfigMutexName);
        if (!mutex_) {
            return;
        }
        const DWORD wait_res = WaitForSingleObject(mutex_, kConfigMutexTimeoutMs);
        if (wait_res == WAIT_OBJECT_0 || wait_res == WAIT_ABANDONED) {
            locked_ = true;
        }
    }

    ~ScopedConfigMutex() {
        if (locked_ && mutex_) {
            ReleaseMutex(mutex_);
        }
        if (mutex_) {
            CloseHandle(mutex_);
        }
    }

    ScopedConfigMutex(const ScopedConfigMutex&) = delete;
    ScopedConfigMutex& operator=(const ScopedConfigMutex&) = delete;

    bool IsLocked() const noexcept { return locked_; }

private:
    HANDLE mutex_ = nullptr;
    bool locked_ = false;
};

class ScopedSrwLockExclusive {
public:
    explicit ScopedSrwLockExclusive(SRWLOCK& lock) noexcept : lock_(lock) {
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

SRWLOCK g_baseline_lock = SRWLOCK_INIT;

std::wstring NormalizeConfigPathKey(const std::wstring& path) {
    if (path.empty()) return {};
    std::wstring resolved = path;
    DWORD needed = GetFullPathNameW(path.c_str(), 0, nullptr, nullptr);
    if (needed > 1 && needed < 32768u) {
        std::wstring buf(static_cast<size_t>(needed), L'\0');
        DWORD written = GetFullPathNameW(path.c_str(), needed, &buf[0], nullptr);
        if (written > 0 && written < needed) {
            buf.resize(static_cast<size_t>(written));
            resolved = std::move(buf);
        }
    }
    for (wchar_t& ch : resolved) {
        if (ch == L'/') {
            ch = L'\\';
        } else if (ch >= L'A' && ch <= L'Z') {
            ch = static_cast<wchar_t>(ch - L'A' + L'a');
        }
    }
    return resolved;
}

std::map<std::wstring, AppSettings>& SettingsBaselineMap() {
    static std::map<std::wstring, AppSettings> s_map;
    return s_map;
}

std::map<std::wstring, GameCatalog>& CatalogBaselineMap() {
    static std::map<std::wstring, GameCatalog> s_map;
    return s_map;
}

bool TryGetSettingsBaseline(const std::wstring& ini_path, AppSettings& out_baseline) {
    const std::wstring key = NormalizeConfigPathKey(ini_path);
    if (key.empty()) return false;
    ScopedSrwLockExclusive guard(g_baseline_lock);
    const auto& m = SettingsBaselineMap();
    auto it = m.find(key);
    if (it == m.end()) return false;
    out_baseline = it->second;
    return true;
}

void StoreSettingsBaseline(const std::wstring& ini_path, const AppSettings& baseline, bool only_if_absent = false) {
    const std::wstring key = NormalizeConfigPathKey(ini_path);
    if (key.empty()) return;
    ScopedSrwLockExclusive guard(g_baseline_lock);
    auto& m = SettingsBaselineMap();
    if (only_if_absent && m.find(key) != m.end()) {
        return;
    }
    m[key] = baseline;
}

bool TryGetCatalogBaseline(const std::wstring& json_path, GameCatalog& out_baseline) {
    const std::wstring key = NormalizeConfigPathKey(json_path);
    if (key.empty()) return false;
    ScopedSrwLockExclusive guard(g_baseline_lock);
    const auto& m = CatalogBaselineMap();
    auto it = m.find(key);
    if (it == m.end()) return false;
    out_baseline = it->second;
    return true;
}

void StoreCatalogBaseline(const std::wstring& json_path, const GameCatalog& baseline, bool only_if_absent = false) {
    const std::wstring key = NormalizeConfigPathKey(json_path);
    if (key.empty()) return;
    ScopedSrwLockExclusive guard(g_baseline_lock);
    auto& m = CatalogBaselineMap();
    if (only_if_absent && m.find(key) != m.end()) {
        return;
    }
    m[key] = baseline;
}

bool GameEntryEquals(const GameEntry& a, const GameEntry& b) {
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

AppSettings NormalizeAppSettingsForSave(const AppSettings& settings) {
    AppSettings norm = settings;
    norm.default_zoom = std::clamp(settings.default_zoom, 25, 400);
    norm.custom_title.erase(
        std::remove_if(norm.custom_title.begin(), norm.custom_title.end(),
                       [](wchar_t c) { return c == L'\r' || c == L'\n' || c == L'\0'; }),
        norm.custom_title.end());
    std::vector<int> unique_speeds;
    unique_speeds.reserve(4);
    for (int raw_t : settings.favorite_speed_tenths) {
        if (unique_speeds.size() >= 4) break;
        int t = std::clamp(raw_t, 1, 150);
        if (std::find(unique_speeds.begin(), unique_speeds.end(), t) == unique_speeds.end()) {
            unique_speeds.push_back(t);
        }
    }
    norm.favorite_speed_tenths = std::move(unique_speeds);
    norm.dirty = false;
    return norm;
}

AppSettings MergeAppSettings(const AppSettings& disk,
                             const AppSettings& baseline,
                             const AppSettings& current) {
    AppSettings merged = disk;
    if (current.confirm_exit != baseline.confirm_exit) {
        merged.confirm_exit = current.confirm_exit;
    }
    if (current.esc_to_exit != baseline.esc_to_exit) {
        merged.esc_to_exit = current.esc_to_exit;
    }
    if (current.always_on_top != baseline.always_on_top) {
        merged.always_on_top = current.always_on_top;
    }
    if (current.clear_cache_on_exit != baseline.clear_cache_on_exit) {
        merged.clear_cache_on_exit = current.clear_cache_on_exit;
    }
    if (current.use_edge_fallback != baseline.use_edge_fallback) {
        merged.use_edge_fallback = current.use_edge_fallback;
    }
    if (current.default_zoom != baseline.default_zoom) {
        merged.default_zoom = current.default_zoom;
    }
    if (current.custom_title != baseline.custom_title) {
        merged.custom_title = current.custom_title;
    }
    if (current.favorite_speed_tenths != baseline.favorite_speed_tenths) {
        merged.favorite_speed_tenths = current.favorite_speed_tenths;
    }
    merged.dirty = false;
    return merged;
}

struct ClassicLocaleGuard {
    _locale_t loc = nullptr;
    ClassicLocaleGuard() : loc(_create_locale(LC_ALL, "C")) {}
    ~ClassicLocaleGuard() {
        if (loc) {
            _free_locale(loc);
        }
    }
    ClassicLocaleGuard(const ClassicLocaleGuard&) = delete;
    ClassicLocaleGuard& operator=(const ClassicLocaleGuard&) = delete;
};

_locale_t GetClassicLocale() {
    static const ClassicLocaleGuard s_guard;
    return s_guard.loc;
}

bool ParseDoubleClassic(const std::string& token, double& out_val) {
    if (token.empty()) return false;
    if (std::isspace(static_cast<unsigned char>(token[0]))) return false;

    // Reject hexadecimal floating-point literals (0x/0X) up front so _strtod_l
    // and the std::istringstream fallback have identical semantics.
    size_t num_start = (token[0] == '+' || token[0] == '-') ? 1 : 0;
    if (num_start + 1 < token.size() &&
        token[num_start] == '0' &&
        (token[num_start + 1] == 'x' || token[num_start + 1] == 'X')) {
        return false;
    }

    if (_locale_t loc = GetClassicLocale()) {
        char* end_ptr = nullptr;
        errno = 0;
        double dval = _strtod_l(token.c_str(), &end_ptr, loc);
        if (end_ptr != token.c_str() + token.size()) {
            return false;
        }
        if (!std::isfinite(dval)) {
            return false;
        }
        // Allow valid subnormal underflow (errno == ERANGE && dval == 0.0 or tiny subnormal),
        // while rejecting overflow (|dval| >= 1.0 with ERANGE).
        if (errno == ERANGE && std::fabs(dval) >= 1.0) {
            return false;
        }
        out_val = dval;
        return true;
    }

    std::istringstream iss(token);
    iss.imbue(std::locale::classic());
    double dval = 0.0;
    if (!(iss >> dval) || !iss.eof() || !std::isfinite(dval)) {
        return false;
    }
    out_val = dval;
    return true;
}

bool FileExists(const std::wstring& path) {
    if (path.empty()) return false;
    DWORD attr = GetFileAttributesW(path.c_str());
    return attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_DIRECTORY) == 0;
}

bool DirExists(const std::wstring& path) {
    if (path.empty()) return false;
    DWORD attr = GetFileAttributesW(path.c_str());
    return attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_DIRECTORY) != 0;
}

std::wstring GetParentDir(const std::wstring& path) {
    size_t pos = path.find_last_of(L"\\/");
    if (pos == std::wstring::npos) return {};
    if (pos == 2 && path.size() >= 3 && path[1] == L':') {
        return path.substr(0, 3);
    }
    if (pos == 6 && path.size() >= 7 &&
        path.compare(0, 4, L"\\\\?\\") == 0 &&
        ((path[4] >= L'A' && path[4] <= L'Z') || (path[4] >= L'a' && path[4] <= L'z')) &&
        path[5] == L':') {
        return path.substr(0, 7);
    }
    return path.substr(0, pos);
}

void EnsureDirExists(const std::wstring& dir) {
    if (dir.empty() || DirExists(dir)) return;
    std::wstring parent = GetParentDir(dir);
    if (!parent.empty() && parent != dir) {
        EnsureDirExists(parent);
    }
    CreateDirectoryW(dir.c_str(), nullptr);
}

class HandleGuard {
public:
    HandleGuard() noexcept = default;
    explicit HandleGuard(HANDLE handle) noexcept : h_(handle) {}
    ~HandleGuard() {
        Close();
    }
    HANDLE Get() const noexcept {
        return h_;
    }
    bool Valid() const noexcept {
        return h_ != INVALID_HANDLE_VALUE && h_ != nullptr;
    }
    bool Close() noexcept {
        if (!Valid()) {
            h_ = INVALID_HANDLE_VALUE;
            return true;
        }
        HANDLE to_close = h_;
        h_ = INVALID_HANDLE_VALUE;
        return CloseHandle(to_close) != FALSE;
    }
    void Reset(HANDLE nh = INVALID_HANDLE_VALUE) noexcept {
        if (nh == h_) {
            return;
        }
        Close();
        h_ = nh;
    }
    HandleGuard(const HandleGuard&) = delete;
    HandleGuard& operator=(const HandleGuard&) = delete;

private:
    HANDLE h_ = INVALID_HANDLE_VALUE;
};

bool ReadAllBytes(const std::wstring& path,
                  std::string& out_bytes,
                  DWORD* out_last_error = nullptr,
                  size_t max_bytes = kMaxConfigFileBytes) {
    if (out_last_error) {
        *out_last_error = ERROR_SUCCESS;
    }
    out_bytes.clear();
    HandleGuard file(CreateFileW(
        path.c_str(),
        GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL,
        nullptr));
    if (!file.Valid()) {
        const DWORD err = GetLastError();
        if (out_last_error) {
            *out_last_error = (err != ERROR_SUCCESS) ? err : ERROR_OPEN_FAILED;
        }
        return false;
    }

    constexpr size_t kChunkBytes = 16u * 1024u;

    LARGE_INTEGER size_hint{};
    if (GetFileSizeEx(file.Get(), &size_hint) && size_hint.QuadPart > 0) {
        if (static_cast<uint64_t>(size_hint.QuadPart) > max_bytes) {
            if (out_last_error) {
                *out_last_error = ERROR_FILE_TOO_LARGE;
            }
            return false;
        }
        out_bytes.reserve(static_cast<size_t>(size_hint.QuadPart));
    }

    char chunk[kChunkBytes];
    while (true) {
        DWORD read_now = 0;
        if (!ReadFile(file.Get(), chunk, static_cast<DWORD>(kChunkBytes), &read_now, nullptr)) {
            const DWORD err = GetLastError();
            if (out_last_error) {
                *out_last_error = (err != ERROR_SUCCESS) ? err : ERROR_READ_FAULT;
            }
            out_bytes.clear();
            return false;
        }
        if (read_now == 0) {
            break;
        }
        if (static_cast<size_t>(read_now) > max_bytes - out_bytes.size()) {
            if (out_last_error) {
                *out_last_error = ERROR_FILE_TOO_LARGE;
            }
            out_bytes.clear();
            return false;
        }
        out_bytes.append(chunk, static_cast<size_t>(read_now));
    }

    return true;
}

bool WriteAllBytesAtomic(const std::wstring& path, const std::string& bytes) {
    if (path.empty()) return false;
    std::wstring parent = GetParentDir(path);
    if (!parent.empty()) {
        EnsureDirExists(parent);
    }

    static std::atomic<uint32_t> s_tmp_counter{0};
    HandleGuard file;
    std::wstring tmp_path;
    for (int attempt = 0; attempt < 32; ++attempt) {
        uint32_t seq = s_tmp_counter.fetch_add(1, std::memory_order_relaxed);
        std::wostringstream tmp_oss;
        tmp_oss.imbue(std::locale::classic());
        tmp_oss << path << L".tmp." << GetCurrentProcessId() << L'.' << GetTickCount64() << L'.' << seq;
        tmp_path = tmp_oss.str();

        HANDLE h = CreateFileW(
            tmp_path.c_str(),
            GENERIC_WRITE,
            0,
            nullptr,
            CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL,
            nullptr);
        if (h != INVALID_HANDLE_VALUE) {
            file.Reset(h);
            break;
        }
        if (GetLastError() != ERROR_FILE_EXISTS) {
            return false;
        }
    }
    if (!file.Valid()) {
        return false;
    }

    size_t offset = 0;
    bool ok = true;
    while (offset < bytes.size()) {
        DWORD to_write = static_cast<DWORD>(std::min<size_t>(bytes.size() - offset, 1u << 20));
        DWORD written = 0;
        if (!WriteFile(file.Get(), bytes.data() + offset, to_write, &written, nullptr) || written == 0) {
            ok = false;
            break;
        }
        offset += written;
    }

    if (ok && !FlushFileBuffers(file.Get())) {
        ok = false;
    }
    if (!file.Close()) {
        ok = false;
    }

    if (!ok) {
        DeleteFileW(tmp_path.c_str());
        return false;
    }

    bool moved = false;
    bool cleared_readonly = false;
    DWORD original_readonly_attrs = INVALID_FILE_ATTRIBUTES;
    constexpr int kMaxReplaceAttempts = 5;
    for (int attempt = 0; attempt < kMaxReplaceAttempts; ++attempt) {
        if (MoveFileExW(tmp_path.c_str(), path.c_str(),
                        MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
            moved = true;
            break;
        }
        DWORD err = GetLastError();
        if (err == ERROR_ACCESS_DENIED) {
            DWORD attrs = GetFileAttributesW(path.c_str());
            if (attrs != INVALID_FILE_ATTRIBUTES &&
                (attrs & FILE_ATTRIBUTE_DIRECTORY) == 0 &&
                (attrs & FILE_ATTRIBUTE_READONLY) != 0) {
                DWORD new_attrs = attrs & ~FILE_ATTRIBUTE_READONLY;
                if (new_attrs == 0) {
                    new_attrs = FILE_ATTRIBUTE_NORMAL;
                }
                if (SetFileAttributesW(path.c_str(), new_attrs)) {
                    if (!cleared_readonly) {
                        cleared_readonly = true;
                        original_readonly_attrs = attrs;
                    }
                    if (MoveFileExW(tmp_path.c_str(), path.c_str(),
                                    MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
                        moved = true;
                        break;
                    }
                    err = GetLastError();
                }
            }
        }
        if (err != ERROR_SHARING_VIOLATION && err != ERROR_ACCESS_DENIED) {
            break;
        }
        if (attempt + 1 < kMaxReplaceAttempts) {
            Sleep(25);
        }
    }
    if (!moved) {
        if (cleared_readonly && original_readonly_attrs != INVALID_FILE_ATTRIBUTES) {
            SetFileAttributesW(path.c_str(), original_readonly_attrs);
        }
        DeleteFileW(tmp_path.c_str());
        return false;
    }
    return true;
}

std::string TrimAscii(const std::string& s) {
    size_t start = 0;
    while (start < s.size() && (s[start] == ' ' || s[start] == '\t' || s[start] == '\r' || s[start] == '\n')) {
        ++start;
    }
    size_t end = s.size();
    while (end > start && (s[end - 1] == ' ' || s[end - 1] == '\t' || s[end - 1] == '\r' || s[end - 1] == '\n')) {
        --end;
    }
    return s.substr(start, end - start);
}

std::string ToLowerAscii(std::string s) {
    for (char& c : s) {
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    }
    return s;
}

wchar_t ToLowerAsciiWide(wchar_t c) {
    if (c >= L'A' && c <= L'Z') {
        return static_cast<wchar_t>(c - L'A' + L'a');
    }
    return c;
}

bool EndsWithIcoInsensitive(const std::wstring& s) {
    if (s.size() < 4) return false;
    const size_t n = s.size();
    return s[n - 4] == L'.' &&
           ToLowerAsciiWide(s[n - 3]) == L'i' &&
           ToLowerAsciiWide(s[n - 2]) == L'c' &&
           ToLowerAsciiWide(s[n - 1]) == L'o';
}

bool IsWindowsReservedDeviceName(const std::wstring& name) {
    size_t dot = name.find(L'.');
    std::wstring stem = (dot == std::wstring::npos) ? name : name.substr(0, dot);
    while (!stem.empty() && stem.back() == L' ') {
        stem.pop_back();
    }
    if (stem.size() < 3 || stem.size() > 4) {
        return false;
    }
    std::wstring upper;
    upper.reserve(stem.size());
    for (wchar_t ch : stem) {
        if (ch >= L'a' && ch <= L'z') {
            upper.push_back(static_cast<wchar_t>(ch - L'a' + L'A'));
        } else {
            upper.push_back(ch);
        }
    }
    if (upper == L"CON" || upper == L"PRN" || upper == L"AUX" || upper == L"NUL") {
        return true;
    }
    if (upper.size() == 4 &&
        (upper.compare(0, 3, L"COM") == 0 || upper.compare(0, 3, L"LPT") == 0)) {
        const wchar_t c = upper[3];
        if ((c >= L'0' && c <= L'9') ||
            c == L'\u00B9' || c == L'\u00B2' || c == L'\u00B3') {
            return true;
        }
    }
    return false;
}

bool IsSafeIconFileName(const std::wstring& name) {
    if (name.empty() || name.front() == L'.') return false;
    if (name.find(L"..") != std::wstring::npos) return false;
    if (name.back() == L' ' || name.back() == L'.') return false;
    for (wchar_t ch : name) {
        if (ch == L'/' || ch == L'\\' || ch == L':' ||
            ch == L'*' || ch == L'?' || ch == L'"' ||
            ch == L'<' || ch == L'>' || ch == L'|' ||
            static_cast<unsigned int>(ch) < 0x20u) {
            return false;
        }
    }
    if (IsWindowsReservedDeviceName(name)) {
        return false;
    }
    return true;
}

bool ParseIntStrict(const std::string& s, int& out_val) {
    if (s.empty()) return false;
    size_t idx = 0;
    if (s[0] == '-') {
        if (s.size() == 1) return false;
        idx = 1;
    }
    for (; idx < s.size(); ++idx) {
        if (s[idx] < '0' || s[idx] > '9') return false;
    }
    char* end_ptr = nullptr;
    errno = 0;
    long v = std::strtol(s.c_str(), &end_ptr, 10);
    if (errno == ERANGE || end_ptr != s.c_str() + s.size()) return false;
    if (v < INT_MIN || v > INT_MAX) return false;
    out_val = static_cast<int>(v);
    return true;
}

bool ParseInt64Strict(const std::string& s, int64_t& out_val) {
    if (s.empty()) return false;
    size_t idx = 0;
    if (s[0] == '-') {
        if (s.size() == 1) return false;
        idx = 1;
    }
    for (; idx < s.size(); ++idx) {
        if (s[idx] < '0' || s[idx] > '9') return false;
    }
    char* end_ptr = nullptr;
    errno = 0;
    long long v = std::strtoll(s.c_str(), &end_ptr, 10);
    if (errno == ERANGE || end_ptr != s.c_str() + s.size()) return false;
    out_val = static_cast<int64_t>(v);
    return true;
}

bool ParseGameIdStrict(const std::string& s, int& out_id) {
    if (s.empty() || s[0] == '0') return false;
    for (char c : s) {
        if (c < '0' || c > '9') return false;
    }
    int v = 0;
    if (!ParseIntStrict(s, v) || v <= 0) return false;
    out_id = v;
    return true;
}

bool IsValidUtf8Strict(const char* data, size_t len) {
    if (len == 0) return true;
    if (!data) return false;
    size_t i = 0;
    while (i < len) {
        unsigned char c0 = static_cast<unsigned char>(data[i]);
        if (c0 <= 0x7Fu) {
            ++i;
        } else if (c0 >= 0xC2u && c0 <= 0xDFu) {
            if (len - i < 2) return false;
            unsigned char c1 = static_cast<unsigned char>(data[i + 1]);
            if ((c1 & 0xC0u) != 0x80u) return false;
            i += 2;
        } else if (c0 >= 0xE0u && c0 <= 0xEFu) {
            if (len - i < 3) return false;
            unsigned char c1 = static_cast<unsigned char>(data[i + 1]);
            unsigned char c2 = static_cast<unsigned char>(data[i + 2]);
            if ((c1 & 0xC0u) != 0x80u || (c2 & 0xC0u) != 0x80u) return false;
            if (c0 == 0xE0u && c1 < 0xA0u) return false;   // Overlong 3-byte
            if (c0 == 0xEDu && c1 >= 0xA0u) return false;  // UTF-16 surrogates U+D800..U+DFFF
            i += 3;
        } else if (c0 >= 0xF0u && c0 <= 0xF4u) {
            if (len - i < 4) return false;
            unsigned char c1 = static_cast<unsigned char>(data[i + 1]);
            unsigned char c2 = static_cast<unsigned char>(data[i + 2]);
            unsigned char c3 = static_cast<unsigned char>(data[i + 3]);
            if ((c1 & 0xC0u) != 0x80u || (c2 & 0xC0u) != 0x80u || (c3 & 0xC0u) != 0x80u) {
                return false;
            }
            if (c0 == 0xF0u && c1 < 0x90u) return false;   // Overlong 4-byte
            if (c0 == 0xF4u && c1 > 0x8Fu) return false;   // Codepoints > U+10FFFF
            i += 4;
        } else {
            return false;
        }
    }
    return true;
}

bool TryUtf8ToWideStrict(const std::string& s, std::wstring& out) {
    out.clear();
    if (s.empty()) return true;
    if (s.size() > static_cast<size_t>(INT_MAX)) return false;
    int needed = MultiByteToWideChar(
        CP_UTF8, MB_ERR_INVALID_CHARS, s.data(), static_cast<int>(s.size()), nullptr, 0);
    if (needed <= 0) return false;
    std::wstring buf(static_cast<size_t>(needed), L'\0');
    int written = MultiByteToWideChar(
        CP_UTF8, MB_ERR_INVALID_CHARS, s.data(), static_cast<int>(s.size()), &buf[0], needed);
    if (written <= 0) return false;
    out = std::move(buf);
    return true;
}

std::wstring Utf8OrGbkToWide(const std::string& s) {
    std::wstring out;
    if (TryUtf8ToWideStrict(s, out)) {
        return out;
    }
    return GbkToWide(s);
}

bool TryGbkToWideStrict(const std::string& s, std::wstring& out) {
    out.clear();
    if (s.empty()) return true;
    if (s.size() > static_cast<size_t>(INT_MAX)) return false;
    int needed = MultiByteToWideChar(
        kCodePageGbk, MB_ERR_INVALID_CHARS, s.data(), static_cast<int>(s.size()), nullptr, 0);
    if (needed <= 0) return false;
    std::wstring buf(static_cast<size_t>(needed), L'\0');
    int written = MultiByteToWideChar(
        kCodePageGbk, MB_ERR_INVALID_CHARS, s.data(), static_cast<int>(s.size()), &buf[0], needed);
    if (written <= 0) return false;
    out = std::move(buf);
    return true;
}

bool TryWideToGbkLossless(const std::wstring& w, std::string& out) {
    out.clear();
    if (w.empty()) return true;
    if (w.size() > static_cast<size_t>(INT_MAX)) return false;
    BOOL used_default = FALSE;
    int needed = WideCharToMultiByte(
        kCodePageGbk, WC_NO_BEST_FIT_CHARS, w.data(), static_cast<int>(w.size()),
        nullptr, 0, nullptr, &used_default);
    if (needed <= 0 || used_default) return false;
    std::string buf(static_cast<size_t>(needed), '\0');
    used_default = FALSE;
    int written = WideCharToMultiByte(
        kCodePageGbk, WC_NO_BEST_FIT_CHARS, w.data(), static_cast<int>(w.size()),
        &buf[0], needed, nullptr, &used_default);
    if (written <= 0 || used_default) return false;
    out = std::move(buf);
    return true;
}

bool HasControlBytes(const std::string& s) {
    for (unsigned char c : s) {
        if (c < 0x20 || c == 0x7F) return true;
    }
    return false;
}

bool IsPurePrintableAscii(const std::wstring& w) {
    for (wchar_t ch : w) {
        if (ch < L' ' || ch > L'~') {
            return false;
        }
    }
    return true;
}

bool HasNonAsciiBytes(const std::string& s) {
    for (unsigned char c : s) {
        if (c >= 0x80) return true;
    }
    return false;
}

bool IsAllAsciiDigits(const std::string& s) {
    if (s.empty()) return false;
    for (char c : s) {
        if (c < '0' || c > '9') return false;
    }
    return true;
}

bool HasInvalidDecodedWideChars(const std::wstring& w) {
    for (wchar_t ch : w) {
        unsigned int u = static_cast<unsigned int>(ch);
        if (u < 0x20u || u == 0x7Fu || u == 0xFFFDu || (u >= 0xE000u && u <= 0xF8FFu)) {
            return true;
        }
    }
    return false;
}

constexpr const char* kPlainNamePrefix = "utf8:";
constexpr size_t kPlainNamePrefixLen = 5;

std::wstring DecodePlainGameName(const std::string& raw) {
    return Utf8ToWide(raw);
}

std::wstring DecodeGameName(const std::string& raw) {
    if (raw.empty()) {
        return {};
    }

    // Explicit plain UTF-8 prefix bypasses Base64 heuristics for lossless roundtrip
    // (e.g., 8-char ASCII names like "Terraria", "Palworld", "RimWorld" or prefixed literals).
    if (raw.size() >= kPlainNamePrefixLen &&
        raw.compare(0, kPlainNamePrefixLen, kPlainNamePrefix) == 0) {
        return DecodePlainGameName(raw.substr(kPlainNamePrefixLen));
    }

    // Only attempt Base64 decoding when the string matches data.json Base64 conventions;
    // avoid misinterpreting plain ASCII names (e.g., "LOL", "Game", "4399", "12345678") as Base64.
    const bool has_b64_marker = (raw.find_first_of("=+/") != std::string::npos);
    const bool eligible_b64 =
        !IsAllAsciiDigits(raw) &&
        ((raw.size() >= 8) || (raw.size() == 4 && has_b64_marker));

    if (eligible_b64) {
        std::string decoded = Base64Decode(raw);
        if (!decoded.empty() && !HasControlBytes(decoded) &&
            (has_b64_marker || HasNonAsciiBytes(decoded))) {
            std::wstring wide_gbk;
            if (TryGbkToWideStrict(decoded, wide_gbk) && !wide_gbk.empty() &&
                !HasInvalidDecodedWideChars(wide_gbk)) {
                return wide_gbk;
            }
            std::wstring wide_utf8;
            if (TryUtf8ToWideStrict(decoded, wide_utf8) && !wide_utf8.empty() &&
                !HasInvalidDecodedWideChars(wide_utf8)) {
                return wide_utf8;
            }
        }
    }

    return DecodePlainGameName(raw);
}

std::string EncodeGameName(const GameEntry& entry) {
    if (entry.name.empty()) {
        return {};
    }
    if (IsPurePrintableAscii(entry.name)) {
        std::string plain = WideToUtf8(entry.name);
        if (DecodeGameName(plain) == entry.name) {
            return plain;
        }
        return std::string(kPlainNamePrefix) + plain;
    }
    if (!entry.raw_name_b64.empty()) {
        if (IsValidUtf8Strict(entry.raw_name_b64.data(), entry.raw_name_b64.size()) &&
            DecodeGameName(entry.raw_name_b64) == entry.name) {
            return entry.raw_name_b64;
        }
    }
    std::string gbk;
    if (TryWideToGbkLossless(entry.name, gbk)) {
        std::string encoded = Base64Encode(gbk);
        if (DecodeGameName(encoded) == entry.name) {
            return encoded;
        }
    }
    std::string utf8 = WideToUtf8(entry.name);
    if (DecodeGameName(utf8) == entry.name) {
        return utf8;
    }
    return std::string(kPlainNamePrefix) + utf8;
}

bool IsKnownGameField(const std::string& key) {
    return key == "name" || key == "URL" || key == "realURL" || key == "src" ||
           key == "type" || key == "width" || key == "height" ||
           key == "iconFile" || key == "bbsID";
}

// ============================================================================
// Lightweight RFC 8259 JSON Value, Parser & Serializer
// ============================================================================

struct JsonValue {
    enum class Type { Null, Bool, Int, Double, String, Array, Object };

    using ArrayStorage = std::vector<JsonValue>;
    using ObjectEntriesStorage = std::vector<std::pair<std::string, JsonValue>>;
    struct ObjectStorage {
        ObjectEntriesStorage entries;
        std::unordered_map<std::string, size_t> index;
    };

    Type type = Type::Null;
    bool bool_val = false;
    int64_t int_val = 0;
    double double_val = 0.0;
    std::string str_val;
    std::unique_ptr<ArrayStorage> arr_val;
    std::unique_ptr<ObjectStorage> obj_val;

    static JsonValue MakeNull() { return JsonValue{}; }
    static JsonValue MakeBool(bool b) {
        JsonValue v;
        v.type = Type::Bool;
        v.bool_val = b;
        return v;
    }
    static JsonValue MakeInt(int64_t n) {
        JsonValue v;
        v.type = Type::Int;
        v.int_val = n;
        v.double_val = static_cast<double>(n);
        return v;
    }
    static JsonValue MakeDouble(double d) {
        JsonValue v;
        v.type = Type::Double;
        v.double_val = d;
        return v;
    }
    static JsonValue MakeString(std::string s) {
        JsonValue v;
        v.type = Type::String;
        v.str_val = std::move(s);
        return v;
    }
    static JsonValue MakeArray() {
        JsonValue v;
        v.type = Type::Array;
        return v;
    }
    static JsonValue MakeObject() {
        JsonValue v;
        v.type = Type::Object;
        return v;
    }

    void ReserveArray(size_t count) {
        if (type != Type::Array || count == 0) return;
        if (!arr_val) {
            arr_val = std::make_unique<ArrayStorage>();
        }
        arr_val->reserve(count);
    }

    void PushBack(JsonValue val) {
        if (type != Type::Array) return;
        if (!arr_val) {
            arr_val = std::make_unique<ArrayStorage>();
        }
        arr_val->push_back(std::move(val));
    }

    const ArrayStorage& Array() const {
        static const ArrayStorage kEmptyArray;
        return arr_val ? *arr_val : kEmptyArray;
    }

    const ObjectEntriesStorage& ObjectEntries() const {
        static const ObjectEntriesStorage kEmptyEntries;
        return obj_val ? obj_val->entries : kEmptyEntries;
    }

    void ReserveObject(size_t count) {
        if (type != Type::Object || count == 0) return;
        if (!obj_val) {
            obj_val = std::make_unique<ObjectStorage>();
        }
        obj_val->entries.reserve(count);
        obj_val->index.reserve(count);
    }

    const JsonValue* Find(const std::string& key) const {
        if (type != Type::Object || !obj_val) return nullptr;
        auto it = obj_val->index.find(key);
        if (it == obj_val->index.end() || it->second >= obj_val->entries.size()) return nullptr;
        return &obj_val->entries[it->second].second;
    }

    void Set(const std::string& key, JsonValue val) {
        if (type != Type::Object) return;
        if (!obj_val) {
            obj_val = std::make_unique<ObjectStorage>();
        }
        auto it = obj_val->index.find(key);
        if (it != obj_val->index.end() && it->second < obj_val->entries.size()) {
            obj_val->entries[it->second].second = std::move(val);
            return;
        }
        size_t idx = obj_val->entries.size();
        obj_val->entries.emplace_back(key, std::move(val));
        obj_val->index.emplace(obj_val->entries[idx].first, idx);
    }

    bool AsInt(int& out) const {
        if (type == Type::Int) {
            if (int_val < INT_MIN || int_val > INT_MAX) {
                return false;
            }
            out = static_cast<int>(int_val);
            return true;
        }
        if (type == Type::Double) {
            if (!std::isfinite(double_val) ||
                std::trunc(double_val) != double_val ||
                double_val < static_cast<double>(INT_MIN) ||
                double_val > static_cast<double>(INT_MAX)) {
                return false;
            }
            out = static_cast<int>(double_val);
            return true;
        }
        if (type == Type::String) {
            return ParseIntStrict(TrimAscii(str_val), out);
        }
        return false;
    }

    bool AsInt64(int64_t& out) const {
        if (type == Type::Int) {
            out = int_val;
            return true;
        }
        if (type == Type::Double) {
            // Exact IEEE-754 double integer range [-2^53, 2^53] prevents float-to-int64 UB.
            constexpr double kMaxExactDoubleInt = 9007199254740992.0;
            if (!std::isfinite(double_val) ||
                std::trunc(double_val) != double_val ||
                double_val < -kMaxExactDoubleInt ||
                double_val > kMaxExactDoubleInt) {
                return false;
            }
            out = static_cast<int64_t>(double_val);
            return true;
        }
        if (type == Type::String) {
            return ParseInt64Strict(TrimAscii(str_val), out);
        }
        return false;
    }
};

class JsonParser {
public:
    explicit JsonParser(const std::string& input) : src_(input), pos_(0) {
        // Strip UTF-8 BOM if present
        if (src_.size() >= 3 &&
            static_cast<unsigned char>(src_[0]) == 0xEF &&
            static_cast<unsigned char>(src_[1]) == 0xBB &&
            static_cast<unsigned char>(src_[2]) == 0xBF) {
            pos_ = 3;
        }
    }

    bool Parse(JsonValue& out) {
        node_count_ = 0;
        SkipWhitespace();
        if (!ParseValue(out, 0)) return false;
        SkipWhitespace();
        return pos_ == src_.size();
    }

private:
    const std::string& src_;
    size_t pos_;
    size_t node_count_ = 0;

    bool ConsumeNodeBudget() noexcept {
        if (node_count_ >= kMaxJsonNodes) {
            return false;
        }
        ++node_count_;
        return true;
    }

    void SkipWhitespace() {
        while (pos_ < src_.size()) {
            char c = src_[pos_];
            if (c == ' ' || c == '\t' || c == '\r' || c == '\n') {
                ++pos_;
            } else {
                break;
            }
        }
    }

    bool ParseValue(JsonValue& out, int depth) {
        if (depth > kMaxJsonDepth || !ConsumeNodeBudget()) return false;
        SkipWhitespace();
        if (pos_ >= src_.size()) return false;

        char c = src_[pos_];
        if (c == '{') return ParseObject(out, depth + 1);
        if (c == '[') return ParseArray(out, depth + 1);
        if (c == '"') {
            std::string s;
            if (!ParseString(s)) return false;
            out = JsonValue::MakeString(std::move(s));
            return true;
        }
        if (c == 't') return ParseLiteral("true", JsonValue::MakeBool(true), out);
        if (c == 'f') return ParseLiteral("false", JsonValue::MakeBool(false), out);
        if (c == 'n') return ParseLiteral("null", JsonValue::MakeNull(), out);
        if (c == '-' || (c >= '0' && c <= '9')) return ParseNumber(out);
        return false;
    }

    bool ParseLiteral(const char* lit, JsonValue val, JsonValue& out) {
        size_t len = std::strlen(lit);
        if (pos_ > src_.size() || src_.size() - pos_ < len) return false;
        if (src_.compare(pos_, len, lit) != 0) return false;
        pos_ += len;
        out = std::move(val);
        return true;
    }

    bool ParseHex4(uint32_t& code) {
        if (pos_ > src_.size() || src_.size() - pos_ < 4) return false;
        code = 0;
        for (int i = 0; i < 4; ++i) {
            char c = src_[pos_++];
            code <<= 4;
            if (c >= '0' && c <= '9') code |= static_cast<uint32_t>(c - '0');
            else if (c >= 'a' && c <= 'f') code |= static_cast<uint32_t>(c - 'a' + 10);
            else if (c >= 'A' && c <= 'F') code |= static_cast<uint32_t>(c - 'A' + 10);
            else return false;
        }
        return true;
    }

    static void AppendUtf8CodePoint(std::string& out, uint32_t cp) {
        if (cp <= 0x7F) {
            out.push_back(static_cast<char>(cp));
        } else if (cp <= 0x7FF) {
            out.push_back(static_cast<char>(0xC0 | ((cp >> 6) & 0x1F)));
            out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
        } else if (cp <= 0xFFFF) {
            out.push_back(static_cast<char>(0xE0 | ((cp >> 12) & 0x0F)));
            out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
            out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
        } else if (cp <= 0x10FFFF) {
            out.push_back(static_cast<char>(0xF0 | ((cp >> 18) & 0x07)));
            out.push_back(static_cast<char>(0x80 | ((cp >> 12) & 0x3F)));
            out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
            out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
        }
    }

    bool ParseString(std::string& out) {
        if (pos_ >= src_.size() || src_[pos_] != '"') return false;
        ++pos_;
        out.clear();

        while (pos_ < src_.size()) {
            char c = src_[pos_++];
            if (c == '"') {
                return true;
            }
            if (static_cast<unsigned char>(c) < 0x20) {
                return false;
            }
            if (c == '\\') {
                if (pos_ >= src_.size()) return false;
                char esc = src_[pos_++];
                switch (esc) {
                    case '"': out.push_back('"'); break;
                    case '\\': out.push_back('\\'); break;
                    case '/': out.push_back('/'); break;
                    case 'b': out.push_back('\b'); break;
                    case 'f': out.push_back('\f'); break;
                    case 'n': out.push_back('\n'); break;
                    case 'r': out.push_back('\r'); break;
                    case 't': out.push_back('\t'); break;
                    case 'u': {
                        uint32_t cp = 0;
                        if (!ParseHex4(cp)) return false;
                        if (cp == 0) {
                            // Reject embedded NUL (\u0000) so deserialized strings match Win32 C-string views
                            return false;
                        }
                        if (cp >= 0xD800 && cp <= 0xDBFF) {
                            // High surrogate: expect \uXXXX low surrogate
                            if (pos_ <= src_.size() && src_.size() - pos_ >= 2 && src_[pos_] == '\\' && src_[pos_ + 1] == 'u') {
                                pos_ += 2;
                                uint32_t low = 0;
                                if (!ParseHex4(low)) return false;
                                if (low >= 0xDC00 && low <= 0xDFFF) {
                                    cp = 0x10000 + (((cp - 0xD800) << 10) | (low - 0xDC00));
                                } else {
                                    return false;
                                }
                            } else {
                                return false;
                            }
                        } else if (cp >= 0xDC00 && cp <= 0xDFFF) {
                            return false;
                        }
                        AppendUtf8CodePoint(out, cp);
                        break;
                    }
                    default:
                        return false;
                }
            } else {
                out.push_back(c);
            }
        }
        return false;
    }

    bool ParseNumber(JsonValue& out) {
        size_t start = pos_;
        bool is_float = false;

        if (src_[pos_] == '-') ++pos_;
        if (pos_ >= src_.size()) return false;

        if (src_[pos_] == '0') {
            ++pos_;
        } else if (src_[pos_] >= '1' && src_[pos_] <= '9') {
            while (pos_ < src_.size() && src_[pos_] >= '0' && src_[pos_] <= '9') ++pos_;
        } else {
            return false;
        }

        if (pos_ < src_.size() && src_[pos_] == '.') {
            is_float = true;
            ++pos_;
            if (pos_ >= src_.size() || src_[pos_] < '0' || src_[pos_] > '9') return false;
            while (pos_ < src_.size() && src_[pos_] >= '0' && src_[pos_] <= '9') ++pos_;
        }

        if (pos_ < src_.size() && (src_[pos_] == 'e' || src_[pos_] == 'E')) {
            is_float = true;
            ++pos_;
            if (pos_ < src_.size() && (src_[pos_] == '+' || src_[pos_] == '-')) ++pos_;
            if (pos_ >= src_.size() || src_[pos_] < '0' || src_[pos_] > '9') return false;
            while (pos_ < src_.size() && src_[pos_] >= '0' && src_[pos_] <= '9') ++pos_;
        }

        std::string token = src_.substr(start, pos_ - start);
        if (!is_float) {
            char* end_ptr = nullptr;
            errno = 0;
            long long val = std::strtoll(token.c_str(), &end_ptr, 10);
            if (errno == 0 && end_ptr == token.c_str() + token.size()) {
                out = JsonValue::MakeInt(static_cast<int64_t>(val));
                return true;
            }
        }

        double dval = 0.0;
        if (!ParseDoubleClassic(token, dval)) {
            return false;
        }
        out = JsonValue::MakeDouble(dval);
        return true;
    }

    bool ParseArray(JsonValue& out, int depth) {
        ++pos_; // skip '['
        out = JsonValue::MakeArray();
        SkipWhitespace();
        if (pos_ < src_.size() && src_[pos_] == ']') {
            ++pos_;
            return true;
        }
        while (true) {
            JsonValue elem;
            if (!ParseValue(elem, depth)) return false;
            out.PushBack(std::move(elem));
            SkipWhitespace();
            if (pos_ >= src_.size()) return false;
            if (src_[pos_] == ',') {
                ++pos_;
                continue;
            }
            if (src_[pos_] == ']') {
                ++pos_;
                return true;
            }
            return false;
        }
    }

    bool ParseObject(JsonValue& out, int depth) {
        ++pos_; // skip '{'
        out = JsonValue::MakeObject();
        SkipWhitespace();
        if (pos_ < src_.size() && src_[pos_] == '}') {
            ++pos_;
            return true;
        }
        while (true) {
            SkipWhitespace();
            std::string key;
            if (!ParseString(key)) return false;
            SkipWhitespace();
            if (pos_ >= src_.size() || src_[pos_] != ':') return false;
            ++pos_;
            JsonValue val;
            if (!ParseValue(val, depth)) return false;
            out.Set(key, std::move(val));
            SkipWhitespace();
            if (pos_ >= src_.size()) return false;
            if (src_[pos_] == ',') {
                ++pos_;
                continue;
            }
            if (src_[pos_] == '}') {
                ++pos_;
                return true;
            }
            return false;
        }
    }
};

void SerializeJsonString(const std::string& s, std::string& out) {
    out.push_back('"');
    for (unsigned char c : s) {
        switch (c) {
            case '\0':
                // Skip embedded NUL to stay strictly symmetric with JsonParser::ParseString
                // (which rejects \u0000), preventing unreloadable JSON output.
                break;
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    static constexpr char kHex[] = "0123456789abcdef";
                    out += "\\u00";
                    out.push_back(kHex[(c >> 4) & 0x0F]);
                    out.push_back(kHex[c & 0x0F]);
                } else {
                    out.push_back(static_cast<char>(c));
                }
                break;
        }
    }
    out.push_back('"');
}

void SerializeJsonValue(const JsonValue& v, std::string& out) {
    switch (v.type) {
        case JsonValue::Type::Null:
            out += "null";
            break;
        case JsonValue::Type::Bool:
            out += (v.bool_val ? "true" : "false");
            break;
        case JsonValue::Type::Int:
            out += std::to_string(v.int_val);
            break;
        case JsonValue::Type::Double: {
            if (!std::isfinite(v.double_val)) {
                out += "null";
            } else {
                std::ostringstream oss;
                oss.imbue(std::locale::classic());
                oss.precision(std::numeric_limits<double>::max_digits10);
                oss << v.double_val;
                out += oss.str();
            }
            break;
        }
        case JsonValue::Type::String:
            SerializeJsonString(v.str_val, out);
            break;
        case JsonValue::Type::Array: {
            const auto& arr = v.Array();
            out.push_back('[');
            for (size_t i = 0; i < arr.size(); ++i) {
                if (i > 0) out.push_back(',');
                SerializeJsonValue(arr[i], out);
            }
            out.push_back(']');
            break;
        }
        case JsonValue::Type::Object: {
            const auto& entries = v.ObjectEntries();
            out.push_back('{');
            for (size_t i = 0; i < entries.size(); ++i) {
                if (i > 0) out.push_back(',');
                SerializeJsonString(entries[i].first, out);
                out.push_back(':');
                SerializeJsonValue(entries[i].second, out);
            }
            out.push_back('}');
            break;
        }
    }
}

std::vector<int> ReconcileCatalogOrder(
    const std::vector<int>& raw_order,
    const std::map<int, GameEntry>& games) {
    std::vector<int> reconciled;
    reconciled.reserve(games.size());
    std::unordered_set<int> seen;
    seen.reserve(games.size());

    for (int id : raw_order) {
        if (id > 0 && games.find(id) != games.end() && seen.insert(id).second) {
            reconciled.push_back(id);
        }
    }
    for (const auto& kv : games) {
        if (kv.first > 0 && seen.insert(kv.first).second) {
            reconciled.push_back(kv.first);
        }
    }
    return reconciled;
}

bool NormalizeCatalogJsonToUtf8(
    const std::string& raw,
    const std::string*& out_utf8_view,
    std::string& out_converted_utf8,
    bool* out_was_non_utf8 = nullptr) {
    out_utf8_view = nullptr;
    out_converted_utf8.clear();
    if (out_was_non_utf8) {
        *out_was_non_utf8 = false;
    }

    size_t bom_len = 0;
    if (raw.size() >= 3 &&
        static_cast<unsigned char>(raw[0]) == 0xEF &&
        static_cast<unsigned char>(raw[1]) == 0xBB &&
        static_cast<unsigned char>(raw[2]) == 0xBF) {
        bom_len = 3;
    }

    if (IsValidUtf8Strict(raw.data() + bom_len, raw.size() - bom_len)) {
        out_utf8_view = &raw;
        return true;
    }

    std::wstring wide_gbk;
    if (bom_len > 0) {
        std::string stripped = raw.substr(bom_len);
        if (!TryGbkToWideStrict(stripped, wide_gbk)) {
            return false;
        }
    } else {
        if (!TryGbkToWideStrict(raw, wide_gbk)) {
            return false;
        }
    }

    std::string utf8 = WideToUtf8(wide_gbk);
    if (!wide_gbk.empty() && utf8.empty()) {
        return false;
    }

    out_converted_utf8 = std::move(utf8);
    out_utf8_view = &out_converted_utf8;
    if (out_was_non_utf8) {
        *out_was_non_utf8 = true;
    }
    return true;
}

bool ParseGameCatalogBytes(
    const std::string& raw,
    GameCatalog& out_catalog,
    bool* out_was_non_utf8 = nullptr) {
    const std::string* normalized_utf8 = nullptr;
    std::string converted_utf8_storage;
    if (!NormalizeCatalogJsonToUtf8(raw, normalized_utf8, converted_utf8_storage, out_was_non_utf8) ||
        !normalized_utf8) {
        return false;
    }

    JsonValue root;
    JsonParser parser(*normalized_utf8);
    if (!parser.Parse(root) || root.type != JsonValue::Type::Object) {
        return false;
    }

    // Strict JSON schema validation (C-14):
    // 'games' MUST exist and be a JSON Object; if 'config' or 'order' exists, enforce their types.
    const JsonValue* games = root.Find("games");
    if (!games || games->type != JsonValue::Type::Object) {
        return false;
    }

    if (const JsonValue* root_ord = root.Find("order");
        root_ord && root_ord->type != JsonValue::Type::Array) {
        return false;
    }

    GameCatalog parsed;
    std::vector<int> raw_order;
    int64_t parsed_max_id = 0;

    if (const JsonValue* cfg = root.Find("config")) {
        if (cfg->type != JsonValue::Type::Object) {
            return false;
        }
        if (const JsonValue* ord = cfg->Find("order")) {
            if (ord->type != JsonValue::Type::Array) {
                return false;
            }
            const auto& ord_arr = ord->Array();
            raw_order.reserve(ord_arr.size());
            for (const JsonValue& item : ord_arr) {
                int id = 0;
                bool ok_id = false;
                if (item.type == JsonValue::Type::String) {
                    ok_id = ParseGameIdStrict(TrimAscii(item.str_val), id);
                } else {
                    ok_id = item.AsInt(id) && id > 0;
                }
                if (ok_id) {
                    raw_order.push_back(id);
                }
            }
        }
        if (const JsonValue* max_id = cfg->Find("maxID")) {
            int64_t val = 0;
            if (max_id->AsInt64(val) && val >= 0) {
                parsed_max_id = val;
            }
        }
        if (const JsonValue* last_sel = cfg->Find("lastSelectedID")) {
            int val = 0;
            if (last_sel->AsInt(val) && val >= 0) {
                parsed.last_selected_id = val;
            }
        }
    }

    int64_t highest_game_id = 0;
    for (const auto& kv : games->ObjectEntries()) {
        int id = 0;
        if (!ParseGameIdStrict(kv.first, id)) continue;
        if (kv.second.type != JsonValue::Type::Object) continue;

        const JsonValue& g = kv.second;
        GameEntry entry;
        entry.id = id;

        if (const JsonValue* v = g.Find("name"); v && v->type == JsonValue::Type::String) {
            entry.raw_name_b64 = v->str_val;
            entry.name = DecodeGameName(entry.raw_name_b64);
        }

        if (const JsonValue* v = g.Find("URL"); v && v->type == JsonValue::Type::String) {
            entry.url = Utf8ToWide(v->str_val);
        }
        if (const JsonValue* v = g.Find("realURL"); v && v->type == JsonValue::Type::String) {
            entry.real_url = Utf8ToWide(v->str_val);
        }
        if (const JsonValue* v = g.Find("src"); v && v->type == JsonValue::Type::String) {
            entry.src = Utf8ToWide(v->str_val);
        }
        if (const JsonValue* v = g.Find("type")) {
            int t = 1;
            if (v->AsInt(t)) entry.type = t;
        }
        if (const JsonValue* v = g.Find("width")) {
            int w = 950;
            if (v->AsInt(w) && w > 0) entry.width = std::min(w, kMaxGameDimension);
        }
        if (const JsonValue* v = g.Find("height")) {
            int h = 600;
            if (v->AsInt(h) && h > 0) entry.height = std::min(h, kMaxGameDimension);
        }
        if (const JsonValue* v = g.Find("iconFile"); v && v->type == JsonValue::Type::String) {
            entry.icon_file = Utf8ToWide(v->str_val);
        }
        if (const JsonValue* v = g.Find("bbsID")) {
            if (v->type == JsonValue::Type::String) {
                entry.bbs_id = Utf8ToWide(v->str_val);
            } else if (v->type == JsonValue::Type::Int) {
                entry.bbs_id = std::to_wstring(v->int_val);
            }
        }

        // Preserve any unknown fields for lossless round-trip on SaveGameCatalog
        for (const auto& field : g.ObjectEntries()) {
            if (!IsKnownGameField(field.first)) {
                std::string raw_json;
                SerializeJsonValue(field.second, raw_json);
                entry.extra_json_fields.emplace_back(field.first, std::move(raw_json));
            }
        }

        if (static_cast<int64_t>(id) > highest_game_id) {
            highest_game_id = static_cast<int64_t>(id);
        }
        parsed.games[id] = std::move(entry);
    }

    if (parsed_max_id >= static_cast<int64_t>(INT_MAX)) {
        // Avoid pinning max_id at INT_MAX when no entry occupies INT_MAX,
        // preventing signed int overflow on subsequent ID increments.
        parsed.max_id = static_cast<int>(highest_game_id);
    } else {
        parsed.max_id = static_cast<int>(std::max<int64_t>(parsed_max_id, highest_game_id));
    }

    parsed.order = ReconcileCatalogOrder(raw_order, parsed.games);
    if (parsed.last_selected_id < 0 ||
        (parsed.last_selected_id > 0 &&
         parsed.games.find(parsed.last_selected_id) == parsed.games.end())) {
        parsed.last_selected_id = 0;
    }

    out_catalog = std::move(parsed);
    return true;
}

bool ParseBoolSetting(const std::string& raw, bool default_val) {
    std::string lower = ToLowerAscii(TrimAscii(raw));
    if (lower == "1" || lower == "true" || lower == "yes" || lower == "on") return true;
    if (lower == "0" || lower == "false" || lower == "no" || lower == "off") return false;
    return default_val;
}

} // namespace

// ============================================================================
// Path Helpers
// ============================================================================

std::wstring GetExeDir() {
    static const std::wstring s_exe_dir = []() -> std::wstring {
        std::wstring buf(MAX_PATH, L'\0');
        while (true) {
            SetLastError(0);
            DWORD len = GetModuleFileNameW(nullptr, &buf[0], static_cast<DWORD>(buf.size()));
            if (len == 0) return L".";
            if (len < buf.size() - 1 && GetLastError() != ERROR_INSUFFICIENT_BUFFER) {
                buf.resize(len);
                break;
            }
            if (buf.size() >= 32768) {
                buf.resize(len);
                break;
            }
            buf.resize(buf.size() * 2);
        }

        std::wstring dir = GetParentDir(buf);
        return dir.empty() ? L"." : dir;
    }();
    return s_exe_dir;
}

std::wstring GetDataDir() {
    std::wstring exe_dir = GetExeDir();
    std::wstring sub_data = exe_dir;
    if (!sub_data.empty() && sub_data.back() != L'\\' && sub_data.back() != L'/') {
        sub_data.push_back(L'\\');
    }
    sub_data += L"data";

    if (DirExists(sub_data)) {
        return sub_data;
    }

    // Fallback: if data.json sits directly next to the executable
    std::wstring direct_json = exe_dir;
    if (!direct_json.empty() && direct_json.back() != L'\\' && direct_json.back() != L'/') {
        direct_json.push_back(L'\\');
    }
    direct_json += L"data.json";
    if (FileExists(direct_json)) {
        return exe_dir;
    }

    return sub_data;
}

std::wstring GetAppDataDir() {
    auto get_env = [](const wchar_t* name) -> std::wstring {
        constexpr DWORD kMaxEnvPathChars = 32768u;
        DWORD capacity = GetEnvironmentVariableW(name, nullptr, 0);
        if (capacity == 0 || capacity > kMaxEnvPathChars) return {};
        for (int attempt = 0; attempt < 4; ++attempt) {
            std::wstring val(capacity, L'\0');
            DWORD written = GetEnvironmentVariableW(name, &val[0], capacity);
            if (written == 0 || written > kMaxEnvPathChars) {
                return {};
            }
            if (written < capacity) {
                val.resize(written);
                return val;
            }
            capacity = written;
        }
        return {};
    };

    auto strip_trailing_seps = [](std::wstring& path) {
        while (!path.empty() && (path.back() == L'\\' || path.back() == L'/')) {
            path.pop_back();
        }
    };

    std::wstring base = get_env(L"APPDATA");
    strip_trailing_seps(base);
    if (base.empty()) {
        base = get_env(L"LOCALAPPDATA");
        strip_trailing_seps(base);
    }
    if (base.empty()) {
        base = GetDataDir();
        strip_trailing_seps(base);
    }
    if (base.empty()) {
        base = GetExeDir();
        strip_trailing_seps(base);
    }

    if (!base.empty() && base.back() != L'\\' && base.back() != L'/') {
        base.push_back(L'\\');
    }
    std::wstring app_dir = base + L"Clean4399Launcher";
    EnsureDirExists(app_dir);
    return app_dir;
}

// ============================================================================
// Encoding Helpers (Pure Win32 CP_UTF8 / CP 936 GBK & RFC 4648 Base64)
// ============================================================================

std::wstring Utf8ToWide(const std::string& s) {
    std::wstring out;
    if (!TryUtf8ToWideStrict(s, out)) {
        return {};
    }
    return out;
}

std::string WideToUtf8(const std::wstring& w) {
    if (w.empty() || w.size() > static_cast<size_t>(INT_MAX)) return {};
    int needed = WideCharToMultiByte(
        CP_UTF8, 0, w.data(), static_cast<int>(w.size()), nullptr, 0, nullptr, nullptr);
    if (needed <= 0) return {};
    std::string out(static_cast<size_t>(needed), '\0');
    int written = WideCharToMultiByte(
        CP_UTF8, 0, w.data(), static_cast<int>(w.size()), &out[0], needed, nullptr, nullptr);
    if (written <= 0) return {};
    return out;
}

std::wstring GbkToWide(const std::string& s) {
    if (s.empty() || s.size() > static_cast<size_t>(INT_MAX)) return {};
    int needed = MultiByteToWideChar(
        kCodePageGbk, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
    if (needed <= 0) return {};
    std::wstring out(static_cast<size_t>(needed), L'\0');
    int written = MultiByteToWideChar(
        kCodePageGbk, 0, s.data(), static_cast<int>(s.size()), &out[0], needed);
    if (written <= 0) return {};
    return out;
}

std::string WideToGbk(const std::wstring& w) {
    if (w.empty() || w.size() > static_cast<size_t>(INT_MAX)) return {};
    int needed = WideCharToMultiByte(
        kCodePageGbk, 0, w.data(), static_cast<int>(w.size()), nullptr, 0, nullptr, nullptr);
    if (needed <= 0) return {};
    std::string out(static_cast<size_t>(needed), '\0');
    int written = WideCharToMultiByte(
        kCodePageGbk, 0, w.data(), static_cast<int>(w.size()), &out[0], needed, nullptr, nullptr);
    if (written <= 0) return {};
    return out;
}

std::string Base64Encode(const std::string& in) {
    static constexpr char kTable[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

    std::string out;
    const size_t encoded_blocks = (in.size() / 3) + (in.size() % 3 != 0 ? 1u : 0u);
    if (encoded_blocks <= out.max_size() / 4) {
        out.reserve(encoded_blocks * 4);
    }

    size_t i = 0;
    while (in.size() - i >= 3) {
        uint32_t triple =
            (static_cast<uint32_t>(static_cast<unsigned char>(in[i])) << 16) |
            (static_cast<uint32_t>(static_cast<unsigned char>(in[i + 1])) << 8) |
            static_cast<uint32_t>(static_cast<unsigned char>(in[i + 2]));
        out.push_back(kTable[(triple >> 18) & 0x3F]);
        out.push_back(kTable[(triple >> 12) & 0x3F]);
        out.push_back(kTable[(triple >> 6) & 0x3F]);
        out.push_back(kTable[triple & 0x3F]);
        i += 3;
    }

    size_t rem = in.size() - i;
    if (rem == 1) {
        uint32_t b0 = static_cast<unsigned char>(in[i]);
        out.push_back(kTable[(b0 >> 2) & 0x3F]);
        out.push_back(kTable[(b0 & 0x03) << 4]);
        out.push_back('=');
        out.push_back('=');
    } else if (rem == 2) {
        uint32_t b0 = static_cast<unsigned char>(in[i]);
        uint32_t b1 = static_cast<unsigned char>(in[i + 1]);
        out.push_back(kTable[(b0 >> 2) & 0x3F]);
        out.push_back(kTable[((b0 & 0x03) << 4) | ((b1 >> 4) & 0x0F)]);
        out.push_back(kTable[(b1 & 0x0F) << 2]);
        out.push_back('=');
    }

    return out;
}

std::string Base64Decode(const std::string& in) {
    auto decode_char = [](unsigned char c) -> int {
        if (c >= 'A' && c <= 'Z') return c - 'A';
        if (c >= 'a' && c <= 'z') return c - 'a' + 26;
        if (c >= '0' && c <= '9') return c - '0' + 52;
        if (c == '+') return 62;
        if (c == '/') return 63;
        return -1;
    };

    std::string out;
    out.reserve((in.size() / 4) * 3);

    uint32_t accum = 0;
    int bits = 0;
    size_t data_chars = 0;
    size_t pad_chars = 0;

    for (unsigned char c : in) {
        if (c == '\r' || c == '\n') {
            continue;
        }
        if (c == '=') {
            ++pad_chars;
            if (pad_chars > 2) {
                return {};
            }
            continue;
        }
        if (pad_chars > 0) {
            return {};
        }
        int val = decode_char(c);
        if (val < 0) {
            return {};
        }
        ++data_chars;
        accum = (accum << 6) | static_cast<uint32_t>(val);
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            out.push_back(static_cast<char>((accum >> bits) & 0xFF));
        }
    }

    size_t total_chars = data_chars + pad_chars;
    if (total_chars == 0 || (total_chars % 4) != 0) {
        return {};
    }
    if (bits > 0 && (accum & ((1u << bits) - 1u)) != 0) {
        return {};
    }

    return out;
}

// ============================================================================
// Game Catalog (data.json) Load / Save / Restore
// ============================================================================

namespace {

bool LoadGameCatalogUnlocked(const std::wstring& json_path,
                             GameCatalog& out_catalog,
                             DWORD* out_read_error = nullptr) {
    if (out_read_error) {
        *out_read_error = ERROR_SUCCESS;
    }
    std::string raw;
    if (!ReadAllBytes(json_path, raw, out_read_error)) {
        return false;
    }
    return ParseGameCatalogBytes(raw, out_catalog);
}

bool HasValidGameEntryContent(const GameEntry& entry) {
    return !entry.name.empty() ||
           !entry.raw_name_b64.empty() ||
           !entry.url.empty() ||
           !entry.real_url.empty() ||
           !entry.src.empty();
}

bool AllocateSafeGameId(int64_t current_max_id,
                        const std::map<int, GameEntry>& games,
                        int& out_id) {
    int64_t highest = std::max<int64_t>(0, current_max_id);
    for (const auto& kv : games) {
        if (kv.first > 0 && static_cast<int64_t>(kv.first) > highest) {
            highest = static_cast<int64_t>(kv.first);
        }
    }
    if (highest < static_cast<int64_t>(INT_MAX)) {
        const int64_t next_id = highest + 1;
        const int candidate = static_cast<int>(next_id);
        if (candidate > 0 && games.find(candidate) == games.end()) {
            out_id = candidate;
            return true;
        }
    }
    // Fallback when maxID / existing IDs reach INT_MAX: scan for the first unused positive int ID.
    for (int64_t probe = 1; probe <= static_cast<int64_t>(INT_MAX); ++probe) {
        const int candidate = static_cast<int>(probe);
        if (games.find(candidate) == games.end()) {
            out_id = candidate;
            return true;
        }
    }
    return false;
}

void RepairInvalidGameIds(GameCatalog& catalog) {
    std::vector<std::pair<int, GameEntry>> invalid_entries;
    for (auto it = catalog.games.begin(); it != catalog.games.end(); ) {
        if (it->first <= 0) {
            if (HasValidGameEntryContent(it->second)) {
                invalid_entries.emplace_back(it->first, std::move(it->second));
            }
            it = catalog.games.erase(it);
        } else {
            ++it;
        }
    }
    if (invalid_entries.empty()) {
        return;
    }

    int64_t running_max_id = std::max<int64_t>(0, static_cast<int64_t>(catalog.max_id));
    for (const auto& kv : catalog.games) {
        if (kv.first > 0 && static_cast<int64_t>(kv.first) > running_max_id) {
            running_max_id = static_cast<int64_t>(kv.first);
        }
    }

    std::unordered_map<int, int> remapped_ids;
    remapped_ids.reserve(invalid_entries.size());
    for (auto& item : invalid_entries) {
        int new_id = 0;
        if (!AllocateSafeGameId(running_max_id, catalog.games, new_id)) {
            continue;
        }
        item.second.id = new_id;
        catalog.games[new_id] = std::move(item.second);
        remapped_ids[item.first] = new_id;
        if (static_cast<int64_t>(new_id) > running_max_id) {
            running_max_id = static_cast<int64_t>(new_id);
        }
    }

    if (!remapped_ids.empty()) {
        for (int& ord_id : catalog.order) {
            auto map_it = remapped_ids.find(ord_id);
            if (map_it != remapped_ids.end()) {
                ord_id = map_it->second;
            }
        }
        auto sel_it = remapped_ids.find(catalog.last_selected_id);
        if (sel_it != remapped_ids.end()) {
            catalog.last_selected_id = sel_it->second;
        }
        if (running_max_id <= static_cast<int64_t>(INT_MAX)) {
            catalog.max_id = static_cast<int>(running_max_id);
        }
    }
}

GameCatalog MergeGameCatalog(const GameCatalog& disk,
                             const GameCatalog& baseline,
                             const GameCatalog& current) {
    GameCatalog merged;
    std::unordered_set<int> all_ids;
    all_ids.reserve(disk.games.size() + baseline.games.size() + current.games.size());
    for (const auto& kv : disk.games) {
        if (kv.first > 0) all_ids.insert(kv.first);
    }
    for (const auto& kv : baseline.games) {
        if (kv.first > 0) all_ids.insert(kv.first);
    }
    for (const auto& kv : current.games) {
        if (kv.first > 0) all_ids.insert(kv.first);
    }

    std::vector<GameEntry> displaced_disk_entries;
    for (int id : all_ids) {
        const auto cur_it = current.games.find(id);
        const auto base_it = baseline.games.find(id);
        const auto disk_it = disk.games.find(id);
        const bool in_cur = (cur_it != current.games.end());
        const bool in_base = (base_it != baseline.games.end());
        const bool in_disk = (disk_it != disk.games.end());

        if (in_cur) {
            if (!in_base) {
                merged.games[id] = cur_it->second;
                if (in_disk && !GameEntryEquals(cur_it->second, disk_it->second)) {
                    displaced_disk_entries.push_back(disk_it->second);
                }
            } else if (GameEntryEquals(cur_it->second, base_it->second)) {
                if (in_disk) {
                    merged.games[id] = disk_it->second;
                }
            } else {
                merged.games[id] = cur_it->second;
            }
        } else if (!in_base && in_disk) {
            merged.games[id] = disk_it->second;
        }
    }

    std::vector<int> preferred_order =
        (current.order != baseline.order) ? current.order : disk.order;

    int64_t running_max_id = std::max<int64_t>(
        0,
        std::max<int64_t>(static_cast<int64_t>(current.max_id),
                          static_cast<int64_t>(disk.max_id)));
    for (const auto& kv : merged.games) {
        if (kv.first > 0 && static_cast<int64_t>(kv.first) > running_max_id) {
            running_max_id = static_cast<int64_t>(kv.first);
        }
    }

    // Preserve disk-side newly added entries that collided on the same ID with current's newly added entries.
    std::vector<int> displaced_new_ids;
    std::unordered_map<int, int> displaced_id_map;
    if (!displaced_disk_entries.empty()) {
        std::sort(displaced_disk_entries.begin(), displaced_disk_entries.end(),
                  [](const GameEntry& a, const GameEntry& b) { return a.id < b.id; });
        displaced_new_ids.reserve(displaced_disk_entries.size());
        displaced_id_map.reserve(displaced_disk_entries.size());
        for (auto& entry : displaced_disk_entries) {
            const int old_id = entry.id;
            int new_id = 0;
            if (!AllocateSafeGameId(running_max_id, merged.games, new_id)) {
                continue;
            }
            entry.id = new_id;
            merged.games[new_id] = std::move(entry);
            displaced_new_ids.push_back(new_id);
            displaced_id_map[old_id] = new_id;
            if (static_cast<int64_t>(new_id) > running_max_id) {
                running_max_id = static_cast<int64_t>(new_id);
            }
        }
    }

    // Preserve valid newly added/edited entries whose ID overflowed to <= 0 by reallocating a safe positive ID.
    std::unordered_map<int, int> remapped_ids;
    for (const auto& kv : current.games) {
        if (kv.first > 0 || !HasValidGameEntryContent(kv.second)) {
            continue;
        }
        const auto base_it = baseline.games.find(kv.first);
        if (base_it != baseline.games.end() && GameEntryEquals(kv.second, base_it->second)) {
            continue;
        }
        int new_id = 0;
        if (!AllocateSafeGameId(running_max_id, merged.games, new_id)) {
            continue;
        }
        GameEntry repaired = kv.second;
        repaired.id = new_id;
        merged.games[new_id] = std::move(repaired);
        remapped_ids[kv.first] = new_id;
        if (static_cast<int64_t>(new_id) > running_max_id) {
            running_max_id = static_cast<int64_t>(new_id);
        }
    }

    int64_t highest_game_id = 0;
    for (const auto& kv : merged.games) {
        if (kv.first > 0 && static_cast<int64_t>(kv.first) > highest_game_id) {
            highest_game_id = static_cast<int64_t>(kv.first);
        }
    }
    if (running_max_id >= static_cast<int64_t>(INT_MAX)) {
        merged.max_id = static_cast<int>(highest_game_id);
    } else {
        merged.max_id = static_cast<int>(std::max<int64_t>(running_max_id, highest_game_id));
    }

    if (current.last_selected_id != baseline.last_selected_id) {
        merged.last_selected_id = current.last_selected_id;
    } else {
        merged.last_selected_id = disk.last_selected_id;
        if (!displaced_id_map.empty()) {
            auto displaced_it = displaced_id_map.find(merged.last_selected_id);
            if (displaced_it != displaced_id_map.end()) {
                merged.last_selected_id = displaced_it->second;
            }
        }
    }
    if (!remapped_ids.empty()) {
        for (int& ord_id : preferred_order) {
            auto map_it = remapped_ids.find(ord_id);
            if (map_it != remapped_ids.end()) {
                ord_id = map_it->second;
            }
        }
        auto sel_it = remapped_ids.find(merged.last_selected_id);
        if (sel_it != remapped_ids.end()) {
            merged.last_selected_id = sel_it->second;
        }
    }
    if (merged.last_selected_id < 0 ||
        (merged.last_selected_id > 0 &&
         merged.games.find(merged.last_selected_id) == merged.games.end())) {
        merged.last_selected_id = 0;
    }

    if (!displaced_new_ids.empty()) {
        preferred_order.insert(preferred_order.end(),
                               displaced_new_ids.begin(),
                               displaced_new_ids.end());
    }
    merged.order = ReconcileCatalogOrder(preferred_order, merged.games);
    return merged;
}

void NormalizeGameCatalog(GameCatalog& catalog) {
    RepairInvalidGameIds(catalog);

    int64_t highest_game_id = 0;
    for (const auto& kv : catalog.games) {
        if (kv.first > 0 && static_cast<int64_t>(kv.first) > highest_game_id) {
            highest_game_id = static_cast<int64_t>(kv.first);
        }
    }
    const int64_t current_max_id = std::max<int64_t>(0, static_cast<int64_t>(catalog.max_id));
    if (current_max_id >= static_cast<int64_t>(INT_MAX)) {
        catalog.max_id = static_cast<int>(highest_game_id);
    } else {
        catalog.max_id = static_cast<int>(std::max<int64_t>(current_max_id, highest_game_id));
    }

    catalog.order = ReconcileCatalogOrder(catalog.order, catalog.games);
    if (catalog.last_selected_id < 0 ||
        (catalog.last_selected_id > 0 &&
         catalog.games.find(catalog.last_selected_id) == catalog.games.end())) {
        catalog.last_selected_id = 0;
    }
}

bool SaveGameCatalogLocked(const std::wstring& json_path,
                           const GameCatalog& catalog,
                           bool allow_rmw_merge,
                           GameCatalog* out_effective = nullptr) {
    GameCatalog effective_catalog = catalog;
    if (allow_rmw_merge) {
        GameCatalog baseline;
        const bool has_baseline = TryGetCatalogBaseline(json_path, baseline);
        GameCatalog disk_catalog;
        DWORD read_error = ERROR_SUCCESS;
        if (LoadGameCatalogUnlocked(json_path, disk_catalog, &read_error)) {
            if (!has_baseline) {
                return false;
            }
            effective_catalog = MergeGameCatalog(disk_catalog, baseline, catalog);
        } else if (read_error != ERROR_SUCCESS &&
                   read_error != ERROR_FILE_NOT_FOUND &&
                   read_error != ERROR_PATH_NOT_FOUND) {
            return false;
        }
    }

    NormalizeGameCatalog(effective_catalog);

    JsonValue root = JsonValue::MakeObject();

    JsonValue cfg = JsonValue::MakeObject();
    JsonValue order_arr = JsonValue::MakeArray();
    order_arr.ReserveArray(effective_catalog.order.size());
    for (int id : effective_catalog.order) {
        order_arr.PushBack(JsonValue::MakeInt(id));
    }

    cfg.Set("order", std::move(order_arr));
    cfg.Set("maxID", JsonValue::MakeInt(effective_catalog.max_id));
    cfg.Set("lastSelectedID", JsonValue::MakeInt(effective_catalog.last_selected_id));
    root.Set("config", std::move(cfg));

    JsonValue games_obj = JsonValue::MakeObject();
    games_obj.ReserveObject(effective_catalog.games.size());
    for (const auto& kv : effective_catalog.games) {
        if (kv.first <= 0) continue;
        const GameEntry& entry = kv.second;
        JsonValue g = JsonValue::MakeObject();

        g.Set("name", JsonValue::MakeString(EncodeGameName(entry)));

        if (entry.url.empty()) {
            g.Set("URL", JsonValue::MakeNull());
        } else {
            g.Set("URL", JsonValue::MakeString(WideToUtf8(entry.url)));
        }

        if (!entry.real_url.empty()) {
            g.Set("realURL", JsonValue::MakeString(WideToUtf8(entry.real_url)));
        }

        g.Set("type", JsonValue::MakeInt(entry.type));
        g.Set("width", JsonValue::MakeInt(entry.width > 0 ? std::min(entry.width, kMaxGameDimension) : 950));
        g.Set("height", JsonValue::MakeInt(entry.height > 0 ? std::min(entry.height, kMaxGameDimension) : 600));

        if (!entry.icon_file.empty()) {
            g.Set("iconFile", JsonValue::MakeString(WideToUtf8(entry.icon_file)));
        }

        g.Set("src", JsonValue::MakeString(WideToUtf8(entry.src)));

        if (!entry.bbs_id.empty()) {
            g.Set("bbsID", JsonValue::MakeString(WideToUtf8(entry.bbs_id)));
        }

        // Preserve unknown JSON fields from round-trip load
        for (const auto& extra : entry.extra_json_fields) {
            if (extra.first.empty() || IsKnownGameField(extra.first) || g.Find(extra.first) != nullptr) {
                continue;
            }
            JsonValue extra_val;
            JsonParser extra_parser(extra.second);
            if (extra_parser.Parse(extra_val)) {
                g.Set(extra.first, std::move(extra_val));
            } else {
                g.Set(extra.first, JsonValue::MakeString(extra.second));
            }
        }

        games_obj.Set(std::to_string(kv.first), std::move(g));
    }
    root.Set("games", std::move(games_obj));

    std::string serialized;
    serialized.reserve(4096);
    SerializeJsonValue(root, serialized);

    if (!WriteAllBytesAtomic(json_path, serialized)) {
        return false;
    }

    if (allow_rmw_merge && !out_effective) {
        StoreCatalogBaseline(json_path, catalog);
    } else {
        StoreCatalogBaseline(json_path, effective_catalog);
        if (out_effective) {
            *out_effective = std::move(effective_catalog);
        }
    }
    return true;
}

bool LoadAppSettingsUnlocked(const std::wstring& ini_path,
                             AppSettings& out_settings,
                             DWORD* out_last_error = nullptr) {
    std::string raw;
    if (!ReadAllBytes(ini_path, raw, out_last_error)) {
        return false;
    }

    AppSettings parsed;

    size_t start = 0;
    if (raw.size() >= 3 &&
        static_cast<unsigned char>(raw[0]) == 0xEF &&
        static_cast<unsigned char>(raw[1]) == 0xBB &&
        static_cast<unsigned char>(raw[2]) == 0xBF) {
        start = 3;
    }

    std::string current_section;
    size_t line_pos = start;
    while (line_pos < raw.size()) {
        size_t nl = raw.find('\n', line_pos);
        size_t line_end = (nl == std::string::npos) ? raw.size() : nl;
        size_t next_pos = (nl == std::string::npos) ? raw.size() : nl + 1;
        if (line_end > line_pos && raw[line_end - 1] == '\r') {
            --line_end;
        }
        std::string line = raw.substr(line_pos, line_end - line_pos);
        line_pos = next_pos;
        std::string trimmed = TrimAscii(line);
        if (trimmed.empty() || trimmed[0] == ';' || trimmed[0] == '#') {
            continue;
        }
        if (trimmed[0] == '[') {
            if (trimmed.size() >= 2 && trimmed.back() == ']') {
                current_section = ToLowerAscii(TrimAscii(trimmed.substr(1, trimmed.size() - 2)));
            } else {
                current_section = "__invalid__";
            }
            continue;
        }

        if (current_section != "general" && current_section != "settings") {
            continue;
        }

        size_t eq = trimmed.find('=');
        if (eq == std::string::npos) continue;

        std::string key = ToLowerAscii(TrimAscii(trimmed.substr(0, eq)));
        std::string val = TrimAscii(trimmed.substr(eq + 1));

        if (key == "confirm_exit") {
            parsed.confirm_exit = ParseBoolSetting(val, parsed.confirm_exit);
        } else if (key == "esc_to_exit") {
            parsed.esc_to_exit = ParseBoolSetting(val, parsed.esc_to_exit);
        } else if (key == "always_on_top") {
            parsed.always_on_top = ParseBoolSetting(val, parsed.always_on_top);
        } else if (key == "clear_cache_on_exit") {
            parsed.clear_cache_on_exit = ParseBoolSetting(val, parsed.clear_cache_on_exit);
        } else if (key == "use_edge_fallback") {
            parsed.use_edge_fallback = ParseBoolSetting(val, parsed.use_edge_fallback);
        } else if (key == "default_zoom") {
            int zoom = 100;
            if (ParseIntStrict(val, zoom)) {
                parsed.default_zoom = std::clamp(zoom, 25, 400);
            }
        } else if (key == "custom_title") {
            parsed.custom_title = Utf8OrGbkToWide(val);
            parsed.custom_title.erase(
                std::remove(parsed.custom_title.begin(), parsed.custom_title.end(), L'\0'),
                parsed.custom_title.end());
        } else if (key == "favorite_speeds") {
            parsed.favorite_speed_tenths.clear();
            size_t pos = 0;
            while (pos < val.size() && parsed.favorite_speed_tenths.size() < 4) {
                size_t comma = val.find(',', pos);
                std::string tok = TrimAscii(
                    (comma == std::string::npos) ? val.substr(pos) : val.substr(pos, comma - pos));
                double spd = 0.0;
                if (ParseDoubleClassic(tok, spd) && spd >= 0.05 && spd < 15.05) {
                    int tenths = static_cast<int>(std::lround(spd * 10.0));
                    if (tenths >= 1 && tenths <= 150 &&
                        std::find(parsed.favorite_speed_tenths.begin(),
                                  parsed.favorite_speed_tenths.end(), tenths) == parsed.favorite_speed_tenths.end()) {
                        parsed.favorite_speed_tenths.push_back(tenths);
                    }
                }
                if (comma == std::string::npos) break;
                pos = comma + 1;
            }
        }
    }

    out_settings = std::move(parsed);
    return true;
}

} // namespace

bool LoadGameCatalog(const std::wstring& json_path,
                     GameCatalog& out_catalog,
                     bool* out_lock_timeout) {
    if (out_lock_timeout) {
        *out_lock_timeout = false;
    }
    ScopedConfigMutex config_lock;
    if (!config_lock.IsLocked()) {
        if (out_lock_timeout) {
            *out_lock_timeout = true;
        }
        return false;
    }
    DWORD read_error = ERROR_SUCCESS;
    if (!LoadGameCatalogUnlocked(json_path, out_catalog, &read_error)) {
        if (read_error == ERROR_FILE_NOT_FOUND ||
            read_error == ERROR_PATH_NOT_FOUND) {
            StoreCatalogBaseline(json_path, GameCatalog{}, /*only_if_absent=*/true);
        } else if (out_lock_timeout && read_error != ERROR_SUCCESS) {
            *out_lock_timeout = true;
        }
        return false;
    }
    StoreCatalogBaseline(json_path, out_catalog);
    return true;
}

bool SaveGameCatalog(const std::wstring& json_path,
                     const GameCatalog& catalog,
                     GameCatalog* out_merged) {
    ScopedConfigMutex config_lock;
    if (!config_lock.IsLocked()) {
        return false;
    }
    return SaveGameCatalogLocked(json_path, catalog, true, out_merged);
}

bool RestoreGameCatalog(const std::wstring& recovery_path, const std::wstring& data_path, GameCatalog& out_catalog) {
    std::string recovery_bytes;
    if (!ReadAllBytes(recovery_path, recovery_bytes)) {
        return false;
    }

    GameCatalog restored;
    bool was_non_utf8 = false;
    if (!ParseGameCatalogBytes(recovery_bytes, restored, &was_non_utf8) || restored.games.empty()) {
        return false;
    }

    ScopedConfigMutex config_lock;
    if (!config_lock.IsLocked()) {
        return false;
    }

    NormalizeGameCatalog(restored);

    if (was_non_utf8) {
        if (!SaveGameCatalogLocked(data_path, restored, false, &restored)) {
            return false;
        }
    } else {
        if (!WriteAllBytesAtomic(data_path, recovery_bytes)) {
            return false;
        }
        StoreCatalogBaseline(data_path, restored);
    }

    out_catalog = std::move(restored);
    return true;
}

std::wstring FindRecoveryJsonPath(const std::wstring& data_dir) {
    if (data_dir.empty()) {
        return {};
    }
    std::wstring base = data_dir;
    while (!base.empty() && (base.back() == L'\\' || base.back() == L'/')) {
        base.pop_back();
    }
    if (base.empty()) {
        return {};
    }

    const std::wstring primary = base + L"\\data_recovery.json";
    if (FileExists(primary)) {
        return primary;
    }

    const std::wstring fallback = base + L"\\recovery.json";
    if (FileExists(fallback)) {
        return fallback;
    }

    return {};
}

// ============================================================================
// App Settings (INI) Load / Save
// ============================================================================

bool LoadAppSettings(const std::wstring& ini_path,
                     AppSettings& out_settings,
                     bool* out_lock_timeout) {
    if (out_lock_timeout) {
        *out_lock_timeout = false;
    }
    ScopedConfigMutex config_lock;
    if (!config_lock.IsLocked()) {
        if (out_lock_timeout) {
            *out_lock_timeout = true;
        }
        out_settings = AppSettings{};
        return false;
    }
    DWORD read_err = ERROR_SUCCESS;
    if (!LoadAppSettingsUnlocked(ini_path, out_settings, &read_err)) {
        out_settings = AppSettings{};
        if (read_err == ERROR_FILE_NOT_FOUND || read_err == ERROR_PATH_NOT_FOUND) {
            StoreSettingsBaseline(ini_path, NormalizeAppSettingsForSave(out_settings), true);
            return true;
        }
        if (out_lock_timeout) {
            *out_lock_timeout = true;
        }
        return false;
    }
    StoreSettingsBaseline(ini_path, NormalizeAppSettingsForSave(out_settings));
    return true;
}

bool SaveAppSettings(const std::wstring& ini_path, const AppSettings& settings) {
    if (ini_path.empty()) {
        return false;
    }
    ScopedConfigMutex config_lock;
    if (!config_lock.IsLocked()) {
        return false;
    }

    const AppSettings normalized_current = NormalizeAppSettingsForSave(settings);
    AppSettings effective = normalized_current;

    AppSettings baseline;
    const bool has_baseline = TryGetSettingsBaseline(ini_path, baseline);
    if (!has_baseline) {
        const DWORD existing_attr = GetFileAttributesW(ini_path.c_str());
        const DWORD attr_err =
            (existing_attr == INVALID_FILE_ATTRIBUTES) ? GetLastError() : ERROR_SUCCESS;
        const bool file_absent_on_disk =
            (existing_attr == INVALID_FILE_ATTRIBUTES) &&
            (attr_err == ERROR_FILE_NOT_FOUND || attr_err == ERROR_PATH_NOT_FOUND);
        if (!file_absent_on_disk) {
            return false;
        }
    } else {
        AppSettings disk_settings;
        DWORD read_err = ERROR_SUCCESS;
        if (LoadAppSettingsUnlocked(ini_path, disk_settings, &read_err)) {
            effective = NormalizeAppSettingsForSave(
                MergeAppSettings(NormalizeAppSettingsForSave(disk_settings),
                                 NormalizeAppSettingsForSave(baseline),
                                 normalized_current));
        } else if (read_err != ERROR_FILE_NOT_FOUND && read_err != ERROR_PATH_NOT_FOUND) {
            return false;
        }
    }

    // Strip CR/LF/NUL from custom_title to keep INI format valid
    std::string title_utf8 = WideToUtf8(effective.custom_title);
    title_utf8.erase(
        std::remove_if(title_utf8.begin(), title_utf8.end(),
                       [](char c) { return c == '\r' || c == '\n' || c == '\0'; }),
        title_utf8.end());

    std::ostringstream oss;
    oss.imbue(std::locale::classic());
    oss << "[General]\r\n"
        << "confirm_exit=" << (effective.confirm_exit ? "1" : "0") << "\r\n"
        << "esc_to_exit=" << (effective.esc_to_exit ? "1" : "0") << "\r\n"
        << "always_on_top=" << (effective.always_on_top ? "1" : "0") << "\r\n"
        << "clear_cache_on_exit=" << (effective.clear_cache_on_exit ? "1" : "0") << "\r\n"
        << "use_edge_fallback=" << (effective.use_edge_fallback ? "1" : "0") << "\r\n"
        << "default_zoom=" << effective.default_zoom << "\r\n"
        << "custom_title=" << title_utf8 << "\r\n";
    if (!effective.favorite_speed_tenths.empty()) {
        oss << "favorite_speeds=";
        for (size_t i = 0; i < effective.favorite_speed_tenths.size(); ++i) {
            if (i > 0) oss << ",";
            int t = effective.favorite_speed_tenths[i];
            oss << (t / 10) << "." << (t % 10);
        }
        oss << "\r\n";
    }

    if (!WriteAllBytesAtomic(ini_path, oss.str())) {
        return false;
    }

    StoreSettingsBaseline(ini_path, normalized_current);
    return true;
}

// ============================================================================
// Icon Path Helper
// ============================================================================

std::wstring GetIconPathForGame(const GameEntry& game) {
    std::wstring icon_dir = GetDataDir();
    if (!icon_dir.empty() && icon_dir.back() != L'\\' && icon_dir.back() != L'/') {
        icon_dir.push_back(L'\\');
    }
    icon_dir += L"icon\\";

    if (IsSafeIconFileName(game.icon_file)) {
        std::wstring candidate = icon_dir + game.icon_file;
        if (!EndsWithIcoInsensitive(candidate)) {
            candidate += L".ico";
        }
        if (FileExists(candidate)) {
            return candidate;
        }
    }

    return icon_dir + L"4399.ico";
}

} // namespace clean4399
