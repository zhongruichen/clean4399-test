#include "credential_store.h"
#include "cross_il_mutex.h"
#include "resource.h"

#include <aclapi.h>
#include <wincrypt.h>
#include <commctrl.h>

#include <algorithm>
#include <atomic>
#include <climits>
#include <cstdint>
#include <cstring>
#include <cwchar>
#include <string>
#include <type_traits>
#include <vector>

#ifdef _MSC_VER
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "crypt32.lib")
#pragma comment(lib, "comctl32.lib")
#endif

#ifndef WM_DPICHANGED
#define WM_DPICHANGED 0x02E0
#endif

#ifndef WC_ERR_INVALID_CHARS
#define WC_ERR_INVALID_CHARS 0x00000080
#endif

namespace clean4399 {

void SecureWipeString(std::wstring& s) noexcept {
    // Wipe the entire capacity (including moved-from SSO inline buffer) without reallocating.
    const size_t cap = s.capacity();
    if (cap > 0) {
        s.resize(cap, L'\0');
        SecureZeroMemory(&s[0], s.size() * sizeof(wchar_t));
    }
    s.clear();
}

namespace {

constexpr uint32_t kVaultMagic = 0x56393334u; // "439V"
constexpr uint32_t kVaultVersion = 1u;
constexpr uint32_t kMaxAccountCount = 10000u;
constexpr uint32_t kMaxFieldBytes = 64u * 1024u;
constexpr size_t kMaxVaultPlaintextBytes = 8u * 1024u * 1024u;   // 8 MiB plaintext cap
constexpr size_t kMaxVaultCiphertextBytes = 16u * 1024u * 1024u; // 16 MiB ciphertext cap
constexpr UINT kClipboardAutoClearMs = 30000u;                   // 30 seconds
constexpr UINT kClipboardClearRetryMs = 250u;                    // 250 ms retry when clipboard is busy
constexpr int kClipboardClearMaxRetries = 5;
constexpr int kMoveFileMaxRetries = 5;
constexpr int kLoadFileMaxRetries = 4;
constexpr DWORD kVaultMutexTimeoutMs = 5000u;
constexpr const wchar_t* kVaultMutexName = L"Local\\Clean4399_VaultLock";
constexpr const wchar_t* kVaultDescription = L"Clean4399Vault";
constexpr char kVaultEntropy[] = "Clean4399Launcher.Vault.v1";
constexpr const wchar_t* kDialogClassName = L"Clean4399AccountManagerWnd";

// Base 96-DPI dialog client dimensions
constexpr int kDialogClientWidth96 = 640;
constexpr int kDialogClientHeight96 = 458;

// Control IDs for the Win32 account manager modal window
constexpr int kIdListAccounts = 1001;
constexpr int kIdBtnCopyUser  = 1002;
constexpr int kIdBtnCopyPass  = 1003;
constexpr int kIdBtnDelete    = 1004;
constexpr int kIdEditLabel    = 1005;
constexpr int kIdEditUser     = 1006;
constexpr int kIdEditPass     = 1007;
constexpr int kIdEditNote     = 1008;
constexpr int kIdBtnAdd       = 1009;
constexpr int kIdBtnClose     = 1010;
constexpr int kIdStaticStatus = 1011;

// Unique counter for atomic temp filenames
std::atomic<uint32_t> g_temp_file_counter{0};

// Clipboard auto-clear tracking (UI-thread timer survives modal dialog closure)
// Bit 63 = pending-clear flag, bits [31:0] = Windows clipboard sequence number.
constexpr uint64_t kClipboardPendingFlag = (uint64_t{1} << 63);

constexpr uint64_t PackClipboardState(bool pending, DWORD seq_number) noexcept {
    return (pending ? kClipboardPendingFlag : 0ull) | static_cast<uint64_t>(seq_number);
}

constexpr bool IsClipboardPending(uint64_t state) noexcept {
    return (state & kClipboardPendingFlag) != 0ull;
}

constexpr DWORD UnpackClipboardSeq(uint64_t state) noexcept {
    return static_cast<DWORD>(state & 0xFFFFFFFFull);
}

UINT_PTR g_clipboard_timer_id = 0;
std::atomic<uint64_t> g_clipboard_state{0ull};
static_assert(std::atomic<uint64_t>::is_always_lock_free,
              "g_clipboard_state must be lock-free for emergency clipboard clear");
int g_clipboard_clear_retries = 0;

template <typename T>
void SecureWipeVector(std::vector<T>& buf) noexcept {
    static_assert(std::is_trivially_copyable_v<T> &&
                      std::is_nothrow_default_constructible_v<T>,
                  "SecureWipeVector requires a trivially copyable, nothrow default-constructible element type");
    if (buf.capacity() > buf.size()) {
        buf.resize(buf.capacity());
    }
    if (!buf.empty()) {
        SecureZeroMemory(buf.data(), buf.size() * sizeof(T));
    }
    buf.clear();
}

void SecureWipeAccountEntry(AccountEntry& entry) noexcept {
    SecureWipeString(entry.label);
    SecureWipeString(entry.username);
    SecureWipeString(entry.password);
    SecureWipeString(entry.note);
}

void SecureWipeAccounts(std::vector<AccountEntry>& accounts) noexcept {
    for (auto& entry : accounts) {
        SecureWipeAccountEntry(entry);
    }
    accounts.clear();
}

class ScopedWStringWiper {
public:
    explicit ScopedWStringWiper(std::wstring& s) : s_(s) {}
    ~ScopedWStringWiper() {
        if (active_) {
            SecureWipeString(s_);
        }
    }
    ScopedWStringWiper(const ScopedWStringWiper&) = delete;
    ScopedWStringWiper& operator=(const ScopedWStringWiper&) = delete;

    void Release() { active_ = false; }

private:
    std::wstring& s_;
    bool active_ = true;
};

template <typename T>
class ScopedVectorWiper {
public:
    explicit ScopedVectorWiper(std::vector<T>& buf) : buf_(buf) {}
    ~ScopedVectorWiper() {
        if (active_) {
            SecureWipeVector(buf_);
        }
    }
    ScopedVectorWiper(const ScopedVectorWiper&) = delete;
    ScopedVectorWiper& operator=(const ScopedVectorWiper&) = delete;

    void Release() { active_ = false; }

private:
    std::vector<T>& buf_;
    bool active_ = true;
};

class ScopedAccountEntryWiper {
public:
    explicit ScopedAccountEntryWiper(AccountEntry& entry) : entry_(entry) {}
    ~ScopedAccountEntryWiper() {
        if (active_) {
            SecureWipeAccountEntry(entry_);
        }
    }
    ScopedAccountEntryWiper(const ScopedAccountEntryWiper&) = delete;
    ScopedAccountEntryWiper& operator=(const ScopedAccountEntryWiper&) = delete;

    void Release() { active_ = false; }

private:
    AccountEntry& entry_;
    bool active_ = true;
};

class ScopedAccountsWiper {
public:
    explicit ScopedAccountsWiper(std::vector<AccountEntry>& accounts) : accounts_(accounts) {}
    ~ScopedAccountsWiper() {
        if (active_) {
            SecureWipeAccounts(accounts_);
        }
    }
    ScopedAccountsWiper(const ScopedAccountsWiper&) = delete;
    ScopedAccountsWiper& operator=(const ScopedAccountsWiper&) = delete;

    void Release() { active_ = false; }

private:
    std::vector<AccountEntry>& accounts_;
    bool active_ = true;
};

void SecurePushBackAccount(std::vector<AccountEntry>& vec, AccountEntry&& item) {
    if (vec.size() == vec.capacity()) {
        const size_t new_cap = (vec.capacity() > (static_cast<size_t>(-1) / 2u))
            ? (vec.size() + 1u)
            : std::max<size_t>(vec.capacity() * 2u, 4u);
        std::vector<AccountEntry> grown;
        ScopedAccountsWiper grown_guard(grown);
        grown.reserve(new_cap);
        for (auto& existing : vec) {
            grown.push_back(std::move(existing));
        }
        SecureWipeAccounts(vec);
        vec.swap(grown);
        grown_guard.Release();
    }
    vec.push_back(std::move(item));
    SecureWipeAccountEntry(item);
}

class ScopedDpapiBlob {
public:
    ScopedDpapiBlob(DATA_BLOB& blob, bool wipe_on_free) : blob_(blob), wipe_on_free_(wipe_on_free) {}
    ~ScopedDpapiBlob() { Reset(); }
    ScopedDpapiBlob(const ScopedDpapiBlob&) = delete;
    ScopedDpapiBlob& operator=(const ScopedDpapiBlob&) = delete;

    void Reset() {
        if (blob_.pbData) {
            if (wipe_on_free_ && blob_.cbData > 0) {
                SecureZeroMemory(blob_.pbData, blob_.cbData);
            }
            LocalFree(blob_.pbData);
            blob_.pbData = nullptr;
            blob_.cbData = 0;
        }
    }

private:
    DATA_BLOB& blob_;
    bool wipe_on_free_;
};

class ScopedLocalWStr {
public:
    LPWSTR ptr = nullptr;
    ~ScopedLocalWStr() { Reset(); }
    ScopedLocalWStr() = default;
    ScopedLocalWStr(const ScopedLocalWStr&) = delete;
    ScopedLocalWStr& operator=(const ScopedLocalWStr&) = delete;

    void Reset() {
        if (ptr) {
            LocalFree(ptr);
            ptr = nullptr;
        }
    }
};

class ScopedFileHandle {
public:
    explicit ScopedFileHandle(HANDLE h = INVALID_HANDLE_VALUE) : handle_(h) {}
    ~ScopedFileHandle() { Close(); }

    ScopedFileHandle(const ScopedFileHandle&) = delete;
    ScopedFileHandle& operator=(const ScopedFileHandle&) = delete;

    HANDLE Get() const { return handle_; }
    bool IsValid() const { return handle_ != INVALID_HANDLE_VALUE && handle_ != nullptr; }

    void Reset(HANDLE h = INVALID_HANDLE_VALUE) {
        Close();
        handle_ = h;
    }

    bool Close() {
        if (IsValid()) {
            const BOOL ok = CloseHandle(handle_);
            handle_ = INVALID_HANDLE_VALUE;
            return ok != FALSE;
        }
        return true;
    }

private:
    HANDLE handle_ = INVALID_HANDLE_VALUE;
};

class ScopedVaultMutex {
public:
    ScopedVaultMutex() {
        mutex_ = Clean4399::CreateOrOpenCrossIlMutex(kVaultMutexName);
        if (!mutex_) {
            return;
        }
        const DWORD wait_res = WaitForSingleObject(mutex_, kVaultMutexTimeoutMs);
        if (wait_res == WAIT_OBJECT_0 || wait_res == WAIT_ABANDONED) {
            locked_ = true;
        } else if (wait_res == WAIT_TIMEOUT) {
            timed_out_ = true;
        }
    }

    ~ScopedVaultMutex() {
        if (locked_ && mutex_) {
            ReleaseMutex(mutex_);
        }
        if (mutex_) {
            CloseHandle(mutex_);
        }
    }

    ScopedVaultMutex(const ScopedVaultMutex&) = delete;
    ScopedVaultMutex& operator=(const ScopedVaultMutex&) = delete;

    bool IsLocked() const { return locked_; }
    bool TimedOut() const { return timed_out_; }

private:
    HANDLE mutex_ = nullptr;
    bool locked_ = false;
    bool timed_out_ = false;
};

UINT GetWindowDpi(HWND hwnd) {
    using GetDpiForWindowFn = UINT(WINAPI*)(HWND);
    static GetDpiForWindowFn fn = []() -> GetDpiForWindowFn {
        HMODULE user32 = GetModuleHandleW(L"user32.dll");
        if (!user32) {
            return nullptr;
        }
        return reinterpret_cast<GetDpiForWindowFn>(
            reinterpret_cast<void*>(GetProcAddress(user32, "GetDpiForWindow")));
    }();
    if (fn && hwnd && IsWindow(hwnd)) {
        const UINT dpi = fn(hwnd);
        if (dpi >= 96u) {
            return dpi;
        }
    }
    HWND dc_hwnd = (hwnd && IsWindow(hwnd)) ? hwnd : nullptr;
    HDC hdc = GetDC(dc_hwnd);
    UINT fallback_dpi = 96u;
    if (hdc) {
        const int log_px = GetDeviceCaps(hdc, LOGPIXELSY);
        if (log_px >= 96) {
            fallback_dpi = static_cast<UINT>(log_px);
        }
        ReleaseDC(dc_hwnd, hdc);
    }
    return fallback_dpi;
}

int ScaleForDpi(int px96, UINT dpi) {
    return MulDiv(px96, static_cast<int>(dpi), 96);
}

void AdjustRectForDpi(RECT* rc, DWORD style, BOOL menu, DWORD ex_style, UINT dpi) {
    using AdjustWindowRectExForDpiFn = BOOL(WINAPI*)(LPRECT, DWORD, BOOL, DWORD, UINT);
    static AdjustWindowRectExForDpiFn fn = []() -> AdjustWindowRectExForDpiFn {
        HMODULE user32 = GetModuleHandleW(L"user32.dll");
        if (!user32) {
            return nullptr;
        }
        return reinterpret_cast<AdjustWindowRectExForDpiFn>(
            reinterpret_cast<void*>(GetProcAddress(user32, "AdjustWindowRectExForDpi")));
    }();
    if (fn && fn(rc, style, menu, ex_style, dpi)) {
        return;
    }
    AdjustWindowRectEx(rc, style, menu, ex_style);
}

DATA_BLOB MakeVaultEntropyBlob() {
    DATA_BLOB blob = {};
    blob.pbData = reinterpret_cast<BYTE*>(const_cast<char*>(kVaultEntropy));
    blob.cbData = static_cast<DWORD>(sizeof(kVaultEntropy) - 1);
    return blob;
}

void SecureClearEditControl(HWND edit_ctrl) noexcept {
    if (!edit_ctrl || !IsWindow(edit_ctrl)) {
        return;
    }
    const int len = GetWindowTextLengthW(edit_ctrl);
    if (len > 0) {
        if (len < 128) {
            wchar_t stack_buf[128];
            std::wmemset(stack_buf, L' ', static_cast<size_t>(len));
            stack_buf[len] = L'\0';
            SetWindowTextW(edit_ctrl, stack_buf);
        } else {
            try {
                std::wstring spaces(static_cast<size_t>(len), L' ');
                SetWindowTextW(edit_ctrl, spaces.c_str());
            } catch (...) {
            }
        }
    }
    SetWindowTextW(edit_ctrl, L"");
    SendMessageW(edit_ctrl, EM_EMPTYUNDOBUFFER, 0, 0);
}

class ScopedKernelHandle {
public:
    explicit ScopedKernelHandle(HANDLE h = nullptr) : handle_(h) {}
    ~ScopedKernelHandle() { Close(); }

    ScopedKernelHandle(const ScopedKernelHandle&) = delete;
    ScopedKernelHandle& operator=(const ScopedKernelHandle&) = delete;

    HANDLE Get() const { return handle_; }
    HANDLE* Put() {
        Close();
        return &handle_;
    }
    bool IsValid() const { return handle_ != nullptr && handle_ != INVALID_HANDLE_VALUE; }

    void Close() {
        if (IsValid()) {
            CloseHandle(handle_);
            handle_ = nullptr;
        }
    }

private:
    HANDLE handle_ = nullptr;
};

bool BuildCurrentUserFileDacl(PACL& out_dacl) {
    out_dacl = nullptr;

    ScopedKernelHandle token;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, token.Put()) || !token.IsValid()) {
        return false;
    }

    DWORD needed = 0;
    GetTokenInformation(token.Get(), TokenUser, nullptr, 0, &needed);
    if (needed == 0 || GetLastError() != ERROR_INSUFFICIENT_BUFFER) {
        return false;
    }

    std::vector<uint8_t> token_buf(needed);
    if (!GetTokenInformation(token.Get(), TokenUser, token_buf.data(), needed, &needed)) {
        return false;
    }
    token.Close();

    const auto* token_user = reinterpret_cast<const TOKEN_USER*>(token_buf.data());
    if (!token_user->User.Sid || !IsValidSid(token_user->User.Sid)) {
        return false;
    }

    EXPLICIT_ACCESSW eas[2] = {};
    ULONG ea_count = 1;

    eas[0].grfAccessPermissions = FILE_ALL_ACCESS;
    eas[0].grfAccessMode = SET_ACCESS;
    eas[0].grfInheritance = NO_INHERITANCE;
    eas[0].Trustee.TrusteeForm = TRUSTEE_IS_SID;
    eas[0].Trustee.TrusteeType = TRUSTEE_IS_USER;
    eas[0].Trustee.ptstrName = reinterpret_cast<LPWSTR>(token_user->User.Sid);

    BYTE system_sid_buf[SECURITY_MAX_SID_SIZE] = {};
    DWORD system_sid_size = sizeof(system_sid_buf);
    if (CreateWellKnownSid(WinLocalSystemSid, nullptr, system_sid_buf, &system_sid_size) &&
        IsValidSid(system_sid_buf)) {
        eas[1].grfAccessPermissions = FILE_ALL_ACCESS;
        eas[1].grfAccessMode = SET_ACCESS;
        eas[1].grfInheritance = NO_INHERITANCE;
        eas[1].Trustee.TrusteeForm = TRUSTEE_IS_SID;
        eas[1].Trustee.TrusteeType = TRUSTEE_IS_WELL_KNOWN_GROUP;
        eas[1].Trustee.ptstrName = reinterpret_cast<LPWSTR>(system_sid_buf);
        ea_count = 2;
    }

    PACL new_dacl = nullptr;
    if (SetEntriesInAclW(ea_count, eas, nullptr, &new_dacl) != ERROR_SUCCESS || !new_dacl) {
        return false;
    }

    out_dacl = new_dacl;
    return true;
}

class ScopedCurrentUserFileSecurity {
public:
    ScopedCurrentUserFileSecurity() {
        if (!BuildCurrentUserFileDacl(dacl_) || !dacl_) {
            return;
        }
        if (!InitializeSecurityDescriptor(&sd_, SECURITY_DESCRIPTOR_REVISION)) {
            Reset();
            return;
        }
        if (!SetSecurityDescriptorDacl(&sd_, TRUE, dacl_, FALSE)) {
            Reset();
            return;
        }
        // Protect the DACL from inheriting parent directory ACEs at creation time (best-effort).
        (void)SetSecurityDescriptorControl(&sd_, SE_DACL_PROTECTED, SE_DACL_PROTECTED);

        sa_.nLength = sizeof(SECURITY_ATTRIBUTES);
        sa_.lpSecurityDescriptor = &sd_;
        sa_.bInheritHandle = FALSE;
        valid_ = true;
    }

    ~ScopedCurrentUserFileSecurity() { Reset(); }

    ScopedCurrentUserFileSecurity(const ScopedCurrentUserFileSecurity&) = delete;
    ScopedCurrentUserFileSecurity& operator=(const ScopedCurrentUserFileSecurity&) = delete;

    SECURITY_ATTRIBUTES* Get() { return valid_ ? &sa_ : nullptr; }

private:
    void Reset() {
        valid_ = false;
        sa_ = {};
        sd_ = {};
        if (dacl_) {
            LocalFree(dacl_);
            dacl_ = nullptr;
        }
    }

    PACL dacl_ = nullptr;
    SECURITY_DESCRIPTOR sd_ = {};
    SECURITY_ATTRIBUTES sa_ = {};
    bool valid_ = false;
};

void EnsureDirectoryRecursive(const std::wstring& dir) {
    if (dir.empty()) {
        return;
    }
    std::wstring current;
    current.reserve(dir.size());
    for (size_t i = 0; i < dir.size(); ++i) {
        wchar_t ch = dir[i];
        current.push_back(ch);
        if (ch == L'\\' || ch == L'/') {
            if (current.size() > 3) {
                CreateDirectoryW(current.c_str(), nullptr);
            }
        }
    }
    CreateDirectoryW(current.c_str(), nullptr);
}

bool IsSafeLocalAbsoluteDir(const std::wstring& path) {
    if (path.size() < 3) {
        return false;
    }
    const wchar_t drive = path[0];
    const bool is_alpha = (drive >= L'A' && drive <= L'Z') || (drive >= L'a' && drive <= L'z');
    if (!is_alpha || path[1] != L':' || (path[2] != L'\\' && path[2] != L'/')) {
        return false;
    }
    size_t i = 3;
    while (i < path.size()) {
        while (i < path.size() && (path[i] == L'\\' || path[i] == L'/')) {
            ++i;
        }
        if (i >= path.size()) {
            break;
        }
        const size_t start = i;
        while (i < path.size() && path[i] != L'\\' && path[i] != L'/') {
            ++i;
        }
        const size_t seg_len = i - start;
        if (seg_len == 2 && path[start] == L'.' && path[start + 1] == L'.') {
            return false;
        }
    }
    return true;
}

std::wstring GetParentDirectory(const std::wstring& path) {
    const size_t pos = path.find_last_of(L"\\/");
    if (pos == std::wstring::npos || pos == 0) {
        return L"";
    }
    return path.substr(0, pos);
}

bool VerifyRegularDiskFileHandle(HANDLE handle) {
    if (handle == INVALID_HANDLE_VALUE || handle == nullptr) {
        return false;
    }
    if (GetFileType(handle) != FILE_TYPE_DISK) {
        return false;
    }
    BY_HANDLE_FILE_INFORMATION file_info = {};
    if (!GetFileInformationByHandle(handle, &file_info)) {
        return false;
    }
    if ((file_info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 ||
        (file_info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) {
        return false;
    }
    return true;
}

std::wstring GetVaultFilePath(bool create_dir) {
    std::wstring base = GetAppDataDir();
    if (!IsSafeLocalAbsoluteDir(base)) {
        base.clear();
        constexpr DWORD kMaxEnvPathChars = 32768u;
        const DWORD required = GetEnvironmentVariableW(L"APPDATA", nullptr, 0);
        if (required > 1 && required <= kMaxEnvPathChars) {
            std::wstring env_buf(static_cast<size_t>(required), L'\0');
            const DWORD written = GetEnvironmentVariableW(L"APPDATA", &env_buf[0], required);
            if (written > 0 && written < required) {
                env_buf.resize(static_cast<size_t>(written));
                if (IsSafeLocalAbsoluteDir(env_buf)) {
                    base = std::move(env_buf);
                }
            }
        }
        if (base.empty()) {
            std::wstring exe_dir = GetExeDir();
            if (IsSafeLocalAbsoluteDir(exe_dir)) {
                base = std::move(exe_dir);
            }
        }
    }

    if (base.empty()) {
        return L"";
    }

    while (!base.empty() && (base.back() == L'\\' || base.back() == L'/')) {
        base.pop_back();
    }
    if (base.empty()) {
        return L"";
    }

    const std::wstring app_folder = L"Clean4399Launcher";
    bool has_app_folder = false;
    if (base.size() >= app_folder.size()) {
        const size_t pos = base.size() - app_folder.size();
        const bool boundary = (pos == 0 || base[pos - 1] == L'\\' || base[pos - 1] == L'/');
        if (boundary && _wcsicmp(base.c_str() + pos, app_folder.c_str()) == 0) {
            has_app_folder = true;
        }
    }
    if (!has_app_folder) {
        base += L"\\";
        base += app_folder;
    }

    if (create_dir) {
        EnsureDirectoryRecursive(base);
    }
    return base + L"\\vault.dat";
}

std::wstring BuildUniqueTempPath(const std::wstring& vault_path) {
    const DWORD pid = GetCurrentProcessId();
    const ULONGLONG tick = GetTickCount64();
    const uint32_t seq = g_temp_file_counter.fetch_add(1, std::memory_order_relaxed);
    return vault_path + L"." + std::to_wstring(pid) + L"." + std::to_wstring(tick) + L"." + std::to_wstring(seq) + L".tmp";
}

bool ReadAllFromFile(HANDLE file, uint8_t* dst, size_t total_bytes) {
    size_t offset = 0;
    while (offset < total_bytes) {
        const size_t remaining = total_bytes - offset;
        const DWORD chunk = (remaining > 0x7FFFFFFFu) ? 0x7FFFFFFFu : static_cast<DWORD>(remaining);
        DWORD bytes_read = 0;
        if (!ReadFile(file, dst + offset, chunk, &bytes_read, nullptr)) {
            return false;
        }
        if (bytes_read == 0) {
            return false;
        }
        offset += static_cast<size_t>(bytes_read);
    }
    return true;
}

bool WriteAllToFile(HANDLE file, const uint8_t* src, size_t total_bytes) {
    size_t offset = 0;
    while (offset < total_bytes) {
        const size_t remaining = total_bytes - offset;
        const DWORD chunk = (remaining > 0x7FFFFFFFu) ? 0x7FFFFFFFu : static_cast<DWORD>(remaining);
        DWORD bytes_written = 0;
        if (!WriteFile(file, src + offset, chunk, &bytes_written, nullptr)) {
            return false;
        }
        if (bytes_written == 0) {
            return false;
        }
        offset += static_cast<size_t>(bytes_written);
    }
    return true;
}

void AppendU32(std::vector<uint8_t>& out, uint32_t value) {
    out.push_back(static_cast<uint8_t>(value & 0xFFu));
    out.push_back(static_cast<uint8_t>((value >> 8) & 0xFFu));
    out.push_back(static_cast<uint8_t>((value >> 16) & 0xFFu));
    out.push_back(static_cast<uint8_t>((value >> 24) & 0xFFu));
}

bool ReadU32(const uint8_t* data, size_t size, size_t& offset, uint32_t& out_value) {
    if (offset > size || 4u > size - offset) {
        return false;
    }
    out_value = static_cast<uint32_t>(data[offset]) |
                (static_cast<uint32_t>(data[offset + 1]) << 8) |
                (static_cast<uint32_t>(data[offset + 2]) << 16) |
                (static_cast<uint32_t>(data[offset + 3]) << 24);
    offset += 4u;
    return true;
}

bool MeasureUtf8Bytes(const std::wstring& value, uint32_t& out_bytes) {
    if (value.empty()) {
        out_bytes = 0u;
        return true;
    }
    if (value.size() > static_cast<size_t>(INT_MAX)) {
        return false;
    }
    if (value.find(L'\0') != std::wstring::npos) {
        return false;
    }
    const int needed = WideCharToMultiByte(
        CP_UTF8, WC_ERR_INVALID_CHARS, value.data(), static_cast<int>(value.size()), nullptr, 0, nullptr, nullptr);
    if (needed <= 0) {
        return false;
    }
    const uint32_t byte_len = static_cast<uint32_t>(needed);
    if (byte_len > kMaxFieldBytes) {
        return false;
    }
    out_bytes = byte_len;
    return true;
}

bool AppendWStringDirect(std::vector<uint8_t>& out, const std::wstring& value, uint32_t expected_bytes) {
    if (expected_bytes > kMaxFieldBytes) {
        return false;
    }
    AppendU32(out, expected_bytes);
    if (expected_bytes == 0u) {
        return true;
    }
    const size_t start = out.size();
    out.resize(start + expected_bytes);
    const int written = WideCharToMultiByte(
        CP_UTF8, WC_ERR_INVALID_CHARS,
        value.data(), static_cast<int>(value.size()),
        reinterpret_cast<char*>(out.data() + start),
        static_cast<int>(expected_bytes),
        nullptr, nullptr);
    if (written != static_cast<int>(expected_bytes)) {
        return false;
    }
    return true;
}

bool ReadWString(const uint8_t* data, size_t size, size_t& offset, std::wstring& out_value) {
    uint32_t byte_len = 0;
    if (!ReadU32(data, size, offset, byte_len)) {
        return false;
    }
    if (byte_len > kMaxFieldBytes || offset > size || static_cast<size_t>(byte_len) > size - offset) {
        return false;
    }
    if (byte_len == 0u) {
        SecureWipeString(out_value);
        return true;
    }
    const char* utf8_ptr = reinterpret_cast<const char*>(data + offset);
    const int src_len = static_cast<int>(byte_len);
    offset += byte_len;

    // Reject embedded NUL bytes so std::wstring::size() matches Win32 C-string views.
    if (std::memchr(utf8_ptr, '\0', static_cast<size_t>(byte_len)) != nullptr) {
        return false;
    }

    const int needed = MultiByteToWideChar(
        CP_UTF8, MB_ERR_INVALID_CHARS, utf8_ptr, src_len, nullptr, 0);
    if (needed <= 0) {
        return false;
    }
    std::wstring decoded(static_cast<size_t>(needed), L'\0');
    ScopedWStringWiper decoded_guard(decoded);
    const int written = MultiByteToWideChar(
        CP_UTF8, MB_ERR_INVALID_CHARS, utf8_ptr, src_len, &decoded[0], needed);
    if (written != needed) {
        return false;
    }
    if (decoded.find(L'\0') != std::wstring::npos) {
        return false;
    }
    SecureWipeString(out_value);
    out_value = std::move(decoded);
    return true;
}

bool SerializeAccounts(const std::vector<AccountEntry>& accounts, std::vector<uint8_t>& out_plain) {
    SecureWipeVector(out_plain);
    ScopedVectorWiper<uint8_t> plain_guard(out_plain);

    if (accounts.size() > kMaxAccountCount) {
        return false;
    }

    struct EntryFieldLengths {
        uint32_t label = 0;
        uint32_t username = 0;
        uint32_t password = 0;
        uint32_t note = 0;
    };

    // Pre-calculate exact serialized byte length and enforce 64 KiB/field and 8 MiB plaintext cap.
    std::vector<EntryFieldLengths> lengths;
    lengths.reserve(accounts.size());

    size_t total_bytes = 12u; // magic (4) + version (4) + count (4)
    auto measure_and_add = [&](const std::wstring& field, uint32_t& out_len) -> bool {
        if (!MeasureUtf8Bytes(field, out_len)) {
            return false;
        }
        const size_t field_total = 4u + static_cast<size_t>(out_len);
        if (field_total > kMaxVaultPlaintextBytes - total_bytes) {
            return false;
        }
        total_bytes += field_total;
        return true;
    };

    for (const auto& entry : accounts) {
        EntryFieldLengths fl;
        if (!measure_and_add(entry.label, fl.label) ||
            !measure_and_add(entry.username, fl.username) ||
            !measure_and_add(entry.password, fl.password) ||
            !measure_and_add(entry.note, fl.note)) {
            return false;
        }
        lengths.push_back(fl);
    }

    // Reserve exact capacity up front so out_plain never reallocates and leaves unwiped plaintext on the heap.
    out_plain.reserve(total_bytes);

    AppendU32(out_plain, kVaultMagic);
    AppendU32(out_plain, kVaultVersion);
    AppendU32(out_plain, static_cast<uint32_t>(accounts.size()));

    for (size_t i = 0; i < accounts.size(); ++i) {
        const auto& entry = accounts[i];
        const auto& fl = lengths[i];
        if (!AppendWStringDirect(out_plain, entry.label, fl.label) ||
            !AppendWStringDirect(out_plain, entry.username, fl.username) ||
            !AppendWStringDirect(out_plain, entry.password, fl.password) ||
            !AppendWStringDirect(out_plain, entry.note, fl.note)) {
            return false;
        }
    }

    if (out_plain.size() != total_bytes) {
        return false;
    }

    plain_guard.Release();
    return true;
}

bool DeserializeAccounts(const uint8_t* data, size_t size, std::vector<AccountEntry>& out_accounts) {
    if (!data || size == 0u || size > kMaxVaultPlaintextBytes) {
        return false;
    }

    size_t offset = 0;
    uint32_t magic = 0;
    uint32_t version = 0;
    uint32_t count = 0;

    if (!ReadU32(data, size, offset, magic) ||
        !ReadU32(data, size, offset, version) ||
        !ReadU32(data, size, offset, count)) {
        return false;
    }
    if (magic != kVaultMagic || version != kVaultVersion || count > kMaxAccountCount) {
        return false;
    }
    constexpr size_t kMinAccountSerializedBytes = 4u * sizeof(uint32_t); // 16 bytes of length headers
    if (static_cast<size_t>(count) > (size - offset) / kMinAccountSerializedBytes) {
        return false;
    }

    std::vector<AccountEntry> parsed;
    ScopedAccountsWiper parsed_guard(parsed);
    parsed.reserve(count);
    for (uint32_t i = 0; i < count; ++i) {
        AccountEntry entry;
        ScopedAccountEntryWiper entry_guard(entry);
        if (!ReadWString(data, size, offset, entry.label) ||
            !ReadWString(data, size, offset, entry.username) ||
            !ReadWString(data, size, offset, entry.password) ||
            !ReadWString(data, size, offset, entry.note)) {
            return false;
        }
        parsed.push_back(std::move(entry));
        // Keep entry_guard active so any moved-from SSO buffer in `entry` is securely wiped.
    }

    if (offset != size) {
        return false;
    }

    SecureWipeAccounts(out_accounts);
    out_accounts = std::move(parsed);
    parsed_guard.Release();
    return true;
}

// Caller must hold ScopedVaultMutex.
bool SaveAccountsLocked(const std::vector<AccountEntry>& accounts);

// Caller must hold ScopedVaultMutex.
bool LoadAccountsLocked(
    std::vector<AccountEntry>& out_accounts,
    bool allow_auto_upgrade = true,
    bool* out_loaded_legacy = nullptr) {
    if (out_loaded_legacy) {
        *out_loaded_legacy = false;
    }
    SecureWipeAccounts(out_accounts);

    std::vector<uint8_t> cipher_buf;
    const std::wstring vault_path = GetVaultFilePath(false);
    if (vault_path.empty()) {
        return false;
    }

    const std::wstring parent_dir = GetParentDirectory(vault_path);
    if (parent_dir.empty()) {
        return false;
    }
    const DWORD parent_attrs = GetFileAttributesW(parent_dir.c_str());
    if (parent_attrs != INVALID_FILE_ATTRIBUTES) {
        if ((parent_attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0 ||
            (parent_attrs & FILE_ATTRIBUTE_DIRECTORY) == 0) {
            return false;
        }
    } else {
        const DWORD parent_err = GetLastError();
        if (parent_err == ERROR_FILE_NOT_FOUND || parent_err == ERROR_PATH_NOT_FOUND) {
            return true;
        }
    }

    const DWORD vault_attrs = GetFileAttributesW(vault_path.c_str());
    if (vault_attrs != INVALID_FILE_ATTRIBUTES &&
        ((vault_attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0 ||
         (vault_attrs & FILE_ATTRIBUTE_DIRECTORY) != 0)) {
        return false;
    }

    ScopedFileHandle file;
    for (int attempt = 0; attempt <= kLoadFileMaxRetries; ++attempt) {
        file.Reset(CreateFileW(
            vault_path.c_str(),
            GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_DELETE,
            nullptr,
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
            nullptr));
        if (file.IsValid()) {
            break;
        }
        const DWORD err = GetLastError();
        if (err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND) {
            return true;
        }
        if (attempt < kLoadFileMaxRetries &&
            (err == ERROR_SHARING_VIOLATION ||
             err == ERROR_LOCK_VIOLATION ||
             err == ERROR_ACCESS_DENIED)) {
            Sleep(25u * static_cast<DWORD>(attempt + 1));
            continue;
        }
        return false;
    }

    if (!file.IsValid() || !VerifyRegularDiskFileHandle(file.Get())) {
        return false;
    }

    LARGE_INTEGER file_size = {};
    // Reject empty (0-byte) or oversized (> 16 MiB) existing vault files as corrupted/invalid.
    if (!GetFileSizeEx(file.Get(), &file_size) ||
        file_size.QuadPart <= 0 ||
        file_size.QuadPart > static_cast<LONGLONG>(kMaxVaultCiphertextBytes)) {
        return false;
    }

    cipher_buf.resize(static_cast<size_t>(file_size.QuadPart));
    if (!ReadAllFromFile(file.Get(), cipher_buf.data(), cipher_buf.size())) {
        return false;
    }
    file.Close();

    DATA_BLOB in_blob = {};
    in_blob.pbData = cipher_buf.data();
    in_blob.cbData = static_cast<DWORD>(cipher_buf.size());

    DATA_BLOB entropy_blob = MakeVaultEntropyBlob();
    DATA_BLOB out_blob = {};
    ScopedDpapiBlob out_blob_guard(out_blob, true);
    ScopedLocalWStr data_descr;
    // Bind decryption strictly to the current Windows logon account (zero hardcoded keys).
    // First try decrypting with application-specific entropy; fall back to no-entropy for v3.2 vault migration.
    bool loaded_legacy_no_entropy = false;
    BOOL dec_ok = CryptUnprotectData(
        &in_blob,
        &data_descr.ptr,
        &entropy_blob,
        nullptr,
        nullptr,
        CRYPTPROTECT_UI_FORBIDDEN,
        &out_blob);

    if (dec_ok && out_blob.pbData) {
        const bool descr_ok = (data_descr.ptr != nullptr && std::wcscmp(data_descr.ptr, kVaultDescription) == 0);
        data_descr.Reset();
        if (!descr_ok) {
            return false;
        }
    } else {
        data_descr.Reset();
        out_blob_guard.Reset();
        dec_ok = CryptUnprotectData(
            &in_blob,
            &data_descr.ptr,
            nullptr,
            nullptr,
            nullptr,
            CRYPTPROTECT_UI_FORBIDDEN,
            &out_blob);
        if (dec_ok && out_blob.pbData) {
            const bool descr_ok = (data_descr.ptr != nullptr && std::wcscmp(data_descr.ptr, kVaultDescription) == 0);
            data_descr.Reset();
            if (!descr_ok) {
                return false;
            }
            loaded_legacy_no_entropy = true;
        }
    }
    if (!dec_ok || !out_blob.pbData) {
        return false;
    }

    if (out_blob.cbData == 0u || static_cast<size_t>(out_blob.cbData) > kMaxVaultPlaintextBytes) {
        return false;
    }

    if (!DeserializeAccounts(out_blob.pbData, static_cast<size_t>(out_blob.cbData), out_accounts)) {
        return false;
    }

    if (out_loaded_legacy) {
        *out_loaded_legacy = loaded_legacy_no_entropy;
    }

    if (loaded_legacy_no_entropy && allow_auto_upgrade) {
        // Best-effort transparent in-place upgrade from legacy v3.2 zero-entropy vault format.
        // Ignore write failures and exceptions (e.g., read-only location or OOM) so loading still succeeds.
        out_blob_guard.Reset();
        try {
            (void)SaveAccountsLocked(out_accounts);
        } catch (...) {
        }
    }
    return true;
}

// Caller must hold ScopedVaultMutex.
bool SaveAccountsLocked(const std::vector<AccountEntry>& accounts) {
    std::vector<uint8_t> plain_buf;
    ScopedVectorWiper<uint8_t> plain_guard(plain_buf);
    if (!SerializeAccounts(accounts, plain_buf)) {
        return false;
    }

    DATA_BLOB in_blob = {};
    in_blob.pbData = plain_buf.data();
    in_blob.cbData = static_cast<DWORD>(plain_buf.size());

    DATA_BLOB entropy_blob = MakeVaultEntropyBlob();
    DATA_BLOB out_blob = {};
    ScopedDpapiBlob out_blob_guard(out_blob, false);
    // Encrypt with Windows native DPAPI scoped to current user logon + application entropy; zero hardcoded keys.
    const BOOL enc_ok = CryptProtectData(
        &in_blob,
        kVaultDescription,
        &entropy_blob,
        nullptr,
        nullptr,
        CRYPTPROTECT_UI_FORBIDDEN,
        &out_blob);

    SecureWipeVector(plain_buf);
    if (!enc_ok || !out_blob.pbData) {
        return false;
    }

    if (out_blob.cbData == 0u || static_cast<size_t>(out_blob.cbData) > kMaxVaultCiphertextBytes) {
        return false;
    }

    const std::wstring vault_path = GetVaultFilePath(true);
    if (vault_path.empty()) {
        return false;
    }
    const std::wstring parent_dir = GetParentDirectory(vault_path);
    if (parent_dir.empty()) {
        return false;
    }
    const DWORD parent_attrs = GetFileAttributesW(parent_dir.c_str());
    if (parent_attrs == INVALID_FILE_ATTRIBUTES ||
        (parent_attrs & FILE_ATTRIBUTE_DIRECTORY) == 0 ||
        (parent_attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
        return false;
    }
    const DWORD pre_vault_attrs = GetFileAttributesW(vault_path.c_str());
    if (pre_vault_attrs != INVALID_FILE_ATTRIBUTES &&
        ((pre_vault_attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0 ||
         (pre_vault_attrs & FILE_ATTRIBUTE_DIRECTORY) != 0)) {
        return false;
    }

    // Restrict temp vault file to current user + NT AUTHORITY\SYSTEM atomically at creation time
    // (best-effort; falls back to nullptr on failure to preserve non-admin/portable compatibility).
    ScopedCurrentUserFileSecurity file_security;
    SECURITY_ATTRIBUTES* sa = file_security.Get();
    std::wstring temp_path;
    ScopedFileHandle file;
    for (int attempt = 0; attempt < 8; ++attempt) {
        temp_path = BuildUniqueTempPath(vault_path);
        file.Reset(CreateFileW(
            temp_path.c_str(),
            GENERIC_WRITE | FILE_READ_ATTRIBUTES,
            0,
            sa,
            CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
            nullptr));
        if (file.IsValid()) {
            break;
        }
        DWORD err = GetLastError();
        if (sa != nullptr && err != ERROR_FILE_EXISTS) {
            // Downgrade once to default inherited ACL on any non-collision failure
            // (covers ERROR_NOT_SUPPORTED, ERROR_INVALID_FUNCTION, ERROR_NO_SECURITY_ON_OBJECT,
            // ERROR_INVALID_ACL, ERROR_INVALID_SECURITY_DESCR, ERROR_ACCESS_DENIED, etc.).
            sa = nullptr;
            file.Reset(CreateFileW(
                temp_path.c_str(),
                GENERIC_WRITE | FILE_READ_ATTRIBUTES,
                0,
                nullptr,
                CREATE_NEW,
                FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
                nullptr));
            if (file.IsValid()) {
                break;
            }
            err = GetLastError();
        }
        if (err != ERROR_FILE_EXISTS) {
            break;
        }
    }

    if (!file.IsValid()) {
        return false;
    }
    if (!VerifyRegularDiskFileHandle(file.Get())) {
        file.Close();
        DeleteFileW(temp_path.c_str());
        return false;
    }

    const bool write_ok = WriteAllToFile(file.Get(), out_blob.pbData, static_cast<size_t>(out_blob.cbData));
    const BOOL flush_ok = write_ok ? FlushFileBuffers(file.Get()) : FALSE;
    const bool close_ok = file.Close();

    if (!write_ok || !flush_ok || !close_ok) {
        DeleteFileW(temp_path.c_str());
        return false;
    }

    const DWORD parent_attrs_before_move = GetFileAttributesW(parent_dir.c_str());
    if (parent_attrs_before_move == INVALID_FILE_ATTRIBUTES ||
        (parent_attrs_before_move & FILE_ATTRIBUTE_DIRECTORY) == 0 ||
        (parent_attrs_before_move & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
        DeleteFileW(temp_path.c_str());
        return false;
    }

    // Reject reparse points/directories on target vault.dat and clear READONLY if needed before atomic replacement.
    bool cleared_readonly = false;
    DWORD original_target_attrs = INVALID_FILE_ATTRIBUTES;
    const DWORD existing_attrs = GetFileAttributesW(vault_path.c_str());
    if (existing_attrs != INVALID_FILE_ATTRIBUTES) {
        if ((existing_attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0 ||
            (existing_attrs & FILE_ATTRIBUTE_DIRECTORY) != 0) {
            DeleteFileW(temp_path.c_str());
            return false;
        }
        ScopedFileHandle existing_file(CreateFileW(
            vault_path.c_str(),
            FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            nullptr,
            OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT,
            nullptr));
        if (existing_file.IsValid()) {
            if (!VerifyRegularDiskFileHandle(existing_file.Get())) {
                existing_file.Close();
                DeleteFileW(temp_path.c_str());
                return false;
            }
            existing_file.Close();
        } else {
            const DWORD open_err = GetLastError();
            if (open_err != ERROR_FILE_NOT_FOUND && open_err != ERROR_PATH_NOT_FOUND) {
                DeleteFileW(temp_path.c_str());
                return false;
            }
        }
        if ((existing_attrs & FILE_ATTRIBUTE_READONLY) != 0) {
            const DWORD writable_attrs = existing_attrs & ~FILE_ATTRIBUTE_READONLY;
            if (SetFileAttributesW(
                    vault_path.c_str(),
                    (writable_attrs != 0u) ? writable_attrs : FILE_ATTRIBUTE_NORMAL)) {
                cleared_readonly = true;
                original_target_attrs = existing_attrs;
            }
        }
    }

    // Retry MoveFileExW up to 5 times for transient AV / indexer file-lock contention.
    bool moved = false;
    for (int attempt = 0; attempt <= kMoveFileMaxRetries; ++attempt) {
        if (MoveFileExW(temp_path.c_str(), vault_path.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
            moved = true;
            break;
        }
        const DWORD err = GetLastError();
        if (attempt < kMoveFileMaxRetries &&
            (err == ERROR_ACCESS_DENIED || err == ERROR_SHARING_VIOLATION || err == ERROR_LOCK_VIOLATION)) {
            Sleep(25u * static_cast<DWORD>(attempt + 1));
            continue;
        }
        break;
    }

    if (!moved) {
        if (cleared_readonly && original_target_attrs != INVALID_FILE_ATTRIBUTES) {
            SetFileAttributesW(vault_path.c_str(), original_target_attrs);
        }
        DeleteFileW(temp_path.c_str());
        return false;
    }

    return true;
}

enum class VaultLoadStatus {
    kOk,
    kLockTimeout,
    kLockUnavailable,
    kCorruptedOrUnreadable,
};

enum class VaultTxStatus {
    kOk,
    kLockTimeout,
    kLockUnavailable,
    kFailed,
};

VaultLoadStatus LoadAccountsWithStatus(std::vector<AccountEntry>& out_accounts) {
    ScopedVaultMutex vault_lock;
    if (!vault_lock.IsLocked()) {
        SecureWipeAccounts(out_accounts);
        return vault_lock.TimedOut() ? VaultLoadStatus::kLockTimeout : VaultLoadStatus::kLockUnavailable;
    }
    return LoadAccountsLocked(out_accounts) ? VaultLoadStatus::kOk : VaultLoadStatus::kCorruptedOrUnreadable;
}

// Executes a full Read-Modify-Write vault transaction while holding Local\Clean4399_VaultLock.
// `mutator(latest, needs_save)` returns false to abort without saving.
template <typename MutatorFn>
VaultTxStatus ExecuteVaultTransaction(std::vector<AccountEntry>& in_out_accounts, MutatorFn&& mutator) {
    ScopedVaultMutex vault_lock;
    if (!vault_lock.IsLocked()) {
        return vault_lock.TimedOut() ? VaultTxStatus::kLockTimeout : VaultTxStatus::kLockUnavailable;
    }

    std::vector<AccountEntry> latest;
    ScopedAccountsWiper latest_guard(latest);
    bool loaded_legacy = false;
    if (!LoadAccountsLocked(latest, false, &loaded_legacy)) {
        return VaultTxStatus::kFailed;
    }

    bool needs_save = true;
    if (!mutator(latest, needs_save)) {
        return VaultTxStatus::kFailed;
    }

    if (needs_save) {
        if (!SaveAccountsLocked(latest)) {
            return VaultTxStatus::kFailed;
        }
    } else if (loaded_legacy) {
        // Best-effort transparent in-place upgrade from legacy v3.2 zero-entropy vault format
        // when the transaction itself is a no-op.
        try {
            (void)SaveAccountsLocked(latest);
        } catch (...) {
        }
    }

    SecureWipeAccounts(in_out_accounts);
    in_out_accounts = std::move(latest);
    latest_guard.Release();
    return VaultTxStatus::kOk;
}

void SetClipboardDwordFormat(UINT format, DWORD value) {
    if (format == 0u) {
        return;
    }
    HGLOBAL hmem = GlobalAlloc(GMEM_MOVEABLE, sizeof(DWORD));
    if (!hmem) {
        return;
    }
    void* dst = GlobalLock(hmem);
    if (!dst) {
        GlobalFree(hmem);
        return;
    }
    std::memcpy(dst, &value, sizeof(DWORD));
    GlobalUnlock(hmem);
    if (!SetClipboardData(format, hmem)) {
        GlobalFree(hmem);
    }
}

VOID CALLBACK ClipboardClearTimerProc(HWND /*hwnd*/, UINT /*uMsg*/, UINT_PTR idEvent, DWORD /*dwTime*/) {
    if (idEvent == 0 || idEvent != g_clipboard_timer_id) {
        if (idEvent != 0) {
            KillTimer(nullptr, idEvent);
        }
        return;
    }
    KillTimer(nullptr, idEvent);
    g_clipboard_timer_id = 0;

    const uint64_t state = g_clipboard_state.load(std::memory_order_acquire);
    if (!IsClipboardPending(state)) {
        return;
    }
    const DWORD expected_seq = UnpackClipboardSeq(state);
    if (GetClipboardSequenceNumber() != expected_seq) {
        g_clipboard_state.store(0ull, std::memory_order_release);
        g_clipboard_clear_retries = 0;
        return;
    }
    if (OpenClipboard(nullptr)) {
        if (GetClipboardSequenceNumber() == expected_seq) {
            EmptyClipboard();
        }
        CloseClipboard();
        g_clipboard_state.store(0ull, std::memory_order_release);
        g_clipboard_clear_retries = 0;
        return;
    }
    // Clipboard is temporarily busy; retry up to kClipboardClearMaxRetries times.
    if (g_clipboard_clear_retries < kClipboardClearMaxRetries) {
        ++g_clipboard_clear_retries;
        g_clipboard_timer_id = SetTimer(nullptr, 0, kClipboardClearRetryMs, ClipboardClearTimerProc);
        if (g_clipboard_timer_id != 0) {
            return;
        }
    }
    // Keep g_clipboard_state pending so FlushPendingClipboardClear / crash fallback
    // still attempts to clear the sensitive clipboard data if it remains unchanged.
    g_clipboard_clear_retries = 0;
}

bool ScheduleClipboardAutoClear() {
    if (g_clipboard_timer_id != 0) {
        KillTimer(nullptr, g_clipboard_timer_id);
        g_clipboard_timer_id = 0;
    }
    g_clipboard_clear_retries = 0;
    g_clipboard_timer_id = SetTimer(nullptr, 0, kClipboardAutoClearMs, ClipboardClearTimerProc);
    return g_clipboard_timer_id != 0;
}

bool CopyTextToClipboard(HWND owner, const std::wstring& text, bool* out_auto_clear_scheduled = nullptr) {
    if (out_auto_clear_scheduled) {
        *out_auto_clear_scheduled = false;
    }
    const size_t bytes = (text.size() + 1) * sizeof(wchar_t);
    HGLOBAL hmem = GlobalAlloc(GMEM_MOVEABLE, bytes);
    if (!hmem) {
        return false;
    }
    void* dst = GlobalLock(hmem);
    if (!dst) {
        GlobalFree(hmem);
        return false;
    }
    std::memcpy(dst, text.c_str(), bytes);
    GlobalUnlock(hmem);

    auto wipe_and_free = [&]() {
        void* wipe_ptr = GlobalLock(hmem);
        if (wipe_ptr) {
            SecureZeroMemory(wipe_ptr, bytes);
            GlobalUnlock(hmem);
        }
        GlobalFree(hmem);
    };

    constexpr int kOpenClipboardMaxAttempts = 5;
    bool opened = false;
    for (int attempt = 0; attempt < kOpenClipboardMaxAttempts; ++attempt) {
        if (OpenClipboard(owner)) {
            opened = true;
            break;
        }
        if (attempt + 1 < kOpenClipboardMaxAttempts) {
            Sleep(10);
        }
    }
    if (!opened) {
        wipe_and_free();
        return false;
    }
    EmptyClipboard();

    if (!SetClipboardData(CF_UNICODETEXT, hmem)) {
        wipe_and_free();
        CloseClipboard();
        return false;
    }

    // Prevent Windows 10/11 Clipboard History, Cloud Clipboard, and clipboard monitors from capturing credentials.
    static const UINT kFmtCanIncludeInHistory = RegisterClipboardFormatW(L"CanIncludeInClipboardHistory");
    static const UINT kFmtCanUploadToCloud = RegisterClipboardFormatW(L"CanUploadToCloudClipboard");
    static const UINT kFmtExcludeFromMonitor = RegisterClipboardFormatW(L"ExcludeClipboardContentFromMonitorProcessing");
    SetClipboardDwordFormat(kFmtCanIncludeInHistory, 0u);
    SetClipboardDwordFormat(kFmtCanUploadToCloud, 0u);
    SetClipboardDwordFormat(kFmtExcludeFromMonitor, 1u);

    // Record sequence number inside the clipboard lock right after SetClipboardData to minimize race.
    const DWORD seq_number = GetClipboardSequenceNumber();
    g_clipboard_state.store(PackClipboardState(true, seq_number), std::memory_order_release);
    CloseClipboard();
    const bool scheduled = ScheduleClipboardAutoClear();
    if (out_auto_clear_scheduled) {
        *out_auto_clear_scheduled = scheduled;
    }
    return true;
}

std::wstring ReadControlText(HWND ctrl) {
    const int len = GetWindowTextLengthW(ctrl);
    if (len <= 0) {
        return L"";
    }
    std::vector<wchar_t> buf(static_cast<size_t>(len) + 1, L'\0');
    ScopedVectorWiper<wchar_t> buf_guard(buf);
    GetWindowTextW(ctrl, buf.data(), len + 1);
    return std::wstring(buf.data());
}

std::wstring TrimWhitespace(const std::wstring& s) {
    size_t start = 0;
    while (start < s.size() && (s[start] == L' ' || s[start] == L'\t' || s[start] == L'\r' || s[start] == L'\n')) {
        ++start;
    }
    size_t end = s.size();
    while (end > start && (s[end - 1] == L' ' || s[end - 1] == L'\t' || s[end - 1] == L'\r' || s[end - 1] == L'\n')) {
        --end;
    }
    return s.substr(start, end - start);
}

std::wstring ReadTrimmedControlText(HWND ctrl) {
    std::wstring raw = ReadControlText(ctrl);
    ScopedWStringWiper raw_guard(raw);
    return TrimWhitespace(raw);
}

struct AccountDialogState;
void DestroyDialogFonts(AccountDialogState* st);

struct AccountDialogState {
    HWND hwnd = nullptr;
    HWND parent_hwnd = nullptr;
    HWND banner_label = nullptr;
    HWND list_view = nullptr;
    HWND btn_copy_user = nullptr;
    HWND btn_copy_pass = nullptr;
    HWND btn_delete = nullptr;
    HWND btn_add = nullptr;
    HWND btn_close = nullptr;
    HWND grp_add = nullptr;
    HWND lbl_tag = nullptr;
    HWND lbl_user = nullptr;
    HWND lbl_pass = nullptr;
    HWND lbl_note = nullptr;
    HWND edit_label = nullptr;
    HWND edit_user = nullptr;
    HWND edit_pass = nullptr;
    HWND edit_note = nullptr;
    HWND status_label = nullptr;
    HFONT ui_font = nullptr;
    HFONT bold_font = nullptr;
    HICON icon_big = nullptr;
    HICON icon_small = nullptr;
    bool owns_icon_big = false;
    bool owns_icon_small = false;
    UINT dpi = 96u;
    std::vector<AccountEntry> accounts;
    VaultLoadStatus load_status = VaultLoadStatus::kOk;
    bool closed = false;

    ~AccountDialogState() {
        DestroyDialogFonts(this);
        if (owns_icon_big && icon_big) {
            DestroyIcon(icon_big);
            icon_big = nullptr;
            owns_icon_big = false;
        }
        if (owns_icon_small && icon_small) {
            DestroyIcon(icon_small);
            icon_small = nullptr;
            owns_icon_small = false;
        }
    }
};

int GetSystemMetricForDpiSafe(int index, UINT dpi, int fallback_96) {
    using GetSystemMetricsForDpiFn = int(WINAPI*)(int, UINT);
    static GetSystemMetricsForDpiFn fn = []() -> GetSystemMetricsForDpiFn {
        HMODULE user32 = GetModuleHandleW(L"user32.dll");
        if (!user32) {
            return nullptr;
        }
        return reinterpret_cast<GetSystemMetricsForDpiFn>(
            reinterpret_cast<void*>(GetProcAddress(user32, "GetSystemMetricsForDpi")));
    }();
    const UINT safe_dpi = (dpi >= 96u) ? dpi : 96u;
    if (fn) {
        const int val = fn(index, safe_dpi);
        if (val > 0) {
            return val;
        }
    }
    return (std::max)(16, MulDiv(fallback_96, static_cast<int>(safe_dpi), 96));
}

void DestroyDialogIcons(AccountDialogState* st) {
    if (!st) {
        return;
    }
    if (st->owns_icon_big && st->icon_big) {
        DestroyIcon(st->icon_big);
    }
    if (st->owns_icon_small && st->icon_small) {
        DestroyIcon(st->icon_small);
    }
    st->icon_big = nullptr;
    st->icon_small = nullptr;
    st->owns_icon_big = false;
    st->owns_icon_small = false;
}

void ApplyDialogIcons(AccountDialogState* st) {
    if (!st || !st->hwnd) {
        return;
    }
    HINSTANCE hinst = GetModuleHandleW(nullptr);
    const UINT safe_dpi = (st->dpi >= 96u) ? st->dpi : 96u;
    const int cx_big = GetSystemMetricForDpiSafe(SM_CXICON, safe_dpi, 32);
    const int cy_big = GetSystemMetricForDpiSafe(SM_CYICON, safe_dpi, 32);
    const int cx_small = GetSystemMetricForDpiSafe(SM_CXSMICON, safe_dpi, 16);
    const int cy_small = GetSystemMetricForDpiSafe(SM_CYSMICON, safe_dpi, 16);

    bool new_owns_big = false;
    HICON new_big = static_cast<HICON>(LoadImageW(
        hinst, MAKEINTRESOURCEW(IDI_APP_ICON), IMAGE_ICON, cx_big, cy_big, LR_DEFAULTCOLOR));
    if (new_big) {
        new_owns_big = true;
    } else {
        new_big = LoadIconW(nullptr, IDI_APPLICATION);
    }

    bool new_owns_small = false;
    HICON new_small = static_cast<HICON>(LoadImageW(
        hinst, MAKEINTRESOURCEW(IDI_APP_ICON), IMAGE_ICON, cx_small, cy_small, LR_DEFAULTCOLOR));
    if (new_small) {
        new_owns_small = true;
    } else {
        new_small = LoadIconW(nullptr, IDI_APPLICATION);
    }

    HICON old_big = st->icon_big;
    bool old_owns_big = st->owns_icon_big;
    HICON old_small = st->icon_small;
    bool old_owns_small = st->owns_icon_small;

    st->icon_big = new_big;
    st->owns_icon_big = new_owns_big;
    st->icon_small = new_small;
    st->owns_icon_small = new_owns_small;

    SendMessageW(st->hwnd, WM_SETICON, ICON_BIG, reinterpret_cast<LPARAM>(st->icon_big));
    SendMessageW(st->hwnd, WM_SETICON, ICON_SMALL, reinterpret_cast<LPARAM>(st->icon_small));

    if (old_owns_big && old_big && old_big != st->icon_big) {
        DestroyIcon(old_big);
    }
    if (old_owns_small && old_small && old_small != st->icon_small) {
        DestroyIcon(old_small);
    }
}

void DeleteFontIfOwned(HFONT& font) {
    if (font && font != GetStockObject(DEFAULT_GUI_FONT)) {
        DeleteObject(font);
    }
    font = nullptr;
}

void DestroyDialogFonts(AccountDialogState* st) {
    if (!st) {
        return;
    }
    DeleteFontIfOwned(st->ui_font);
    DeleteFontIfOwned(st->bold_font);
}

void BuildDialogFonts(UINT dpi, HFONT& out_ui_font, HFONT& out_bold_font) {
    LOGFONTW lf = {};
    NONCLIENTMETRICSW ncm = {};
    ncm.cbSize = sizeof(ncm);
    if (SystemParametersInfoW(SPI_GETNONCLIENTMETRICS, sizeof(ncm), &ncm, 0)) {
        lf = ncm.lfMessageFont;
    } else {
        lf.lfCharSet = DEFAULT_CHARSET;
        lf.lfWeight = FW_NORMAL;
        std::wcsncpy(lf.lfFaceName, L"Segoe UI", LF_FACESIZE - 1);
        lf.lfFaceName[LF_FACESIZE - 1] = L'\0';
    }
    lf.lfHeight = -MulDiv(9, static_cast<int>(dpi), 72);
    lf.lfWeight = FW_NORMAL;

    out_ui_font = CreateFontIndirectW(&lf);
    if (!out_ui_font) {
        out_ui_font = static_cast<HFONT>(GetStockObject(DEFAULT_GUI_FONT));
    }

    LOGFONTW bold_lf = lf;
    bold_lf.lfWeight = FW_SEMIBOLD;
    out_bold_font = CreateFontIndirectW(&bold_lf);
}

void ApplyDialogFonts(AccountDialogState* st) {
    if (!st || !st->hwnd) {
        return;
    }
    st->dpi = (st->dpi >= 72u) ? st->dpi : 96u;

    // Create new fonts first and switch all child controls before freeing old HFONTs (prevents UAF).
    HFONT old_ui_font = st->ui_font;
    HFONT old_bold_font = st->bold_font;
    HFONT new_ui_font = nullptr;
    HFONT new_bold_font = nullptr;
    BuildDialogFonts(st->dpi, new_ui_font, new_bold_font);
    st->ui_font = new_ui_font;
    st->bold_font = new_bold_font;

    auto apply_font = [&](HWND ctrl, bool bold = false) {
        HFONT f = (bold && st->bold_font) ? st->bold_font : st->ui_font;
        if (f && ctrl) {
            SendMessageW(ctrl, WM_SETFONT, reinterpret_cast<WPARAM>(f), FALSE);
        }
    };

    apply_font(st->banner_label, true);
    apply_font(st->list_view);
    apply_font(st->btn_copy_user);
    apply_font(st->btn_copy_pass);
    apply_font(st->btn_delete);
    apply_font(st->status_label);
    apply_font(st->grp_add);
    apply_font(st->lbl_tag);
    apply_font(st->edit_label);
    apply_font(st->lbl_user);
    apply_font(st->edit_user);
    apply_font(st->lbl_pass);
    apply_font(st->edit_pass);
    apply_font(st->lbl_note);
    apply_font(st->edit_note);
    apply_font(st->btn_add);
    apply_font(st->btn_close);

    // Now that every child control references the new font, safely release the old HFONT handles.
    if (old_ui_font != st->ui_font) {
        DeleteFontIfOwned(old_ui_font);
    }
    if (old_bold_font != st->bold_font) {
        DeleteFontIfOwned(old_bold_font);
    }
}

void ApplyDialogDpiLayout(AccountDialogState* st, UINT dpi) {
    if (!st || !st->hwnd) {
        return;
    }
    st->dpi = (dpi >= 72u) ? dpi : 96u;
    ApplyDialogFonts(st);
    ApplyDialogIcons(st);

    auto s = [d = st->dpi](int px96) -> int {
        return ScaleForDpi(px96, d);
    };
    auto place = [&](HWND ctrl, int x, int y, int w, int h) {
        if (!ctrl) {
            return;
        }
        MoveWindow(ctrl, s(x), s(y), s(w), s(h), TRUE);
    };

    place(st->banner_label, 16, 12, 608, 36);
    place(st->list_view,    16, 54, 608, 196);

    const int col_widths96[4] = { 120, 165, 95, 206 };
    if (st->list_view) {
        for (int i = 0; i < 4; ++i) {
            ListView_SetColumnWidth(st->list_view, i, s(col_widths96[i]));
        }
    }

    place(st->btn_copy_user, 16,  260, 98,  28);
    place(st->btn_copy_pass, 122, 260, 92,  28);
    place(st->btn_delete,    222, 260, 92,  28);
    place(st->status_label,  324, 266, 300, 20);

    place(st->grp_add,       16,  298, 608, 108);
    place(st->lbl_tag,       30,  326, 48,  20);
    place(st->edit_label,    80,  322, 205, 24);
    place(st->lbl_user,      304, 326, 56,  20);
    place(st->edit_user,     364, 322, 244, 24);
    place(st->lbl_pass,      30,  362, 48,  20);
    place(st->edit_pass,     80,  358, 205, 24);
    place(st->lbl_note,      304, 362, 56,  20);
    place(st->edit_note,     364, 358, 244, 24);

    place(st->btn_add,       420, 416, 98,  28);
    place(st->btn_close,     526, 416, 98,  28);

    InvalidateRect(st->hwnd, nullptr, TRUE);
}

class ScopedRedrawGuard {
public:
    explicit ScopedRedrawGuard(HWND hwnd) noexcept : hwnd_(hwnd) {
        if (hwnd_ && IsWindow(hwnd_)) {
            SendMessageW(hwnd_, WM_SETREDRAW, FALSE, 0);
            active_ = true;
        }
    }
    ~ScopedRedrawGuard() noexcept {
        if (active_ && IsWindow(hwnd_)) {
            SendMessageW(hwnd_, WM_SETREDRAW, TRUE, 0);
            RedrawWindow(hwnd_, nullptr, nullptr, RDW_ERASE | RDW_FRAME | RDW_INVALIDATE | RDW_ALLCHILDREN);
        }
    }
    ScopedRedrawGuard(const ScopedRedrawGuard&) = delete;
    ScopedRedrawGuard& operator=(const ScopedRedrawGuard&) = delete;

private:
    HWND hwnd_ = nullptr;
    bool active_ = false;
};

void RefreshAccountListView(AccountDialogState* st) {
    if (!st || !st->list_view) {
        return;
    }
    ScopedRedrawGuard redraw_guard(st->list_view);
    ListView_DeleteAllItems(st->list_view);
    ListView_SetItemCount(st->list_view, static_cast<int>(st->accounts.size()));

    for (size_t i = 0; i < st->accounts.size(); ++i) {
        const auto& acc = st->accounts[i];
        LVITEMW item = {};
        item.mask = LVIF_TEXT;
        item.iItem = static_cast<int>(i);
        item.iSubItem = 0;
        item.pszText = const_cast<wchar_t*>(acc.label.empty() ? L"(未命名)" : acc.label.c_str());
        const int idx = ListView_InsertItem(st->list_view, &item);
        if (idx >= 0) {
            const wchar_t* masked_pass = acc.password.empty() ? L"(空)" : L"••••••••";
            ListView_SetItemText(st->list_view, idx, 1, const_cast<wchar_t*>(acc.username.c_str()));
            ListView_SetItemText(st->list_view, idx, 2, const_cast<wchar_t*>(masked_pass));
            ListView_SetItemText(st->list_view, idx, 3, const_cast<wchar_t*>(acc.note.c_str()));
        }
    }
}

void SetDialogStatus(AccountDialogState* st, const wchar_t* text) {
    if (st && st->status_label) {
        SetWindowTextW(st->status_label, text);
    }
}

int GetSelectedAccountIndex(AccountDialogState* st) {
    if (!st || !st->list_view) {
        return -1;
    }
    const int idx = ListView_GetNextItem(st->list_view, -1, LVNI_SELECTED);
    if (idx < 0 || static_cast<size_t>(idx) >= st->accounts.size()) {
        return -1;
    }
    return idx;
}

void CreateDialogControls(AccountDialogState* st) {
    HINSTANCE hinst = GetModuleHandleW(nullptr);
    HWND hwnd = st->hwnd;

    if (st->dpi < 72u) {
        const UINT dpi = GetWindowDpi(hwnd);
        st->dpi = (dpi >= 96u) ? dpi : 96u;
    }
    auto s = [d = st->dpi](int px96) -> int {
        return ScaleForDpi(px96, d);
    };

    // Top security / warning banner
    const wchar_t* banner_text = L"安全保护：所有账号凭证均由 Windows DPAPI 本机账户加密保护（零硬编码密钥）";
    if (st->load_status == VaultLoadStatus::kLockTimeout) {
        banner_text = L"提示：凭证库正被其他实例占用（等待锁超时），已临时锁定写入。请稍后关闭并重新打开本窗口重试。";
    } else if (st->load_status == VaultLoadStatus::kLockUnavailable) {
        banner_text = L"提示：暂时无法获取凭证库互斥锁（可能正被其他权限级别的实例占用），已临时锁定写入。请勿删除 vault.dat，关闭占用实例后重试。";
    } else if (st->load_status == VaultLoadStatus::kCorruptedOrUnreadable) {
        banner_text = L"警告：现有凭证库读取或解密失败！已锁定写入以防覆盖，请先手动备份或移除 vault.dat。";
    }
    st->banner_label = CreateWindowExW(
        0, L"STATIC",
        banner_text,
        WS_CHILD | WS_VISIBLE | SS_LEFT,
        s(16), s(12), s(608), s(36), hwnd, nullptr, hinst, nullptr);

    // Account ListView
    st->list_view = CreateWindowExW(
        WS_EX_CLIENTEDGE, WC_LISTVIEWW, L"",
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | LVS_REPORT | LVS_SINGLESEL | LVS_SHOWSELALWAYS,
        s(16), s(54), s(608), s(196), hwnd, reinterpret_cast<HMENU>(static_cast<INT_PTR>(kIdListAccounts)), hinst, nullptr);
    ListView_SetExtendedListViewStyle(st->list_view, LVS_EX_FULLROWSELECT | LVS_EX_GRIDLINES);

    struct ColDef {
        const wchar_t* title;
        int width;
    };
    const ColDef cols[] = {
        { L"账号标签", 120 },
        { L"用户名",   165 },
        { L"密码",     95  },
        { L"备注",     206 }
    };
    for (int i = 0; i < 4; ++i) {
        LVCOLUMNW col = {};
        col.mask = LVCF_TEXT | LVCF_WIDTH | LVCF_SUBITEM;
        col.iSubItem = i;
        col.cx = s(cols[i].width);
        col.pszText = const_cast<wchar_t*>(cols[i].title);
        ListView_InsertColumn(st->list_view, i, &col);
    }

    // Action buttons row
    st->btn_copy_user = CreateWindowExW(
        0, L"BUTTON", L"复制用户名",
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON,
        s(16), s(260), s(98), s(28), hwnd, reinterpret_cast<HMENU>(static_cast<INT_PTR>(kIdBtnCopyUser)), hinst, nullptr);

    st->btn_copy_pass = CreateWindowExW(
        0, L"BUTTON", L"复制密码",
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON,
        s(122), s(260), s(92), s(28), hwnd, reinterpret_cast<HMENU>(static_cast<INT_PTR>(kIdBtnCopyPass)), hinst, nullptr);

    st->btn_delete = CreateWindowExW(
        0, L"BUTTON", L"删除选中",
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON,
        s(222), s(260), s(92), s(28), hwnd, reinterpret_cast<HMENU>(static_cast<INT_PTR>(kIdBtnDelete)), hinst, nullptr);

    st->status_label = CreateWindowExW(
        0, L"STATIC", L"",
        WS_CHILD | WS_VISIBLE | SS_RIGHT,
        s(324), s(266), s(300), s(20), hwnd, reinterpret_cast<HMENU>(static_cast<INT_PTR>(kIdStaticStatus)), hinst, nullptr);

    // Add Account group box
    st->grp_add = CreateWindowExW(
        0, L"BUTTON", L"新增账号",
        WS_CHILD | WS_VISIBLE | BS_GROUPBOX,
        s(16), s(298), s(608), s(108), hwnd, nullptr, hinst, nullptr);

    // Row 1 inside group box: Label & Username
    st->lbl_tag = CreateWindowExW(0, L"STATIC", L"标签:", WS_CHILD | WS_VISIBLE, s(30), s(326), s(48), s(20), hwnd, nullptr, hinst, nullptr);
    st->edit_label = CreateWindowExW(
        WS_EX_CLIENTEDGE, L"EDIT", L"",
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | ES_AUTOHSCROLL,
        s(80), s(322), s(205), s(24), hwnd, reinterpret_cast<HMENU>(static_cast<INT_PTR>(kIdEditLabel)), hinst, nullptr);

    st->lbl_user = CreateWindowExW(0, L"STATIC", L"用户名:", WS_CHILD | WS_VISIBLE, s(304), s(326), s(56), s(20), hwnd, nullptr, hinst, nullptr);
    st->edit_user = CreateWindowExW(
        WS_EX_CLIENTEDGE, L"EDIT", L"",
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | ES_AUTOHSCROLL,
        s(364), s(322), s(244), s(24), hwnd, reinterpret_cast<HMENU>(static_cast<INT_PTR>(kIdEditUser)), hinst, nullptr);

    // Row 2 inside group box: Password & Note
    st->lbl_pass = CreateWindowExW(0, L"STATIC", L"密码:", WS_CHILD | WS_VISIBLE, s(30), s(362), s(48), s(20), hwnd, nullptr, hinst, nullptr);
    st->edit_pass = CreateWindowExW(
        WS_EX_CLIENTEDGE, L"EDIT", L"",
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | ES_AUTOHSCROLL | ES_PASSWORD,
        s(80), s(358), s(205), s(24), hwnd, reinterpret_cast<HMENU>(static_cast<INT_PTR>(kIdEditPass)), hinst, nullptr);

    st->lbl_note = CreateWindowExW(0, L"STATIC", L"备注:", WS_CHILD | WS_VISIBLE, s(304), s(362), s(56), s(20), hwnd, nullptr, hinst, nullptr);
    st->edit_note = CreateWindowExW(
        WS_EX_CLIENTEDGE, L"EDIT", L"",
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | ES_AUTOHSCROLL,
        s(364), s(358), s(244), s(24), hwnd, reinterpret_cast<HMENU>(static_cast<INT_PTR>(kIdEditNote)), hinst, nullptr);

    // Bottom buttons: Add & Close
    st->btn_add = CreateWindowExW(
        0, L"BUTTON", L"添加账号",
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_DEFPUSHBUTTON,
        s(420), s(416), s(98), s(28), hwnd, reinterpret_cast<HMENU>(static_cast<INT_PTR>(kIdBtnAdd)), hinst, nullptr);

    st->btn_close = CreateWindowExW(
        0, L"BUTTON", L"关闭",
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON,
        s(526), s(416), s(98), s(28), hwnd, reinterpret_cast<HMENU>(static_cast<INT_PTR>(kIdBtnClose)), hinst, nullptr);

    ApplyDialogFonts(st);

    // Refuse any modifications when existing vault failed to load to prevent accidental overwrite.
    if (st->load_status != VaultLoadStatus::kOk) {
        EnableWindow(st->btn_copy_user, FALSE);
        EnableWindow(st->btn_copy_pass, FALSE);
        EnableWindow(st->btn_delete, FALSE);
        EnableWindow(st->btn_add, FALSE);
        EnableWindow(st->edit_label, FALSE);
        EnableWindow(st->edit_user, FALSE);
        EnableWindow(st->edit_pass, FALSE);
        EnableWindow(st->edit_note, FALSE);
        const wchar_t* status_text = L"只读锁定：请先备份或移除损坏的 vault.dat";
        if (st->load_status == VaultLoadStatus::kLockTimeout) {
            status_text = L"凭证库正被其他实例占用，请稍后重新打开重试";
        } else if (st->load_status == VaultLoadStatus::kLockUnavailable) {
            status_text = L"无法获取凭证库锁（文件未损坏），请关闭其他实例后重试";
        }
        SetDialogStatus(st, status_text);
    }
}

void HandleAddAccount(AccountDialogState* st) {
    if (!st || st->load_status != VaultLoadStatus::kOk) {
        const bool is_lock_issue =
            (st && (st->load_status == VaultLoadStatus::kLockTimeout ||
                    st->load_status == VaultLoadStatus::kLockUnavailable));
        const wchar_t* msg = L"现有凭证库加载失败，已禁止修改或覆盖 vault.dat。请先手动备份或移除损坏的文件。";
        if (st && st->load_status == VaultLoadStatus::kLockTimeout) {
            msg = L"打开窗口时等待凭证库锁超时，已临时锁定写入。请稍后关闭并重新打开账号管理窗口重试。";
        } else if (st && st->load_status == VaultLoadStatus::kLockUnavailable) {
            msg = L"打开窗口时无法获取凭证库互斥锁（可能正被其他权限级别的实例占用），已临时锁定写入。您的凭证库文件并未损坏，请关闭占用实例后重试。";
        }
        MessageBoxW(
            st ? st->hwnd : nullptr,
            msg,
            is_lock_issue ? L"凭证库正忙" : L"操作已阻止",
            MB_OK | MB_ICONWARNING);
        return;
    }

    std::wstring label = ReadTrimmedControlText(st->edit_label);
    ScopedWStringWiper label_guard(label);
    std::wstring user = ReadTrimmedControlText(st->edit_user);
    ScopedWStringWiper user_guard(user);
    std::wstring pass = ReadControlText(st->edit_pass);
    ScopedWStringWiper pass_guard(pass);
    std::wstring note = ReadTrimmedControlText(st->edit_note);
    ScopedWStringWiper note_guard(note);

    if (user.empty()) {
        MessageBoxW(st->hwnd, L"请输入用户名。", L"提示", MB_OK | MB_ICONWARNING);
        SetFocus(st->edit_user);
        return;
    }

    if (label.empty()) {
        label = user;
    }

    AccountEntry entry;
    ScopedAccountEntryWiper entry_guard(entry);
    entry.label = std::move(label);
    entry.username = std::move(user);
    entry.password = std::move(pass);
    entry.note = std::move(note);

    const VaultTxStatus tx_status = ExecuteVaultTransaction(
        st->accounts,
        [&](std::vector<AccountEntry>& latest, bool& needs_save) -> bool {
            SecurePushBackAccount(latest, std::move(entry));
            needs_save = true;
            return true;
        });

    if (tx_status == VaultTxStatus::kLockTimeout) {
        MessageBoxW(st->hwnd, L"凭证库正被其他实例占用（等待锁超时 5 秒），本次添加未保存，请稍后重试。", L"凭证库正忙", MB_OK | MB_ICONWARNING);
        return;
    }
    if (tx_status == VaultTxStatus::kLockUnavailable) {
        MessageBoxW(st->hwnd, L"无法获取凭证库互斥锁（可能正被其他权限级别的实例占用或权限不足），本次添加未保存，请稍后重试。", L"凭证库锁不可用", MB_OK | MB_ICONWARNING);
        return;
    }
    if (tx_status != VaultTxStatus::kOk) {
        MessageBoxW(st->hwnd, L"保存加密凭证库失败，请检查输入长度或当前用户目录写入权限。", L"错误", MB_OK | MB_ICONERROR);
        return;
    }

    SetWindowTextW(st->edit_label, L"");
    SetWindowTextW(st->edit_user, L"");
    SecureClearEditControl(st->edit_pass);
    SetWindowTextW(st->edit_note, L"");

    RefreshAccountListView(st);
    const int last_idx = static_cast<int>(st->accounts.size()) - 1;
    if (last_idx >= 0) {
        ListView_SetItemState(st->list_view, last_idx, LVIS_SELECTED | LVIS_FOCUSED, LVIS_SELECTED | LVIS_FOCUSED);
        ListView_EnsureVisible(st->list_view, last_idx, FALSE);
    }
    SetDialogStatus(st, L"已加密保存到本地保险库");
}

void HandleDeleteAccount(AccountDialogState* st) {
    if (!st || st->load_status != VaultLoadStatus::kOk) {
        const bool is_lock_issue =
            (st && (st->load_status == VaultLoadStatus::kLockTimeout ||
                    st->load_status == VaultLoadStatus::kLockUnavailable));
        const wchar_t* msg = L"现有凭证库加载失败，已禁止修改或覆盖 vault.dat。请先手动备份或移除损坏的文件。";
        if (st && st->load_status == VaultLoadStatus::kLockTimeout) {
            msg = L"打开窗口时等待凭证库锁超时，已临时锁定写入。请稍后关闭并重新打开账号管理窗口重试。";
        } else if (st && st->load_status == VaultLoadStatus::kLockUnavailable) {
            msg = L"打开窗口时无法获取凭证库互斥锁（可能正被其他权限级别的实例占用），已临时锁定写入。您的凭证库文件并未损坏，请关闭占用实例后重试。";
        }
        MessageBoxW(
            st ? st->hwnd : nullptr,
            msg,
            is_lock_issue ? L"凭证库正忙" : L"操作已阻止",
            MB_OK | MB_ICONWARNING);
        return;
    }

    const int idx = GetSelectedAccountIndex(st);
    if (idx < 0) {
        MessageBoxW(st->hwnd, L"请先在列表中选择要删除的账号。", L"提示", MB_OK | MB_ICONINFORMATION);
        return;
    }

    AccountEntry target;
    ScopedAccountEntryWiper target_guard(target);
    target = st->accounts[static_cast<size_t>(idx)];

    auto entries_equal = [](const AccountEntry& a, const AccountEntry& b) {
        return a.label == b.label && a.username == b.username &&
               a.password == b.password && a.note == b.note;
    };

    {
        std::wstring prompt;
        ScopedWStringWiper prompt_guard(prompt);
        prompt.reserve(target.username.size() + 12u);
        prompt.assign(L"确定要删除账号“");
        prompt.append(target.username);
        prompt.append(L"”吗？");
        if (MessageBoxW(st->hwnd, prompt.c_str(), L"确认删除", MB_YESNO | MB_ICONQUESTION) != IDYES) {
            return;
        }
    }

    if (!(!st->closed && idx >= 0 && static_cast<size_t>(idx) < st->accounts.size() &&
          entries_equal(st->accounts[static_cast<size_t>(idx)], target))) {
        return;
    }

    bool removed_by_this_instance = false;
    const VaultTxStatus tx_status = ExecuteVaultTransaction(
        st->accounts,
        [&](std::vector<AccountEntry>& latest, bool& needs_save) -> bool {
            size_t remove_pos = latest.size();
            if (static_cast<size_t>(idx) < latest.size() && entries_equal(latest[static_cast<size_t>(idx)], target)) {
                remove_pos = static_cast<size_t>(idx);
            } else {
                for (size_t i = 0; i < latest.size(); ++i) {
                    if (entries_equal(latest[i], target)) {
                        remove_pos = i;
                        break;
                    }
                }
            }
            if (remove_pos < latest.size()) {
                SecureWipeAccountEntry(latest[remove_pos]);
                for (size_t i = remove_pos; i + 1 < latest.size(); ++i) {
                    latest[i] = std::move(latest[i + 1]);
                    SecureWipeAccountEntry(latest[i + 1]);
                }
                latest.pop_back();
                removed_by_this_instance = true;
                needs_save = true;
            } else {
                // Already removed concurrently by another instance; keep reloaded state in sync.
                removed_by_this_instance = false;
                needs_save = false;
            }
            return true;
        });

    if (tx_status == VaultTxStatus::kLockTimeout) {
        MessageBoxW(st->hwnd, L"凭证库正被其他实例占用（等待锁超时 5 秒），本次删除未执行，请稍后重试。", L"凭证库正忙", MB_OK | MB_ICONWARNING);
        return;
    }
    if (tx_status == VaultTxStatus::kLockUnavailable) {
        MessageBoxW(st->hwnd, L"无法获取凭证库互斥锁（可能正被其他权限级别的实例占用或权限不足），本次删除未执行，请稍后重试。", L"凭证库锁不可用", MB_OK | MB_ICONWARNING);
        return;
    }
    if (tx_status != VaultTxStatus::kOk) {
        MessageBoxW(st->hwnd, L"更新加密凭证库失败。", L"错误", MB_OK | MB_ICONERROR);
        return;
    }

    RefreshAccountListView(st);
    SetDialogStatus(st, removed_by_this_instance ? L"已删除所选账号" : L"该账号已被其他窗口删除");
}

void HandleCopyField(AccountDialogState* st, bool copy_password) {
    if (!st) {
        return;
    }
    const int idx = GetSelectedAccountIndex(st);
    if (idx < 0) {
        MessageBoxW(st->hwnd, L"请先在列表中选择一个账号。", L"提示", MB_OK | MB_ICONINFORMATION);
        return;
    }

    const auto& entry = st->accounts[static_cast<size_t>(idx)];
    if (copy_password && entry.password.empty()) {
        MessageBoxW(st->hwnd, L"该账号未设置密码", L"提示", MB_OK | MB_ICONINFORMATION);
        return;
    }
    const std::wstring& value = copy_password ? entry.password : entry.username;
    bool auto_clear_scheduled = false;
    if (CopyTextToClipboard(st->hwnd, value, &auto_clear_scheduled)) {
        if (auto_clear_scheduled) {
            SetDialogStatus(
                st,
                copy_password ? L"已复制密码到剪贴板（30秒后自动清空）" : L"已复制用户名到剪贴板（30秒后自动清空）");
        } else {
            SetDialogStatus(
                st,
                copy_password
                    ? L"已复制密码到剪贴板（自动清空定时器启动失败，请粘贴后手动清空剪贴板）"
                    : L"已复制用户名到剪贴板（自动清空定时器启动失败，请粘贴后手动清空剪贴板）");
        }
    } else {
        MessageBoxW(st->hwnd, L"无法打开系统剪贴板，请重试。", L"错误", MB_OK | MB_ICONERROR);
    }
}

void CloseAccountDialog(AccountDialogState* st) {
    if (!st || st->closed) {
        return;
    }
    st->closed = true;
    SecureClearEditControl(st->edit_pass);
    if (st->parent_hwnd && IsWindow(st->parent_hwnd)) {
        EnableWindow(st->parent_hwnd, TRUE);
        SetForegroundWindow(st->parent_hwnd);
    }
    if (st->hwnd && IsWindow(st->hwnd)) {
        DestroyWindow(st->hwnd);
    }
}

struct ClampedDialogLayout {
    int x = CW_USEDEFAULT;
    int y = CW_USEDEFAULT;
    int width = 0;
    int height = 0;
    UINT effective_dpi = 96u;
};

bool GetMonitorWorkAreaForWindow(HWND hwnd, RECT& out_work_rc) {
    HMONITOR mon = nullptr;
    if (hwnd && IsWindow(hwnd)) {
        mon = MonitorFromWindow(hwnd, MONITOR_DEFAULTTONEAREST);
    }
    if (!mon) {
        const POINT origin = { 0, 0 };
        mon = MonitorFromPoint(origin, MONITOR_DEFAULTTOPRIMARY);
    }
    if (mon) {
        MONITORINFO mi = {};
        mi.cbSize = sizeof(mi);
        if (GetMonitorInfoW(mon, &mi)) {
            out_work_rc = mi.rcWork;
            return true;
        }
    }
    return SystemParametersInfoW(SPI_GETWORKAREA, 0, &out_work_rc, 0) != FALSE;
}

ClampedDialogLayout ComputeClampedDialogLayout(
    UINT desired_dpi,
    DWORD style,
    DWORD ex_style,
    const RECT* work_bounds,
    const RECT* center_ref_rc) {
    ClampedDialogLayout out;
    const UINT base_dpi = (desired_dpi >= 96u) ? desired_dpi : 96u;
    const int ideal_cw = ScaleForDpi(kDialogClientWidth96, base_dpi);
    const int ideal_ch = ScaleForDpi(kDialogClientHeight96, base_dpi);
    RECT rc = { 0, 0, ideal_cw, ideal_ch };
    AdjustRectForDpi(&rc, style, FALSE, ex_style, base_dpi);
    const int ideal_w = rc.right - rc.left;
    const int ideal_h = rc.bottom - rc.top;

    out.width = ideal_w;
    out.height = ideal_h;
    out.effective_dpi = base_dpi;

    if (work_bounds) {
        const int work_w = std::max(1, static_cast<int>(work_bounds->right - work_bounds->left));
        const int work_h = std::max(1, static_cast<int>(work_bounds->bottom - work_bounds->top));
        if (out.width > work_w || out.height > work_h) {
            const int nc_w = std::max(0, ideal_w - ideal_cw);
            const int nc_h = std::max(0, ideal_h - ideal_ch);
            const int avail_cw = std::max(1, std::min(ideal_w, work_w) - nc_w);
            const int avail_ch = std::max(1, std::min(ideal_h, work_h) - nc_h);
            const int dpi_w = MulDiv(96, avail_cw, kDialogClientWidth96);
            const int dpi_h = MulDiv(96, avail_ch, kDialogClientHeight96);
            const int fit_dpi = std::max(72, std::min(dpi_w, dpi_h));
            out.effective_dpi = std::min(base_dpi, static_cast<UINT>(fit_dpi));

            const int scaled_cw = ScaleForDpi(kDialogClientWidth96, out.effective_dpi);
            const int scaled_ch = ScaleForDpi(kDialogClientHeight96, out.effective_dpi);
            RECT scaled_rc = { 0, 0, scaled_cw, scaled_ch };
            AdjustRectForDpi(&scaled_rc, style, FALSE, ex_style, base_dpi);
            out.width = std::min(std::max(1, static_cast<int>(scaled_rc.right - scaled_rc.left)), work_w);
            out.height = std::min(std::max(1, static_cast<int>(scaled_rc.bottom - scaled_rc.top)), work_h);
        }

        const RECT& anchor = center_ref_rc ? *center_ref_rc : *work_bounds;
        out.x = anchor.left + ((anchor.right - anchor.left) - out.width) / 2;
        out.y = anchor.top + ((anchor.bottom - anchor.top) - out.height) / 2;
        if (out.x + out.width > work_bounds->right) out.x = work_bounds->right - out.width;
        if (out.y + out.height > work_bounds->bottom) out.y = work_bounds->bottom - out.height;
        if (out.x < work_bounds->left) out.x = work_bounds->left;
        if (out.y < work_bounds->top) out.y = work_bounds->top;
    }

    return out;
}

LRESULT CALLBACK AccountManagerWndProc(HWND hwnd, UINT msg, WPARAM wparam, LPARAM lparam) {
    AccountDialogState* st = reinterpret_cast<AccountDialogState*>(GetWindowLongPtrW(hwnd, GWLP_USERDATA));

    try {
        switch (msg) {
        case WM_NCCREATE: {
            auto* cs = reinterpret_cast<CREATESTRUCTW*>(lparam);
            st = reinterpret_cast<AccountDialogState*>(cs->lpCreateParams);
            if (st) {
                st->hwnd = hwnd;
                SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(st));
            }
            return DefWindowProcW(hwnd, msg, wparam, lparam);
        }
        case WM_CREATE:
            if (st) {
                ApplyDialogIcons(st);
                CreateDialogControls(st);
                RefreshAccountListView(st);
            }
            return 0;

        case DM_GETDEFID: {
            if (st && st->btn_add && IsWindowEnabled(st->btn_add)) {
                return MAKELRESULT(kIdBtnAdd, DC_HASDEFID);
            }
            return 0;
        }

        case WM_DPICHANGED: {
            if (st) {
                const UINT new_dpi = HIWORD(wparam);
                if (new_dpi >= 96u) {
                    const DWORD style = static_cast<DWORD>(GetWindowLongPtrW(hwnd, GWL_STYLE));
                    const DWORD ex_style = static_cast<DWORD>(GetWindowLongPtrW(hwnd, GWL_EXSTYLE));
                    const RECT* suggested = reinterpret_cast<const RECT*>(lparam);
                    RECT work_rc = {};
                    bool has_work = false;
                    if (suggested) {
                        HMONITOR target_mon = MonitorFromRect(suggested, MONITOR_DEFAULTTONEAREST);
                        if (target_mon) {
                            MONITORINFO mi = {};
                            mi.cbSize = sizeof(mi);
                            if (GetMonitorInfoW(target_mon, &mi)) {
                                work_rc = mi.rcWork;
                                has_work = true;
                            }
                        }
                    }
                    if (!has_work) {
                        has_work = GetMonitorWorkAreaForWindow(hwnd, work_rc);
                    }
                    const ClampedDialogLayout clamped = ComputeClampedDialogLayout(
                        new_dpi, style, ex_style, has_work ? &work_rc : nullptr, suggested);
                    if (suggested || has_work) {
                        int target_x = clamped.x;
                        int target_y = clamped.y;
                        if (suggested && has_work) {
                            target_x = suggested->left;
                            target_y = suggested->top;
                            if (target_x + clamped.width > work_rc.right) target_x = work_rc.right - clamped.width;
                            if (target_y + clamped.height > work_rc.bottom) target_y = work_rc.bottom - clamped.height;
                            if (target_x < work_rc.left) target_x = work_rc.left;
                            if (target_y < work_rc.top) target_y = work_rc.top;
                        } else if (suggested) {
                            target_x = suggested->left;
                            target_y = suggested->top;
                        }
                        SetWindowPos(
                            hwnd, nullptr,
                            target_x, target_y,
                            clamped.width, clamped.height,
                            SWP_NOZORDER | SWP_NOACTIVATE);
                    }
                    if (clamped.effective_dpi != st->dpi) {
                        ApplyDialogDpiLayout(st, clamped.effective_dpi);
                    }
                }
            }
            return 0;
        }

        case WM_COMMAND: {
            if (!st) {
                return 0;
            }
            const int cmd_id = LOWORD(wparam);
            const UINT notify_code = HIWORD(wparam);
            if (notify_code == BN_CLICKED) {
                switch (cmd_id) {
                case kIdBtnCopyUser:
                    HandleCopyField(st, false);
                    return 0;
                case kIdBtnCopyPass:
                    HandleCopyField(st, true);
                    return 0;
                case kIdBtnDelete:
                    HandleDeleteAccount(st);
                    return 0;
                case kIdBtnAdd:
                    HandleAddAccount(st);
                    return 0;
                case IDOK:
                    if (st->btn_add && IsWindowEnabled(st->btn_add)) {
                        HandleAddAccount(st);
                    }
                    return 0;
                case kIdBtnClose:
                case IDCANCEL:
                    CloseAccountDialog(st);
                    return 0;
                default:
                    break;
                }
            }
            break;
        }

        case WM_CLOSE:
            CloseAccountDialog(st);
            return 0;

        case WM_DESTROY:
            if (st) {
                SendMessageW(hwnd, WM_SETICON, ICON_BIG, 0);
                SendMessageW(hwnd, WM_SETICON, ICON_SMALL, 0);
                SecureClearEditControl(st->edit_pass);
                st->hwnd = nullptr;
                st->closed = true;
            }
            return 0;

        case WM_NCDESTROY:
            if (st) {
                DestroyDialogIcons(st);
                DestroyDialogFonts(st);
                st->hwnd = nullptr;
                st->closed = true;
                SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
            }
            return 0;

        default:
            break;
        }
    } catch (...) {
        if (msg == WM_CREATE) {
            return -1;
        }
        if (msg != WM_DESTROY && msg != WM_NCDESTROY && st && st->status_label) {
            SetDialogStatus(st, L"操作失败：发生内部异常（可能内存不足）。");
        }
        return 0;
    }

    return DefWindowProcW(hwnd, msg, wparam, lparam);
}

} // namespace

bool LoadAccounts(std::vector<AccountEntry>& out_accounts) {
    ScopedVaultMutex vault_lock;
    if (!vault_lock.IsLocked()) {
        SecureWipeAccounts(out_accounts);
        return false;
    }
    return LoadAccountsLocked(out_accounts);
}

bool SaveAccounts(const std::vector<AccountEntry>& accounts) {
    ScopedVaultMutex vault_lock;
    if (!vault_lock.IsLocked()) {
        return false;
    }
    return SaveAccountsLocked(accounts);
}

void ShowAccountManagerDialog(HWND parent_hwnd) {
    INITCOMMONCONTROLSEX icc = {};
    icc.dwSize = sizeof(icc);
    icc.dwICC = ICC_LISTVIEW_CLASSES | ICC_STANDARD_CLASSES;
    InitCommonControlsEx(&icc);

    HINSTANCE hinst = GetModuleHandleW(nullptr);
    WNDCLASSEXW existing = {};
    existing.cbSize = sizeof(existing);
    if (!GetClassInfoExW(hinst, kDialogClassName, &existing)) {
        WNDCLASSEXW wc = {};
        wc.cbSize = sizeof(wc);
        wc.style = CS_HREDRAW | CS_VREDRAW;
        wc.lpfnWndProc = AccountManagerWndProc;
        wc.hInstance = hinst;
        wc.hIcon = static_cast<HICON>(LoadImageW(
            hinst, MAKEINTRESOURCEW(IDI_APP_ICON), IMAGE_ICON,
            GetSystemMetrics(SM_CXICON), GetSystemMetrics(SM_CYICON),
            LR_DEFAULTCOLOR | LR_SHARED));
        if (!wc.hIcon) {
            wc.hIcon = LoadIconW(nullptr, IDI_APPLICATION);
        }
        wc.hIconSm = static_cast<HICON>(LoadImageW(
            hinst, MAKEINTRESOURCEW(IDI_APP_ICON), IMAGE_ICON,
            GetSystemMetrics(SM_CXSMICON), GetSystemMetrics(SM_CYSMICON),
            LR_DEFAULTCOLOR | LR_SHARED));
        if (!wc.hIconSm) {
            wc.hIconSm = LoadIconW(nullptr, IDI_APPLICATION);
        }
        wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
        wc.hbrBackground = reinterpret_cast<HBRUSH>(COLOR_BTNFACE + 1);
        wc.lpszClassName = kDialogClassName;
        RegisterClassExW(&wc);
    }

    AccountDialogState state;
    ScopedAccountsWiper accounts_guard(state.accounts);
    state.parent_hwnd = parent_hwnd;
    state.load_status = LoadAccountsWithStatus(state.accounts);
    if (state.load_status == VaultLoadStatus::kLockTimeout) {
        MessageBoxW(
            parent_hwnd,
            L"等待其他 Clean4399Launcher 实例释放凭证库锁超时（5 秒），暂时无法读取当前账号列表。\n\n您的凭证库文件并未损坏，请勿删除 vault.dat。请稍后关闭并重新打开账号管理窗口重试。",
            L"账号管理 - 凭证库正被占用",
            MB_OK | MB_ICONWARNING);
    } else if (state.load_status == VaultLoadStatus::kLockUnavailable) {
        MessageBoxW(
            parent_hwnd,
            L"暂时无法获取凭证库互斥锁（可能正被其他权限级别的实例占用或系统权限受限），暂时无法读取当前账号列表。\n\n您的凭证库文件并未损坏，请勿删除 vault.dat。请关闭其他实例后重新打开账号管理窗口重试。",
            L"账号管理 - 凭证库锁不可用",
            MB_OK | MB_ICONWARNING);
    } else if (state.load_status == VaultLoadStatus::kCorruptedOrUnreadable) {
        MessageBoxW(
            parent_hwnd,
            L"无法读取或解密现有凭证库（可能文件已损坏、为空文件，或由其他 Windows 账户加密）。\n\n为防止覆盖原有数据，已禁用新增与删除操作。请先手动备份或移除 vault.dat 后再重试。",
            L"账号管理 - 凭证库加载失败",
            MB_OK | MB_ICONWARNING);
    }

    const bool parent_usable = (parent_hwnd && IsWindow(parent_hwnd) && !IsIconic(parent_hwnd));
    const UINT initial_dpi = GetWindowDpi(parent_usable ? parent_hwnd : nullptr);
    const UINT created_win_dpi = (initial_dpi >= 96u) ? initial_dpi : 96u;

    const DWORD style = WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU;
    const DWORD ex_style = WS_EX_DLGMODALFRAME;

    RECT work_rc = {};
    const bool has_work_area = GetMonitorWorkAreaForWindow(parent_usable ? parent_hwnd : nullptr, work_rc);
    RECT ref_rc = {};
    const bool has_parent_rect = (parent_usable && GetWindowRect(parent_hwnd, &ref_rc) != FALSE);

    const ClampedDialogLayout initial_layout = ComputeClampedDialogLayout(
        created_win_dpi,
        style,
        ex_style,
        has_work_area ? &work_rc : nullptr,
        has_parent_rect ? &ref_rc : nullptr);
    state.dpi = initial_layout.effective_dpi;

    if (parent_hwnd && IsWindow(parent_hwnd)) {
        EnableWindow(parent_hwnd, FALSE);
    }

    HWND dlg = CreateWindowExW(
        ex_style,
        kDialogClassName,
        L"账号管理 - 本地安全凭证库",
        style,
        initial_layout.x, initial_layout.y, initial_layout.width, initial_layout.height,
        parent_hwnd,
        nullptr,
        hinst,
        &state);

    if (!dlg) {
        if (parent_hwnd && IsWindow(parent_hwnd)) {
            EnableWindow(parent_hwnd, TRUE);
        }
        return;
    }

    // Re-sync and clamp window dimensions against the actual monitor work area and DPI.
    const UINT actual_dpi = GetWindowDpi(dlg);
    const UINT target_dpi = (actual_dpi >= 96u) ? actual_dpi : created_win_dpi;
    RECT dlg_work_rc = {};
    const bool has_dlg_work = GetMonitorWorkAreaForWindow(dlg, dlg_work_rc);
    const ClampedDialogLayout post_layout = ComputeClampedDialogLayout(
        target_dpi,
        style,
        ex_style,
        has_dlg_work ? &dlg_work_rc : (has_work_area ? &work_rc : nullptr),
        has_parent_rect ? &ref_rc : nullptr);

    RECT cur_rc = {};
    const bool has_cur_rc = (GetWindowRect(dlg, &cur_rc) != FALSE);
    const bool needs_reposition =
        (actual_dpi >= 96u && actual_dpi != created_win_dpi) ||
        !has_cur_rc ||
        (cur_rc.right - cur_rc.left) != post_layout.width ||
        (cur_rc.bottom - cur_rc.top) != post_layout.height ||
        (has_dlg_work && (cur_rc.left < dlg_work_rc.left || cur_rc.top < dlg_work_rc.top ||
                          cur_rc.right > dlg_work_rc.right || cur_rc.bottom > dlg_work_rc.bottom));

    if (needs_reposition) {
        if (has_dlg_work || has_work_area) {
            SetWindowPos(
                dlg, nullptr,
                post_layout.x, post_layout.y,
                post_layout.width, post_layout.height,
                SWP_NOZORDER | SWP_NOACTIVATE);
        } else {
            SetWindowPos(
                dlg, nullptr, 0, 0,
                post_layout.width, post_layout.height,
                SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE);
        }
    }
    if (post_layout.effective_dpi != state.dpi) {
        ApplyDialogDpiLayout(&state, post_layout.effective_dpi);
    }

    ShowWindow(dlg, SW_SHOWNORMAL);
    UpdateWindow(dlg);

    MSG msg = {};
    bool received_quit = false;
    int quit_code = 0;

    while (!state.closed) {
        const BOOL gm = GetMessageW(&msg, nullptr, 0, 0);
        if (gm == 0) {
            received_quit = true;
            quit_code = static_cast<int>(msg.wParam);
            break;
        }
        if (gm < 0) {
            break;
        }
        if (state.hwnd && IsDialogMessageW(state.hwnd, &msg)) {
            continue;
        }
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }

    // Ensure the modal window is destroyed before stack-allocated `state` leaves scope (prevents WM_QUIT UAF).
    if (IsWindow(dlg)) {
        DestroyWindow(dlg);
    }
    if (received_quit) {
        PostQuitMessage(quit_code);
    }

    if (parent_hwnd && IsWindow(parent_hwnd)) {
        EnableWindow(parent_hwnd, TRUE);
        if (!received_quit) {
            SetForegroundWindow(parent_hwnd);
        }
    }
}

void FlushPendingClipboardClear() {
    const uint64_t state = g_clipboard_state.load(std::memory_order_acquire);
    if (!IsClipboardPending(state)) return;
    if (g_clipboard_timer_id != 0) {
        KillTimer(nullptr, g_clipboard_timer_id);
        g_clipboard_timer_id = 0;
    }
    const DWORD expected_seq = UnpackClipboardSeq(state);
    bool clear_completed = false;
    if (GetClipboardSequenceNumber() != expected_seq) {
        clear_completed = true;
    } else {
        for (int attempt = 0; attempt <= kClipboardClearMaxRetries; ++attempt) {
            if (GetClipboardSequenceNumber() != expected_seq) {
                clear_completed = true;
                break;
            }
            if (OpenClipboard(nullptr)) {
                if (GetClipboardSequenceNumber() == expected_seq) {
                    EmptyClipboard();
                }
                CloseClipboard();
                clear_completed = true;
                break;
            }
            if (attempt < kClipboardClearMaxRetries) {
                Sleep(25);
            }
        }
    }
    if (clear_completed) {
        g_clipboard_state.store(0ull, std::memory_order_release);
    }
    g_clipboard_clear_retries = 0;
}

void EmergencyClearClipboardIfOursNoAlloc() noexcept {
    const uint64_t state = g_clipboard_state.exchange(0ull, std::memory_order_acq_rel);
    if (!IsClipboardPending(state)) {
        return;
    }
    const DWORD expected_seq = UnpackClipboardSeq(state);
    if (GetClipboardSequenceNumber() == expected_seq) {
        if (OpenClipboard(nullptr)) {
            if (GetClipboardSequenceNumber() == expected_seq) {
                EmptyClipboard();
            }
            CloseClipboard();
        }
    }
}

} // namespace clean4399
