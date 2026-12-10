#include "guard_common.h"

#include <algorithm>
#include <string>
#include <utility>
#include <vector>

namespace guard {

namespace {

constexpr DWORD kMaxActiveSandboxProcesses = 64;
constexpr DWORD kIocpPollMs = 100;
constexpr ULONGLONG kOrphanCheckIntervalMs = 1000;
constexpr ULONGLONG kOrphanGraceTimeoutMs = 12000;
constexpr DWORD kMaxConsecutiveQueryFailures = 5;
constexpr DWORD kOrphanTerminateDrainMs = 1500;

struct ScopedHandle {
    HANDLE h = nullptr;

    ScopedHandle() = default;
    explicit ScopedHandle(HANDLE handle) : h(handle) {}
    ~ScopedHandle() { reset(); }

    ScopedHandle(const ScopedHandle&) = delete;
    ScopedHandle& operator=(const ScopedHandle&) = delete;

    void reset(HANDLE new_handle = nullptr) {
        if (h != nullptr && h != INVALID_HANDLE_VALUE) {
            CloseHandle(h);
        }
        h = new_handle;
    }

    HANDLE get() const { return h; }
    explicit operator bool() const { return h != nullptr && h != INVALID_HANDLE_VALUE; }
};

void PumpPendingWindowMessages() {
    MSG msg = {};
    while (PeekMessageW(&msg, nullptr, 0, 0, PM_REMOVE)) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
}

struct ActiveHandleGuard {
    SessionContext& ctx;

    ActiveHandleGuard(SessionContext& context, HANDLE job_handle, HANDLE proc_handle)
        : ctx(context) {
        ctx.active_job_handle = job_handle;
        ctx.active_proc_handle = proc_handle;
    }

    ~ActiveHandleGuard() { reset(); }

    ActiveHandleGuard(const ActiveHandleGuard&) = delete;
    ActiveHandleGuard& operator=(const ActiveHandleGuard&) = delete;

    void reset() {
        ctx.active_job_handle = nullptr;
        ctx.active_proc_handle = nullptr;
    }
};

bool QueryJobActiveProcesses(HANDLE job, DWORD& out_active_processes) {
    JOBOBJECT_BASIC_ACCOUNTING_INFORMATION acct = {};
    if (!QueryInformationJobObject(
            job,
            JobObjectBasicAccountingInformation,
            &acct,
            sizeof(acct),
            nullptr)) {
        return false;
    }
    out_active_processes = acct.ActiveProcesses;
    return true;
}

bool QueryJobProcessIds(HANDLE job, std::vector<DWORD>& out_pids) {
    out_pids.clear();
    DWORD capacity = kMaxActiveSandboxProcesses;
    constexpr DWORD kMaxCapacity = 4096;

    for (;;) {
        const size_t bytes =
            sizeof(JOBOBJECT_BASIC_PROCESS_ID_LIST) +
            (capacity > 1 ? static_cast<size_t>(capacity - 1) * sizeof(ULONG_PTR) : 0);
        const size_t word_count = (bytes + sizeof(ULONG_PTR) - 1) / sizeof(ULONG_PTR);
        std::vector<ULONG_PTR> buf(word_count, 0);
        auto* list = reinterpret_cast<JOBOBJECT_BASIC_PROCESS_ID_LIST*>(buf.data());

        if (QueryInformationJobObject(
                job,
                JobObjectBasicProcessIdList,
                list,
                static_cast<DWORD>(buf.size() * sizeof(ULONG_PTR)),
                nullptr)) {
            out_pids.reserve(list->NumberOfProcessIdsInList);
            for (DWORD i = 0; i < list->NumberOfProcessIdsInList; ++i) {
                out_pids.push_back(static_cast<DWORD>(list->ProcessIdList[i]));
            }
            return true;
        }

        const DWORD err = GetLastError();
        if (err == ERROR_MORE_DATA && capacity < kMaxCapacity) {
            const DWORD needed = list->NumberOfAssignedProcesses;
            DWORD next_capacity = (needed > capacity) ? needed : (capacity * 2);
            if (next_capacity > kMaxCapacity) {
                next_capacity = kMaxCapacity;
            }
            if (next_capacity <= capacity) {
                return false;
            }
            capacity = next_capacity;
            continue;
        }
        return false;
    }
}

struct VisibleWindowProbe {
    const std::vector<DWORD>* pids = nullptr;
    bool found_visible = false;
};

BOOL CALLBACK EnumJobVisibleWindowsProc(HWND hwnd, LPARAM lParam) {
    auto* probe = reinterpret_cast<VisibleWindowProbe*>(lParam);
    if (probe == nullptr || probe->pids == nullptr) {
        return FALSE;
    }
    if (!IsWindowVisible(hwnd)) {
        return TRUE;
    }
    DWORD wnd_pid = 0;
    GetWindowThreadProcessId(hwnd, &wnd_pid);
    if (wnd_pid != 0 &&
        std::find(probe->pids->begin(), probe->pids->end(), wnd_pid) != probe->pids->end()) {
        probe->found_visible = true;
        return FALSE;
    }
    return TRUE;
}

bool HasAnyVisibleWindowForPids(const std::vector<DWORD>& pids) {
    if (pids.empty()) {
        return false;
    }
    VisibleWindowProbe probe;
    probe.pids = &pids;
    probe.found_visible = false;
    EnumWindows(EnumJobVisibleWindowsProc, reinterpret_cast<LPARAM>(&probe));
    return probe.found_visible;
}

void DrainJobAfterTerminate(HANDLE iocp, HANDLE job, HANDLE proc_handle, DWORD budget_ms) {
    constexpr DWORD kDrainPollMs = 50;
    const ULONGLONG deadline = GetTickCount64() + budget_ms;

    if (proc_handle != nullptr) {
        const ULONGLONG now = GetTickCount64();
        if (now >= deadline) {
            return;
        }
        const DWORD remaining = static_cast<DWORD>(deadline - now);
        WaitForSingleObject(proc_handle, remaining);
    }

    for (;;) {
        DWORD active_processes = 0;
        if (job != nullptr && QueryJobActiveProcesses(job, active_processes) &&
            active_processes == 0) {
            return;
        }

        const ULONGLONG now = GetTickCount64();
        if (now >= deadline) {
            return;
        }
        const DWORD remaining = static_cast<DWORD>(deadline - now);
        const DWORD wait_ms = (remaining < kDrainPollMs) ? remaining : kDrainPollMs;

        if (iocp != nullptr) {
            DWORD completion_code = 0;
            ULONG_PTR completion_key = 0;
            LPOVERLAPPED overlapped = nullptr;
            if (GetQueuedCompletionStatus(
                    iocp,
                    &completion_code,
                    &completion_key,
                    &overlapped,
                    wait_ms)) {
                if (completion_key == reinterpret_cast<ULONG_PTR>(job) &&
                    completion_code == JOB_OBJECT_MSG_ACTIVE_PROCESS_ZERO) {
                    return;
                }
                continue;
            }
            const DWORD err = GetLastError();
            if (err == WAIT_TIMEOUT) {
                continue;
            }
            // IOCP failed; stop polling it and fall back to Sleep + QueryJobActiveProcesses.
            iocp = nullptr;
        }

        Sleep(wait_ms);
    }
}

std::wstring GetParentDir(const std::wstring& path) {
    const size_t pos = path.find_last_of(L"\\/");
    if (pos == std::wstring::npos) {
        return std::wstring();
    }
    if (pos == 2 && path.size() >= 3 && path[1] == L':') {
        return path.substr(0, 3);
    }
    if (pos == 0) {
        return path.substr(0, 1);
    }
    return path.substr(0, pos);
}

std::wstring GetCurrentExePath() {
    std::vector<wchar_t> buffer(MAX_PATH);
    for (;;) {
        DWORD len = GetModuleFileNameW(nullptr, buffer.data(), static_cast<DWORD>(buffer.size()));
        if (len == 0) {
            return std::wstring();
        }
        if (len < buffer.size() - 1) {
            return std::wstring(buffer.data(), len);
        }
        if (buffer.size() >= 32768) {
            return std::wstring(buffer.data(), len);
        }
        buffer.resize(buffer.size() * 2);
    }
}

std::wstring FormatWin32Error(const wchar_t* action, DWORD err) {
    wchar_t* msg_buf = nullptr;
    DWORD flags = FORMAT_MESSAGE_ALLOCATE_BUFFER |
                  FORMAT_MESSAGE_FROM_SYSTEM |
                  FORMAT_MESSAGE_IGNORE_INSERTS;
    DWORD len = FormatMessageW(
        flags,
        nullptr,
        err,
        MAKELANGID(LANG_NEUTRAL, SUBLANG_DEFAULT),
        reinterpret_cast<LPWSTR>(&msg_buf),
        0,
        nullptr
    );

    std::wstring result = action;
    result += L" (error ";
    result += std::to_wstring(err);
    result += L")";

    if (len > 0 && msg_buf != nullptr) {
        std::wstring sys_msg(msg_buf, len);
        while (!sys_msg.empty() &&
               (sys_msg.back() == L'\r' || sys_msg.back() == L'\n' || sys_msg.back() == L' ')) {
            sys_msg.pop_back();
        }
        if (!sys_msg.empty()) {
            result += L": ";
            result += sys_msg;
        }
        LocalFree(msg_buf);
    }
    return result;
}

bool EqualsOrdinalIgnoreCase(const wchar_t* a, int a_len, const wchar_t* b, int b_len) {
    return CompareStringOrdinal(a, a_len, b, b_len, TRUE) == CSTR_EQUAL;
}

bool IsSessionTempPath(const std::wstring& path) {
    static constexpr wchar_t kPrefix[] = L"Clean4399_Session_";
    static constexpr size_t kPrefixLen = (sizeof(kPrefix) / sizeof(kPrefix[0])) - 1;

    std::wstring trimmed = TrimTrailingSeparators(path);
    if (trimmed.empty() || trimmed.back() == L'\\' || trimmed.back() == L'/') {
        return false;
    }
    const size_t sep = trimmed.find_last_of(L"\\/");
    const size_t leaf_pos = (sep == std::wstring::npos) ? 0 : (sep + 1);
    if (trimmed.size() - leaf_pos < kPrefixLen) {
        return false;
    }
    return EqualsOrdinalIgnoreCase(
        trimmed.c_str() + leaf_pos,
        static_cast<int>(kPrefixLen),
        kPrefix,
        static_cast<int>(kPrefixLen));
}

// Builds a double-null-terminated Unicode environment block inheriting the current
// process environment, overriding TEMP/TMP to session_temp_dir while preserving the
// original TEMP/TMP values and injecting Guard host metadata for child processes.
std::vector<wchar_t> BuildIsolatedEnvironmentBlock(const SessionContext& ctx) {
    std::vector<std::wstring> entries;
    bool has_temp = false;
    bool has_tmp = false;
    std::wstring inherited_orig_temp;
    std::wstring inherited_orig_tmp;
    std::wstring current_temp;
    std::wstring current_tmp;

    LPWCH raw_env = GetEnvironmentStringsW();
    if (raw_env != nullptr) {
        const wchar_t* ptr = raw_env;
        while (*ptr != L'\0') {
            std::wstring entry(ptr);
            ptr += entry.size() + 1;

            // Preserve special drive-working-directory entries like "=C:=C:\..."
            size_t eq_pos = entry.find(L'=');
            if (eq_pos != std::wstring::npos && eq_pos > 0) {
                const int key_len = static_cast<int>(eq_pos);
                if (EqualsOrdinalIgnoreCase(entry.c_str(), key_len, L"TEMP", 4)) {
                    if (current_temp.empty()) {
                        current_temp = entry.substr(eq_pos + 1);
                    }
                    if (!ctx.session_temp_dir.empty()) {
                        if (!has_temp) {
                            entries.push_back(L"TEMP=" + ctx.session_temp_dir);
                            has_temp = true;
                        }
                        continue;
                    }
                    has_temp = true;
                } else if (EqualsOrdinalIgnoreCase(entry.c_str(), key_len, L"TMP", 3)) {
                    if (current_tmp.empty()) {
                        current_tmp = entry.substr(eq_pos + 1);
                    }
                    if (!ctx.session_temp_dir.empty()) {
                        if (!has_tmp) {
                            entries.push_back(L"TMP=" + ctx.session_temp_dir);
                            has_tmp = true;
                        }
                        continue;
                    }
                    has_tmp = true;
                } else if (EqualsOrdinalIgnoreCase(entry.c_str(), key_len, L"CLEAN4399_ORIG_TEMP", 19)) {
                    // In nested Guard launches, preserve the outer authentic ORIG_TEMP instead of
                    // overwriting it with an outer session temp directory.
                    if (inherited_orig_temp.empty()) {
                        inherited_orig_temp = entry.substr(eq_pos + 1);
                    }
                    continue;
                } else if (EqualsOrdinalIgnoreCase(entry.c_str(), key_len, L"CLEAN4399_ORIG_TMP", 18)) {
                    if (inherited_orig_tmp.empty()) {
                        inherited_orig_tmp = entry.substr(eq_pos + 1);
                    }
                    continue;
                } else if (EqualsOrdinalIgnoreCase(entry.c_str(), key_len, L"CLEAN4399_GUARD_EXE", 19) ||
                           EqualsOrdinalIgnoreCase(entry.c_str(), key_len, L"CLEAN4399_GUARD_DIR", 19) ||
                           EqualsOrdinalIgnoreCase(entry.c_str(), key_len, L"CLEAN4399_COLD_STORAGE", 22)) {
                    // Strip stale Guard-injected variables so authoritative values are emitted once.
                    continue;
                }
            }
            entries.push_back(std::move(entry));
        }
        FreeEnvironmentStringsW(raw_env);
    }

    if (!ctx.session_temp_dir.empty()) {
        if (!has_temp) {
            entries.push_back(L"TEMP=" + ctx.session_temp_dir);
        }
        if (!has_tmp) {
            entries.push_back(L"TMP=" + ctx.session_temp_dir);
        }
    }

    // Independently check whether TEMP and TMP point to a Clean4399_Session_ directory
    // (nested Guard launch). When a variable points to a session directory, prefer its
    // valid inherited CLEAN4399_ORIG_* value; if unavailable, cross-fallback to the
    // sibling current TMP/TEMP when that sibling is a valid non-session directory,
    // falling back to the current value only when neither is valid.
    const bool temp_is_session = IsSessionTempPath(current_temp);
    const bool tmp_is_session = IsSessionTempPath(current_tmp);

    const bool has_valid_orig_temp =
        !inherited_orig_temp.empty() && !IsSessionTempPath(inherited_orig_temp);
    const bool has_valid_orig_tmp =
        !inherited_orig_tmp.empty() && !IsSessionTempPath(inherited_orig_tmp);
    const bool has_valid_current_temp = !current_temp.empty() && !temp_is_session;
    const bool has_valid_current_tmp = !current_tmp.empty() && !tmp_is_session;

    const std::wstring& effective_orig_temp =
        temp_is_session
            ? (has_valid_orig_temp
                   ? inherited_orig_temp
                   : (has_valid_current_tmp ? current_tmp : current_temp))
            : current_temp;
    const std::wstring& effective_orig_tmp =
        tmp_is_session
            ? (has_valid_orig_tmp
                   ? inherited_orig_tmp
                   : (has_valid_current_temp ? current_temp : current_tmp))
            : current_tmp;

    if (!effective_orig_temp.empty()) {
        entries.push_back(L"CLEAN4399_ORIG_TEMP=" + effective_orig_temp);
    }
    if (!effective_orig_tmp.empty()) {
        entries.push_back(L"CLEAN4399_ORIG_TMP=" + effective_orig_tmp);
    }

    const std::wstring guard_exe =
        !ctx.guard_exe_path.empty() ? ctx.guard_exe_path : GetCurrentExePath();
    const std::wstring guard_dir =
        !ctx.guard_dir.empty() ? ctx.guard_dir : GetParentDir(guard_exe);

    if (!guard_exe.empty()) {
        entries.push_back(L"CLEAN4399_GUARD_EXE=" + guard_exe);
    }
    if (!guard_dir.empty()) {
        entries.push_back(L"CLEAN4399_GUARD_DIR=" + guard_dir);
    }
    entries.push_back(std::wstring(L"CLEAN4399_COLD_STORAGE=") +
                      (ctx.used_cold_storage ? L"1" : L"0"));

    // Windows convention: keep environment block sorted case-insensitively by variable name
    // using locale-independent ordinal comparison.
    std::stable_sort(entries.begin(), entries.end(), [](const std::wstring& a, const std::wstring& b) {
        size_t a_eq = a.find(L'=', a.empty() ? 0 : (a[0] == L'=' ? 1 : 0));
        size_t b_eq = b.find(L'=', b.empty() ? 0 : (b[0] == L'=' ? 1 : 0));
        const int a_len = static_cast<int>((a_eq == std::wstring::npos) ? a.size() : a_eq);
        const int b_len = static_cast<int>((b_eq == std::wstring::npos) ? b.size() : b_eq);
        return CompareStringOrdinal(a.c_str(), a_len, b.c_str(), b_len, TRUE) == CSTR_LESS_THAN;
    });

    std::vector<wchar_t> block;
    size_t total_chars = 1; // Final terminating NUL
    for (const auto& e : entries) {
        total_chars += e.size() + 1;
    }
    block.reserve(total_chars);

    for (const auto& e : entries) {
        block.insert(block.end(), e.begin(), e.end());
        block.push_back(L'\0');
    }
    if (block.empty()) {
        block.push_back(L'\0');
    }
    block.push_back(L'\0');
    return block;
}

} // namespace

bool RunInJobSandbox(SessionContext& ctx, const std::wstring& extra_args, std::wstring& out_error) {
    out_error.clear();
    ctx.exit_code = 0;
    ctx.target_abnormal_exit = false;

    if (ctx.target_exe_path.empty()) {
        out_error = L"target_exe_path is empty";
        return false;
    }

    // 1. Create and configure the Job Object: keep normal game/child processes inside
    //    the sandbox (killed on job close, capped at kMaxActiveSandboxProcesses), while
    //    granting JOB_OBJECT_LIMIT_BREAKAWAY_OK so explicitly detached external browsers
    //    launched with CREATE_BREAKAWAY_FROM_JOB (e.g. 4399 forum, search, Edge mode)
    //    can run outside the job without hitting the process cap or being killed on exit.
    ScopedHandle job(CreateJobObjectW(nullptr, nullptr));
    if (!job) {
        out_error = FormatWin32Error(L"CreateJobObjectW failed", GetLastError());
        return false;
    }

    JOBOBJECT_EXTENDED_LIMIT_INFORMATION jeli = {};
    jeli.BasicLimitInformation.LimitFlags =
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE |
        JOB_OBJECT_LIMIT_ACTIVE_PROCESS |
        JOB_OBJECT_LIMIT_BREAKAWAY_OK;
    jeli.BasicLimitInformation.ActiveProcessLimit = kMaxActiveSandboxProcesses;

    if (!SetInformationJobObject(
            job.get(),
            JobObjectExtendedLimitInformation,
            &jeli,
            sizeof(jeli))) {
        out_error = FormatWin32Error(L"SetInformationJobObject failed", GetLastError());
        return false;
    }

    // Intentionally omit JOB_OBJECT_UILIMIT_GLOBALATOMS and JOB_OBJECT_UILIMIT_DESKTOP
    // so cross-process Shell/DDE/COM activation and browser sandbox desktop isolation
    // do not conflict inside the job.
    JOBOBJECT_BASIC_UI_RESTRICTIONS uir = {};
    uir.UIRestrictionsClass = JOB_OBJECT_UILIMIT_EXITWINDOWS |
                              JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS |
                              JOB_OBJECT_UILIMIT_DISPLAYSETTINGS;
    if (!SetInformationJobObject(
            job.get(),
            JobObjectBasicUIRestrictions,
            &uir,
            sizeof(uir))) {
        out_error = FormatWin32Error(
            L"SetInformationJobObject(JobObjectBasicUIRestrictions) failed",
            GetLastError());
        return false;
    }

    // 1.1. Associate an I/O Completion Port with the Job Object to receive
    //      JOB_OBJECT_MSG_ACTIVE_PROCESS_ZERO and exit notifications.
    ScopedHandle iocp(CreateIoCompletionPort(INVALID_HANDLE_VALUE, nullptr, 0, 1));
    if (!iocp) {
        out_error = FormatWin32Error(L"CreateIoCompletionPort failed", GetLastError());
        return false;
    }

    JOBOBJECT_ASSOCIATE_COMPLETION_PORT assoc = {};
    assoc.CompletionKey = job.get();
    assoc.CompletionPort = iocp.get();
    if (!SetInformationJobObject(
            job.get(),
            JobObjectAssociateCompletionPortInformation,
            &assoc,
            sizeof(assoc))) {
        out_error = FormatWin32Error(
            L"SetInformationJobObject(JobObjectAssociateCompletionPortInformation) failed",
            GetLastError());
        return false;
    }

    // 2. Build isolated Unicode environment block (TEMP/TMP -> session_temp_dir,
    //    preserving original TEMP/TMP and injecting Guard host metadata).
    std::vector<wchar_t> env_block = BuildIsolatedEnvironmentBlock(ctx);

    // 3. Build mutable command line for CreateProcessW.
    std::wstring cmd_str = L"\"" + ctx.target_exe_path + L"\"";
    if (!extra_args.empty()) {
        cmd_str += L" ";
        cmd_str += extra_args;
    }
    std::vector<wchar_t> cmd_buf(cmd_str.begin(), cmd_str.end());
    cmd_buf.push_back(L'\0');

    STARTUPINFOW si = {};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi = {};

    const wchar_t* work_dir =
        ctx.target_work_dir.empty() ? nullptr : ctx.target_work_dir.c_str();

    DWORD creation_flags = CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT;

    if (!CreateProcessW(
            ctx.target_exe_path.c_str(),
            cmd_buf.data(),
            nullptr,
            nullptr,
            FALSE,
            creation_flags,
            env_block.data(),
            work_dir,
            &si,
            &pi)) {
        out_error = FormatWin32Error(L"CreateProcessW failed", GetLastError());
        return false;
    }

    ScopedHandle proc_handle(pi.hProcess);
    ScopedHandle thread_handle(pi.hThread);

    // 4. Bind the suspended process to the Job Object before resuming execution.
    //    On Windows 7 (no nested jobs), if the guard itself runs inside a parent job that
    //    permits breakaway, retry CreateProcessW with CREATE_BREAKAWAY_FROM_JOB.
    if (!AssignProcessToJobObject(job.get(), proc_handle.get())) {
        DWORD err = GetLastError();
        TerminateProcess(proc_handle.get(), 1);
        WaitForSingleObject(proc_handle.get(), 3000);

        BOOL in_parent_job = FALSE;
        bool assigned_via_breakaway = false;
        if (err == ERROR_ACCESS_DENIED &&
            IsProcessInJob(GetCurrentProcess(), nullptr, &in_parent_job) &&
            in_parent_job) {
            thread_handle.reset();
            proc_handle.reset();

            std::vector<wchar_t> retry_cmd_buf(cmd_str.begin(), cmd_str.end());
            retry_cmd_buf.push_back(L'\0');
            STARTUPINFOW retry_si = {};
            retry_si.cb = sizeof(retry_si);
            PROCESS_INFORMATION retry_pi = {};

            if (CreateProcessW(
                    ctx.target_exe_path.c_str(),
                    retry_cmd_buf.data(),
                    nullptr,
                    nullptr,
                    FALSE,
                    creation_flags | CREATE_BREAKAWAY_FROM_JOB,
                    env_block.data(),
                    work_dir,
                    &retry_si,
                    &retry_pi)) {
                pi = retry_pi;
                proc_handle.reset(pi.hProcess);
                thread_handle.reset(pi.hThread);
                if (AssignProcessToJobObject(job.get(), proc_handle.get())) {
                    assigned_via_breakaway = true;
                } else {
                    err = GetLastError();
                    TerminateProcess(proc_handle.get(), 1);
                    WaitForSingleObject(proc_handle.get(), 3000);
                }
            } else {
                out_error = FormatWin32Error(
                    L"CreateProcessW(CREATE_BREAKAWAY_FROM_JOB) failed",
                    GetLastError());
                return false;
            }
        }

        if (!assigned_via_breakaway) {
            out_error = FormatWin32Error(L"AssignProcessToJobObject failed", err);
            return false;
        }
    }

    if (ResumeThread(thread_handle.get()) == static_cast<DWORD>(-1)) {
        DWORD err = GetLastError();
        TerminateProcess(proc_handle.get(), 1);
        WaitForSingleObject(proc_handle.get(), 3000);
        out_error = FormatWin32Error(L"ResumeThread failed", err);
        return false;
    }

    // Mark target as launched only after ResumeThread succeeds so failed launches
    // do not trigger a full WinINet cache scan during cleanup.
    ctx.launched_target = true;

    // Expose handles to the hidden top-level WM_ENDSESSION handler while waiting;
    // automatically nulled on scope exit before handles are closed.
    ActiveHandleGuard active_handles_guard(ctx, job.get(), proc_handle.get());

    // 5. Wait on the I/O Completion Port while pumping Windows messages for WM_ENDSESSION.
    //    After the primary Clean4399Launcher.exe process exits, keep waiting while active
    //    child processes (such as independent --play game windows) remain in the job,
    //    periodically verifying that at least one visible top-level window belongs to the
    //    job so windowless orphan/zombie processes cannot keep Guard alive forever.
    DWORD completion_code = 0;
    ULONG_PTR completion_key = 0;
    LPOVERLAPPED overlapped = nullptr;
    bool primary_exited = false;
    DWORD consecutive_query_failures = 0;
    ULONGLONG last_window_check_tick = 0;
    ULONGLONG no_visible_window_since_tick = 0;

    for (;;) {
        PumpPendingWindowMessages();
        if (ctx.shutdown_requested) {
            // ShutdownWndProc already terminated the job and waited for process exit;
            // terminate once more as a safeguard and release handles before final cleanup.
            TerminateJobObject(job.get(), 1);
            break;
        }

        bool queried_job_this_tick = false;
        bool job_query_succeeded_this_tick = false;

        BOOL got_status = GetQueuedCompletionStatus(
            iocp.get(),
            &completion_code,
            &completion_key,
            &overlapped,
            kIocpPollMs);
        if (got_status) {
            if (completion_key == reinterpret_cast<ULONG_PTR>(job.get())) {
                if (completion_code == JOB_OBJECT_MSG_ACTIVE_PROCESS_ZERO) {
                    break;
                }
                if (completion_code == JOB_OBJECT_MSG_ABNORMAL_EXIT_PROCESS &&
                    reinterpret_cast<ULONG_PTR>(overlapped) == static_cast<ULONG_PTR>(pi.dwProcessId)) {
                    ctx.target_abnormal_exit = true;
                }
                if ((completion_code == JOB_OBJECT_MSG_EXIT_PROCESS ||
                     completion_code == JOB_OBJECT_MSG_ABNORMAL_EXIT_PROCESS) &&
                    reinterpret_cast<ULONG_PTR>(overlapped) == static_cast<ULONG_PTR>(pi.dwProcessId)) {
                    primary_exited = true;
                }
            }
        } else {
            DWORD err = GetLastError();
            if (err != WAIT_TIMEOUT) {
                DWORD active_processes = 0;
                queried_job_this_tick = true;
                if (QueryJobActiveProcesses(job.get(), active_processes)) {
                    job_query_succeeded_this_tick = true;
                    consecutive_query_failures = 0;
                    if (active_processes == 0) {
                        break;
                    }
                } else {
                    ++consecutive_query_failures;
                    if (consecutive_query_failures >= kMaxConsecutiveQueryFailures) {
                        TerminateJobObject(job.get(), 1);
                        DrainJobAfterTerminate(
                            iocp.get(),
                            job.get(),
                            primary_exited ? nullptr : proc_handle.get(),
                            kOrphanTerminateDrainMs);
                        break;
                    }
                }
                Sleep(kIocpPollMs);
            }
        }

        if (!primary_exited && WaitForSingleObject(proc_handle.get(), 0) == WAIT_OBJECT_0) {
            primary_exited = true;
        }

        if (primary_exited) {
            if (!queried_job_this_tick) {
                DWORD active_processes = 0;
                if (QueryJobActiveProcesses(job.get(), active_processes)) {
                    job_query_succeeded_this_tick = true;
                    consecutive_query_failures = 0;
                    if (active_processes == 0) {
                        break;
                    }
                } else {
                    ++consecutive_query_failures;
                    if (consecutive_query_failures >= kMaxConsecutiveQueryFailures) {
                        TerminateJobObject(job.get(), 1);
                        DrainJobAfterTerminate(iocp.get(), job.get(), nullptr, kOrphanTerminateDrainMs);
                        break;
                    }
                    continue;
                }
            } else if (!job_query_succeeded_this_tick) {
                continue;
            }

            const ULONGLONG now = GetTickCount64();
            if (last_window_check_tick == 0 ||
                (now - last_window_check_tick) >= kOrphanCheckIntervalMs) {
                last_window_check_tick = now;
                std::vector<DWORD> job_pids;
                if (QueryJobProcessIds(job.get(), job_pids)) {
                    if (job_pids.empty()) {
                        break;
                    }
                    if (HasAnyVisibleWindowForPids(job_pids)) {
                        no_visible_window_since_tick = 0;
                    } else {
                        if (no_visible_window_since_tick == 0) {
                            no_visible_window_since_tick = now;
                        } else if ((now - no_visible_window_since_tick) >= kOrphanGraceTimeoutMs) {
                            TerminateJobObject(job.get(), 1);
                            DrainJobAfterTerminate(iocp.get(), job.get(), nullptr, kOrphanTerminateDrainMs);
                            break;
                        }
                    }
                }
            }
        }
    }

    // Retrieve the primary launcher process exit code.
    if (!ctx.shutdown_requested) {
        WaitForSingleObject(proc_handle.get(), 5000);
    }
    DWORD code = 0;
    if (GetExitCodeProcess(proc_handle.get(), &code)) {
        ctx.exit_code = code;
    }

    active_handles_guard.reset();

    // 6. Close handles cleanly; closing the Job handle triggers kernel KILL_ON_JOB_CLOSE fallback cleanup.
    thread_handle.reset();
    proc_handle.reset();
    job.reset();
    iocp.reset();

    // During WM_ENDSESSION, run a fast-shutdown cleanup pass after releasing job/process
    // handles so any files previously held by exiting processes can be removed cleanly.
    if (ctx.shutdown_requested) {
        CleanupSessionAfterExit(ctx, false, true);
        ctx.cleanup_done = true;
    }

    return true;
}

} // namespace guard
