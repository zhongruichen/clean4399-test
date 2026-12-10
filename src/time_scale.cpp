#include "time_scale.h"

#include <mmsystem.h>
#include <algorithm>
#include <atomic>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <new>
#include <vector>

namespace clean4399 {
namespace {

using FnTimeGetTime = DWORD (WINAPI*)();
using FnGetTickCount = DWORD (WINAPI*)();
using FnGetTickCount64 = ULONGLONG (WINAPI*)();
using FnQueryPerformanceCounter = BOOL (WINAPI*)(LARGE_INTEGER*);
using FnSleep = VOID (WINAPI*)(DWORD);
using FnSleepEx = DWORD (WINAPI*)(DWORD, BOOL);
using FnSetTimer = UINT_PTR (WINAPI*)(HWND, UINT_PTR, UINT, TIMERPROC);
using FnTimeSetEvent = MMRESULT (WINAPI*)(UINT, UINT, LPTIMECALLBACK, DWORD_PTR, UINT);
using FnSetWaitableTimer = BOOL (WINAPI*)(HANDLE, const LARGE_INTEGER*, LONG, PTIMERAPCROUTINE, LPVOID, BOOL);
using FnSetWaitableTimerEx = BOOL (WINAPI*)(HANDLE, const LARGE_INTEGER*, LONG, PTIMERAPCROUTINE, LPVOID, PREASON_CONTEXT, ULONG);
using FnGetProcAddress = FARPROC (WINAPI*)(HMODULE, LPCSTR);

constexpr uint32_t kScaleDen = 10000;
constexpr uint32_t kScaleMinNum = 1000;    // 0.1x
constexpr uint32_t kScaleMaxNum = 150000;  // 15.0x
constexpr uint32_t kScaleOneNum = 10000;   // 1.0x

struct IatPatchSlot {
    HMODULE module_base = nullptr;
    void** slot = nullptr;
    void* original = nullptr;
    void* hook = nullptr;
};

// Writer-only lock (never acquired on hot-path clock reads).
SRWLOCK g_writer_lock = SRWLOCK_INIT;
HMODULE g_patched_module = nullptr;
bool g_hooks_installed = false;
bool g_baselines_initialized = false;
std::vector<IatPatchSlot> g_patched_slots;

// Cached permanent system module handles for GetProcAddress hot path.
INIT_ONCE g_kernel_mod_once = INIT_ONCE_STATIC_INIT;
HMODULE g_kernel32_mod = nullptr;
HMODULE g_kernelbase_mod = nullptr;

// In-flight hook counter, active state & restore flag for safe OCX teardown.
std::atomic<bool> g_clock_hooks_active{false};
std::atomic<bool> g_restoring{false};
std::atomic<int32_t> g_in_flight{0};

struct InFlightGuard {
    InFlightGuard() { g_in_flight.fetch_add(1, std::memory_order_seq_cst); }
    ~InFlightGuard() { g_in_flight.fetch_sub(1, std::memory_order_seq_cst); }

    InFlightGuard(const InFlightGuard&) = delete;
    InFlightGuard& operator=(const InFlightGuard&) = delete;
};

struct ScopedSrwLockExclusive {
    explicit ScopedSrwLockExclusive(SRWLOCK& lock) noexcept : lock_(&lock) {
        AcquireSRWLockExclusive(lock_);
    }
    ~ScopedSrwLockExclusive() noexcept {
        ReleaseSRWLockExclusive(lock_);
    }

    ScopedSrwLockExclusive(const ScopedSrwLockExclusive&) = delete;
    ScopedSrwLockExclusive& operator=(const ScopedSrwLockExclusive&) = delete;

private:
    SRWLOCK* lock_;
};

struct ScopedRestoringFlag {
    ScopedRestoringFlag() noexcept {
        g_restoring.store(true, std::memory_order_seq_cst);
    }
    ~ScopedRestoringFlag() noexcept {
        g_restoring.store(false, std::memory_order_seq_cst);
    }

    ScopedRestoringFlag(const ScopedRestoringFlag&) = delete;
    ScopedRestoringFlag& operator=(const ScopedRestoringFlag&) = delete;
};

// Atomic original function pointers (never nulled on restore; point to permanent system DLLs).
std::atomic<void*> g_orig_timeGetTime{nullptr};
std::atomic<void*> g_orig_GetTickCount{nullptr};
std::atomic<void*> g_orig_GetTickCount64{nullptr};
std::atomic<void*> g_orig_QPC{nullptr};
std::atomic<void*> g_orig_Sleep{nullptr};
std::atomic<void*> g_orig_SleepEx{nullptr};
std::atomic<void*> g_orig_SetTimer{nullptr};
std::atomic<void*> g_orig_timeSetEvent{nullptr};
std::atomic<void*> g_orig_SetWaitableTimer{nullptr};
std::atomic<void*> g_orig_SetWaitableTimerEx{nullptr};
std::atomic<void*> g_orig_GetProcAddress{nullptr};

struct Clock32Track {
    std::atomic<uint32_t> real_base{0};
    std::atomic<uint32_t> virt_lo{0};
    std::atomic<uint32_t> virt_hi{0};
    std::atomic<uint32_t> virt_rem{0};
};

struct Clock64Track {
    std::atomic<uint32_t> real_lo{0};
    std::atomic<uint32_t> real_hi{0};
    std::atomic<uint32_t> virt_lo{0};
    std::atomic<uint32_t> virt_hi{0};
    std::atomic<uint32_t> virt_rem{0};
};

// Lock-free SeqLock clock state (64-byte aligned, 64-bit fields split into lo/hi uint32_t
// so i686-32 reads compile to plain MOVs with zero lock-prefixed cmpxchg8b).
struct alignas(64) ClockSeqState {
    std::atomic<uint32_t> seq{0};
    std::atomic<uint32_t> scale_num{kScaleOneNum};

    Clock32Track tgt;
    Clock32Track gtc;
    Clock64Track gtc64;
    Clock64Track qpc;
};

ClockSeqState g_state;

void UpdateScaleContinuouslyLocked(uint32_t new_scale_num);

inline uint64_t LoadU64(const std::atomic<uint32_t>& lo, const std::atomic<uint32_t>& hi) {
    const uint64_t l = lo.load(std::memory_order_relaxed);
    const uint64_t h = hi.load(std::memory_order_relaxed);
    return (h << 32) | l;
}

inline void StoreU64(std::atomic<uint32_t>& lo, std::atomic<uint32_t>& hi, uint64_t v) {
    lo.store(static_cast<uint32_t>(v & 0xFFFFFFFFULL), std::memory_order_relaxed);
    hi.store(static_cast<uint32_t>(v >> 32), std::memory_order_relaxed);
}

// Overflow-free exact 64-bit scaling without __int128:
// delta >= 0, num in [1000, 150000], den = 10000, rem in [0, 9999].
inline int64_t ScaleExact64(int64_t delta, uint32_t num, uint32_t rem, uint32_t* out_rem = nullptr) {
    if (delta <= 0) {
        if (out_rem) *out_rem = rem;
        return 0;
    }
    constexpr int64_t kDen = static_cast<int64_t>(kScaleDen);
    const int64_t q = delta / kDen;
    const int64_t r = delta % kDen;
    const int64_t num_rem = r * static_cast<int64_t>(num) + static_cast<int64_t>(rem);
    if (out_rem) {
        *out_rem = static_cast<uint32_t>(num_rem % kDen);
    }
    return q * static_cast<int64_t>(num) + (num_rem / kDen);
}

bool EqualsIgnoreCaseAscii(const char* a, const char* b) {
    if (!a || !b) return false;
    while (*a && *b) {
        char ca = (*a >= 'A' && *a <= 'Z') ? static_cast<char>(*a - 'A' + 'a') : *a;
        char cb = (*b >= 'A' && *b <= 'Z') ? static_cast<char>(*b - 'A' + 'a') : *b;
        if (ca != cb) return false;
        ++a;
        ++b;
    }
    return *a == '\0' && *b == '\0';
}

bool IsReadableModuleRange(const uint8_t* base, const void* ptr, size_t len) noexcept {
    if (!base || !ptr || len == 0) {
        return false;
    }
    const uintptr_t base_addr = reinterpret_cast<uintptr_t>(base);
    const uintptr_t start = reinterpret_cast<uintptr_t>(ptr);
    const uintptr_t max_addr = static_cast<uintptr_t>(~uintptr_t{0});
    if (start < base_addr || len > max_addr - start) {
        return false;
    }
    const uintptr_t end = start + len;

    uintptr_t cur = start;
    while (cur < end) {
        MEMORY_BASIC_INFORMATION mbi = {};
        if (VirtualQuery(reinterpret_cast<LPCVOID>(cur), &mbi, sizeof(mbi)) == 0) {
            return false;
        }
        if (mbi.AllocationBase != static_cast<const void*>(base) ||
            mbi.State != MEM_COMMIT ||
            (mbi.Protect & 0xFFu) == PAGE_NOACCESS ||
            (mbi.Protect & PAGE_GUARD) != 0) {
            return false;
        }
        const uintptr_t region_base = reinterpret_cast<uintptr_t>(mbi.BaseAddress);
        const size_t region_size = mbi.RegionSize;
        if (region_size == 0 || region_base > cur) {
            return false;
        }
        const uintptr_t region_end =
            (region_size > max_addr - region_base) ? max_addr : (region_base + region_size);
        if (region_end <= cur) {
            return false;
        }
        if (region_end >= end) {
            return true;
        }
        cur = region_end;
    }
    return true;
}

bool IsSafeCStringInImage(const uint8_t* base, DWORD image_size, DWORD rva, size_t max_len = 256) {
    if (!base || rva >= image_size) {
        return false;
    }
    const uintptr_t base_addr = reinterpret_cast<uintptr_t>(base);
    const uintptr_t max_addr = static_cast<uintptr_t>(~uintptr_t{0});
    if (static_cast<uintptr_t>(rva) > max_addr - base_addr) {
        return false;
    }
    const size_t avail = static_cast<size_t>(image_size - rva);
    size_t remaining = (avail < max_len) ? avail : max_len;
    const uint8_t* cur = base + rva;
    while (remaining > 0) {
        const size_t page_rem = 4096u - static_cast<size_t>(reinterpret_cast<uintptr_t>(cur) & 4095u);
        const size_t chunk = (remaining < page_rem) ? remaining : page_rem;
        if (!IsReadableModuleRange(base, cur, chunk)) {
            return false;
        }
        if (std::memchr(cur, '\0', chunk) != nullptr) {
            return true;
        }
        cur += chunk;
        remaining -= chunk;
    }
    return false;
}

bool IsExecutableProtect(DWORD protect) {
    const DWORD base_prot = protect & 0xFFu;
    return base_prot == PAGE_EXECUTE ||
           base_prot == PAGE_EXECUTE_READ ||
           base_prot == PAGE_EXECUTE_READWRITE ||
           base_prot == PAGE_EXECUTE_WRITECOPY;
}

struct DeferredModuleList {
    static constexpr size_t kCapacity = 32;
    HMODULE items[kCapacity] = {};
    size_t count = 0;

    bool Contains(HMODULE mod) const noexcept {
        if (!mod) {
            return false;
        }
        for (size_t i = 0; i < count; ++i) {
            if (items[i] == mod) {
                return true;
            }
        }
        return false;
    }

    bool IsFull() const noexcept {
        return count >= kCapacity;
    }

    bool Push(HMODULE mod) noexcept {
        if (!mod || count >= kCapacity) {
            return false;
        }
        items[count++] = mod;
        return true;
    }

    void ReleaseAll() noexcept {
        for (size_t i = 0; i < count; ++i) {
            if (items[i]) {
                FreeLibrary(items[i]);
                items[i] = nullptr;
            }
        }
        count = 0;
    }
};

struct ScopedDeferredModuleRelease {
    explicit ScopedDeferredModuleRelease(DeferredModuleList& modules) noexcept
        : modules_(&modules) {}
    ~ScopedDeferredModuleRelease() noexcept {
        modules_->ReleaseAll();
    }

    ScopedDeferredModuleRelease(const ScopedDeferredModuleRelease&) = delete;
    ScopedDeferredModuleRelease& operator=(const ScopedDeferredModuleRelease&) = delete;

private:
    DeferredModuleList* modules_;
};

enum class PinSlotResult {
    kPinned,
    kNotMatched,
    kCapacityFull,
};

// Pins the module owning `slot` by incrementing its refcount via GetModuleHandleExW
// (without GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT) so it cannot be unloaded
// concurrently while we write back the IAT slot. Reuses already-pinned modules and
// checks capacity before pinning so FreeLibrary() is never invoked under g_writer_lock.
PinSlotResult PinSlotModuleIfMatches(
    HMODULE recorded_base, void** slot, DeferredModuleList& deferred_frees) noexcept {
    if (!recorded_base || !slot) {
        return PinSlotResult::kNotMatched;
    }
    if (deferred_frees.Contains(recorded_base)) {
        return PinSlotResult::kPinned;
    }
    if (deferred_frees.IsFull()) {
        return PinSlotResult::kCapacityFull;
    }
    HMODULE pinned_mod = nullptr;
    if (!GetModuleHandleExW(
            GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS,
            reinterpret_cast<LPCWSTR>(slot),
            &pinned_mod)) {
        return PinSlotResult::kNotMatched;
    }
    deferred_frees.Push(pinned_mod);
    return (pinned_mod == recorded_base) ? PinSlotResult::kPinned : PinSlotResult::kNotMatched;
}

bool WriteIatSlot(void** slot, void* new_func, void* expected_old = nullptr) {
    if (!slot || !new_func) return false;

    MEMORY_BASIC_INFORMATION mbi = {};
    if (VirtualQuery(slot, &mbi, sizeof(mbi)) == 0 || mbi.State != MEM_COMMIT) {
        return false;
    }
    if ((mbi.Protect & PAGE_GUARD) != 0 || (mbi.Protect & 0xFFu) == PAGE_NOACCESS) {
        return false;
    }

    const DWORD writable_protect = IsExecutableProtect(mbi.Protect)
                                       ? PAGE_EXECUTE_READWRITE
                                       : PAGE_READWRITE;

    DWORD old_protect = 0;
    if (!VirtualProtect(slot, sizeof(void*), writable_protect, &old_protect)) {
        return false;
    }

    bool swapped = true;
    if (expected_old != nullptr) {
        void* prev = InterlockedCompareExchangePointer(slot, new_func, expected_old);
        swapped = (prev == expected_old);
    } else {
        InterlockedExchangePointer(slot, new_func);
    }

    DWORD dummy = 0;
    VirtualProtect(slot, sizeof(void*), old_protect, &dummy);
    return swapped;
}

BOOL CALLBACK InitKernelModulesOnce(PINIT_ONCE, PVOID, PVOID*) {
    g_kernel32_mod = GetModuleHandleW(L"kernel32.dll");
    g_kernelbase_mod = GetModuleHandleW(L"kernelbase.dll");
    return TRUE;
}

bool IsKernelModuleHandle(HMODULE hModule) {
    if (!hModule) return false;
    InitOnceExecuteOnce(&g_kernel_mod_once, InitKernelModulesOnce, nullptr, nullptr);
    return (g_kernel32_mod && hModule == g_kernel32_mod) ||
           (g_kernelbase_mod && hModule == g_kernelbase_mod);
}

FnGetTickCount64 ResolveRealGetTickCount64() {
    void* p = g_orig_GetTickCount64.load(std::memory_order_acquire);
    if (p) return reinterpret_cast<FnGetTickCount64>(p);
    InitOnceExecuteOnce(&g_kernel_mod_once, InitKernelModulesOnce, nullptr, nullptr);
    if (g_kernel32_mod) {
        FARPROC raw = ::GetProcAddress(g_kernel32_mod, "GetTickCount64");
        if (raw) {
            void* fn = reinterpret_cast<void*>(raw);
            void* expected = nullptr;
            g_orig_GetTickCount64.compare_exchange_strong(
                expected, fn, std::memory_order_release, std::memory_order_relaxed);
            return reinterpret_cast<FnGetTickCount64>(fn);
        }
    }
    return nullptr;
}

using FnClock32 = DWORD (WINAPI*)();

inline DWORD ReadScaledClock32(const Clock32Track& track, FnClock32 orig) {
    for (;;) {
        const uint32_t s1 = g_state.seq.load(std::memory_order_acquire);
        if ((s1 & 1u) != 0) {
            YieldProcessor();
            continue;
        }
        const DWORD now_real = orig();
        const uint32_t real_base = track.real_base.load(std::memory_order_relaxed);
        const uint64_t virt_base = LoadU64(track.virt_lo, track.virt_hi);
        const uint32_t virt_rem = track.virt_rem.load(std::memory_order_relaxed);
        const uint32_t scale_num = g_state.scale_num.load(std::memory_order_relaxed);
        std::atomic_thread_fence(std::memory_order_acquire);
        const uint32_t s2 = g_state.seq.load(std::memory_order_relaxed);
        if (s1 == s2) {
            const int32_t sdelta = static_cast<int32_t>(now_real - real_base);
            const uint64_t udelta = (sdelta > 0) ? static_cast<uint64_t>(sdelta) : 0ULL;
            const uint64_t v_ms = virt_base + (udelta * scale_num + virt_rem) / kScaleDen;
            return static_cast<DWORD>(v_ms & 0xFFFFFFFFULL);
        }
    }
}

inline void InitClock32Locked(Clock32Track& track, DWORD now) {
    track.real_base.store(now, std::memory_order_relaxed);
    StoreU64(track.virt_lo, track.virt_hi, static_cast<uint64_t>(now));
    track.virt_rem.store(0, std::memory_order_relaxed);
}

inline void AdvanceClock32Locked(Clock32Track& track, DWORD now, uint32_t old_num) {
    const uint32_t rb = track.real_base.load(std::memory_order_relaxed);
    const int32_t sd = static_cast<int32_t>(now - rb);
    if (sd <= 0) {
        return;
    }
    const uint64_t ud = static_cast<uint64_t>(sd);
    const uint64_t vb = LoadU64(track.virt_lo, track.virt_hi);
    const uint32_t vr = track.virt_rem.load(std::memory_order_relaxed);
    const uint64_t total = ud * old_num + vr;
    StoreU64(track.virt_lo, track.virt_hi, vb + total / kScaleDen);
    track.virt_rem.store(static_cast<uint32_t>(total % kScaleDen), std::memory_order_relaxed);
    track.real_base.store(now, std::memory_order_relaxed);
}

inline void InitClock64Locked(Clock64Track& track, uint64_t now) {
    StoreU64(track.real_lo, track.real_hi, now);
    StoreU64(track.virt_lo, track.virt_hi, now);
    track.virt_rem.store(0, std::memory_order_relaxed);
}

inline void AdvanceClock64Locked(Clock64Track& track, uint64_t now, uint32_t old_num) {
    const uint64_t rb = LoadU64(track.real_lo, track.real_hi);
    const int64_t delta = static_cast<int64_t>(now - rb);
    if (delta <= 0) {
        return;
    }
    const uint64_t vb = LoadU64(track.virt_lo, track.virt_hi);
    uint32_t vr = track.virt_rem.load(std::memory_order_relaxed);
    const int64_t adv = ScaleExact64(delta, old_num, vr, &vr);
    StoreU64(track.virt_lo, track.virt_hi, vb + static_cast<uint64_t>(adv));
    track.virt_rem.store(vr, std::memory_order_relaxed);
    StoreU64(track.real_lo, track.real_hi, now);
}

DWORD WINAPI HookedTimeGetTime() {
    InFlightGuard guard;
    void* raw = g_orig_timeGetTime.load(std::memory_order_acquire);
    FnTimeGetTime orig = raw ? reinterpret_cast<FnTimeGetTime>(raw) : &::timeGetTime;
    return ReadScaledClock32(g_state.tgt, orig);
}

DWORD WINAPI HookedGetTickCount() {
    InFlightGuard guard;
    void* raw = g_orig_GetTickCount.load(std::memory_order_acquire);
    FnGetTickCount orig = raw ? reinterpret_cast<FnGetTickCount>(raw) : &::GetTickCount;
    return ReadScaledClock32(g_state.gtc, orig);
}

ULONGLONG WINAPI HookedGetTickCount64() {
    InFlightGuard guard;
    FnGetTickCount64 orig = ResolveRealGetTickCount64();
    if (!g_clock_hooks_active.load(std::memory_order_acquire)) {
        if (orig) {
            return orig();
        }
        void* raw_gtc = g_orig_GetTickCount.load(std::memory_order_acquire);
        FnGetTickCount orig_gtc = raw_gtc ? reinterpret_cast<FnGetTickCount>(raw_gtc) : &::GetTickCount;
        return static_cast<ULONGLONG>(orig_gtc());
    }
    if (!orig) {
        return static_cast<ULONGLONG>(HookedGetTickCount());
    }

    for (;;) {
        if (!g_clock_hooks_active.load(std::memory_order_acquire)) {
            return orig();
        }
        const uint32_t s1 = g_state.seq.load(std::memory_order_acquire);
        if ((s1 & 1u) != 0) {
            YieldProcessor();
            continue;
        }
        const ULONGLONG now_real = orig();
        const uint64_t real_base = LoadU64(g_state.gtc64.real_lo, g_state.gtc64.real_hi);
        const uint64_t virt_base = LoadU64(g_state.gtc64.virt_lo, g_state.gtc64.virt_hi);
        const uint32_t virt_rem = g_state.gtc64.virt_rem.load(std::memory_order_relaxed);
        const uint32_t scale_num = g_state.scale_num.load(std::memory_order_relaxed);
        std::atomic_thread_fence(std::memory_order_acquire);
        const uint32_t s2 = g_state.seq.load(std::memory_order_relaxed);
        if (s1 == s2) {
            if (!g_clock_hooks_active.load(std::memory_order_acquire)) {
                return now_real;
            }
            const int64_t delta = static_cast<int64_t>(now_real - real_base);
            const int64_t scaled = ScaleExact64(delta, scale_num, virt_rem);
            return static_cast<ULONGLONG>(virt_base + static_cast<uint64_t>(scaled));
        }
    }
}

BOOL WINAPI HookedQueryPerformanceCounter(LARGE_INTEGER* out_counter) {
    InFlightGuard guard;
    void* raw = g_orig_QPC.load(std::memory_order_acquire);
    FnQueryPerformanceCounter orig = raw ? reinterpret_cast<FnQueryPerformanceCounter>(raw) : &::QueryPerformanceCounter;

    for (;;) {
        const uint32_t s1 = g_state.seq.load(std::memory_order_acquire);
        if ((s1 & 1u) != 0) {
            YieldProcessor();
            continue;
        }
        LARGE_INTEGER now_real = {};
        if (!orig(&now_real)) {
            return FALSE;
        }
        if (!out_counter) {
            return TRUE;
        }
        const int64_t real_base = static_cast<int64_t>(LoadU64(g_state.qpc.real_lo, g_state.qpc.real_hi));
        const int64_t virt_base = static_cast<int64_t>(LoadU64(g_state.qpc.virt_lo, g_state.qpc.virt_hi));
        const uint32_t virt_rem = g_state.qpc.virt_rem.load(std::memory_order_relaxed);
        const uint32_t scale_num = g_state.scale_num.load(std::memory_order_relaxed);
        std::atomic_thread_fence(std::memory_order_acquire);
        const uint32_t s2 = g_state.seq.load(std::memory_order_relaxed);
        if (s1 == s2) {
            const int64_t delta = now_real.QuadPart - real_base;
            out_counter->QuadPart = virt_base + ScaleExact64(delta, scale_num, virt_rem);
            return TRUE;
        }
    }
}

DWORD ComputeScaledSleepMs(DWORD ms, uint32_t scale_num) {
    if (ms == 0 || ms > 200 || scale_num == kScaleOneNum) {
        return ms;
    }
    const uint64_t scaled = (static_cast<uint64_t>(ms) * kScaleDen + (scale_num / 2)) / scale_num;
    if (scaled < 1) return 1;
    if (scaled > 2000) return 2000;
    return static_cast<DWORD>(scaled);
}

VOID WINAPI HookedSleep(DWORD ms) {
    FnSleep orig = nullptr;
    uint32_t seq_start = 0;
    DWORD adjusted = ms;
    bool restoring = false;

    {
        InFlightGuard guard;
        void* raw = g_orig_Sleep.load(std::memory_order_acquire);
        orig = raw ? reinterpret_cast<FnSleep>(raw) : &::Sleep;
        restoring = g_restoring.load(std::memory_order_seq_cst);
        if (!restoring) {
            seq_start = g_state.seq.load(std::memory_order_acquire);
            const uint32_t scale_num = g_state.scale_num.load(std::memory_order_relaxed);
            adjusted = ComputeScaledSleepMs(ms, scale_num);
        }
    }

    // Never hold InFlightGuard across OS Sleep() so RestoreLocked() does not stall on long sleeps.
    if (restoring || adjusted <= 50 || ms == 0 || ms > 200) {
        orig(adjusted);
        return;
    }

    // Chunked sleep for slow-motion (0.1x) so speed changes and teardown respond within <= 50ms.
    DWORD remaining = adjusted;
    while (remaining > 0) {
        if (g_restoring.load(std::memory_order_acquire)) {
            break;
        }
        if (g_state.seq.load(std::memory_order_acquire) != seq_start) {
            break;
        }
        const DWORD slice = (remaining > 50) ? 50 : remaining;
        orig(slice);
        remaining -= slice;
    }
}

DWORD WINAPI HookedSleepEx(DWORD ms, BOOL alertable) {
    FnSleepEx orig = nullptr;
    uint32_t seq_start = 0;
    DWORD adjusted = ms;
    bool restoring = false;

    {
        InFlightGuard guard;
        void* raw = g_orig_SleepEx.load(std::memory_order_acquire);
        orig = raw ? reinterpret_cast<FnSleepEx>(raw) : &::SleepEx;
        restoring = g_restoring.load(std::memory_order_seq_cst);
        if (!restoring) {
            seq_start = g_state.seq.load(std::memory_order_acquire);
            const uint32_t scale_num = g_state.scale_num.load(std::memory_order_relaxed);
            adjusted = ComputeScaledSleepMs(ms, scale_num);
        }
    }

    if (restoring || adjusted <= 50 || ms == 0 || ms > 200) {
        return orig(adjusted, alertable);
    }

    DWORD remaining = adjusted;
    while (remaining > 0) {
        if (g_restoring.load(std::memory_order_acquire)) {
            return 0;
        }
        if (g_state.seq.load(std::memory_order_acquire) != seq_start) {
            return 0;
        }
        const DWORD slice = (remaining > 50) ? 50 : remaining;
        DWORD res = orig(slice, alertable);
        if (res == WAIT_IO_COMPLETION) {
            return res;
        }
        remaining -= slice;
    }
    return 0;
}

UINT_PTR WINAPI HookedSetTimer(HWND hwnd, UINT_PTR event_id, UINT elapse, TIMERPROC proc) {
    InFlightGuard guard;
    void* raw = g_orig_SetTimer.load(std::memory_order_acquire);
    FnSetTimer orig = raw ? reinterpret_cast<FnSetTimer>(raw) : &::SetTimer;

    UINT adjusted = elapse;
    const uint32_t scale_num = g_state.scale_num.load(std::memory_order_relaxed);
    if (elapse >= 1 && elapse <= 500 && scale_num != kScaleOneNum) {
        const uint64_t scaled = (static_cast<uint64_t>(elapse) * kScaleDen + (scale_num / 2)) / scale_num;
        if (scaled < 10) adjusted = 10;       // USER_TIMER_MINIMUM
        else if (scaled > 5000) adjusted = 5000;
        else adjusted = static_cast<UINT>(scaled);
    }
    return orig(hwnd, event_id, adjusted, proc);
}

MMRESULT WINAPI HookedTimeSetEvent(UINT delay, UINT resolution, LPTIMECALLBACK callback, DWORD_PTR user, UINT event_type) {
    InFlightGuard guard;
    void* raw = g_orig_timeSetEvent.load(std::memory_order_acquire);
    FnTimeSetEvent orig = raw ? reinterpret_cast<FnTimeSetEvent>(raw) : &::timeSetEvent;

    UINT adj_delay = delay;
    UINT adj_res = resolution;
    const uint32_t scale_num = g_state.scale_num.load(std::memory_order_relaxed);
    if (delay >= 1 && delay <= 500 && scale_num != kScaleOneNum) {
        const uint64_t scaled = (static_cast<uint64_t>(delay) * kScaleDen + (scale_num / 2)) / scale_num;
        if (scaled < 1) adj_delay = 1;
        else if (scaled > 2000) adj_delay = 2000;
        else adj_delay = static_cast<UINT>(scaled);
        if (adj_res > adj_delay) {
            adj_res = adj_delay;
        }
    }
    return orig(adj_delay, adj_res, callback, user, event_type);
}

void ScaleWaitableTimerParams(const LARGE_INTEGER* in_due, LONG in_period,
                              LARGE_INTEGER& out_due, const LARGE_INTEGER*& due_ptr,
                              LONG& out_period) {
    due_ptr = in_due;
    out_period = in_period;
    const uint32_t scale_num = g_state.scale_num.load(std::memory_order_relaxed);
    if (scale_num == kScaleOneNum) {
        return;
    }

    // Scale only relative due times (QuadPart < 0, in 100ns ticks) within <= 500ms.
    // Range-check before negation to avoid INT64_MIN negation UB.
    if (in_due && in_due->QuadPart < 0 && in_due->QuadPart >= -5000000LL) {
        const int64_t abs_ticks = -in_due->QuadPart;
        int64_t scaled = (abs_ticks * static_cast<int64_t>(kScaleDen) + (scale_num / 2)) / static_cast<int64_t>(scale_num);
        if (scaled < 10000LL) scaled = 10000LL;         // >= 1ms
        if (scaled > 20000000LL) scaled = 20000000LL;   // <= 2000ms
        out_due.QuadPart = -scaled;
        due_ptr = &out_due;
    }

    if (in_period >= 1 && in_period <= 500) {
        const int64_t scaled_p = (static_cast<int64_t>(in_period) * kScaleDen + (scale_num / 2)) / scale_num;
        if (scaled_p < 1) out_period = 1;
        else if (scaled_p > 2000) out_period = 2000;
        else out_period = static_cast<LONG>(scaled_p);
    }
}

BOOL WINAPI HookedSetWaitableTimer(HANDLE hTimer, const LARGE_INTEGER* lpDueTime, LONG lPeriod,
                                   PTIMERAPCROUTINE pfnCompletionRoutine, LPVOID lpArgToCompletionRoutine,
                                   BOOL fResume) {
    InFlightGuard guard;
    void* raw = g_orig_SetWaitableTimer.load(std::memory_order_acquire);
    FnSetWaitableTimer orig = raw ? reinterpret_cast<FnSetWaitableTimer>(raw) : &::SetWaitableTimer;

    LARGE_INTEGER adj_due = {};
    const LARGE_INTEGER* due_ptr = lpDueTime;
    LONG adj_period = lPeriod;
    ScaleWaitableTimerParams(lpDueTime, lPeriod, adj_due, due_ptr, adj_period);
    return orig(hTimer, due_ptr, adj_period, pfnCompletionRoutine, lpArgToCompletionRoutine, fResume);
}

BOOL WINAPI HookedSetWaitableTimerEx(HANDLE hTimer, const LARGE_INTEGER* lpDueTime, LONG lPeriod,
                                     PTIMERAPCROUTINE pfnCompletionRoutine, LPVOID lpArgToCompletionRoutine,
                                     PREASON_CONTEXT WakeContext, ULONG TolerableDelay) {
    InFlightGuard guard;
    void* raw = g_orig_SetWaitableTimerEx.load(std::memory_order_acquire);
    if (!raw) {
        return HookedSetWaitableTimer(hTimer, lpDueTime, lPeriod, pfnCompletionRoutine, lpArgToCompletionRoutine, FALSE);
    }
    auto orig = reinterpret_cast<FnSetWaitableTimerEx>(raw);

    LARGE_INTEGER adj_due = {};
    const LARGE_INTEGER* due_ptr = lpDueTime;
    LONG adj_period = lPeriod;
    ScaleWaitableTimerParams(lpDueTime, lPeriod, adj_due, due_ptr, adj_period);
    return orig(hTimer, due_ptr, adj_period, pfnCompletionRoutine, lpArgToCompletionRoutine, WakeContext, TolerableDelay);
}

FARPROC WINAPI HookedGetProcAddress(HMODULE hModule, LPCSTR lpProcName) {
    InFlightGuard guard;
    void* raw = g_orig_GetProcAddress.load(std::memory_order_acquire);
    FnGetProcAddress orig = raw ? reinterpret_cast<FnGetProcAddress>(raw) : &::GetProcAddress;

    FARPROC real_fn = orig(hModule, lpProcName);
    if (g_restoring.load(std::memory_order_acquire) ||
        !g_clock_hooks_active.load(std::memory_order_acquire)) {
        return real_fn;
    }
    if (!real_fn || !lpProcName || !IsKernelModuleHandle(hModule)) {
        return real_fn;
    }
    // Ordinal lookup: HIWORD == 0
    if ((reinterpret_cast<uintptr_t>(lpProcName) >> 16) == 0) {
        return real_fn;
    }

    if (std::strcmp(lpProcName, "SetWaitableTimerEx") == 0) {
        void* fn = reinterpret_cast<void*>(real_fn);
        void* hook_fn = reinterpret_cast<void*>(&HookedSetWaitableTimerEx);
        if (fn != hook_fn) {
            void* expected = nullptr;
            g_orig_SetWaitableTimerEx.compare_exchange_strong(
                expected, fn, std::memory_order_release, std::memory_order_relaxed);
        }
        return reinterpret_cast<FARPROC>(hook_fn);
    }
    if (std::strcmp(lpProcName, "GetTickCount64") == 0) {
        void* fn = reinterpret_cast<void*>(real_fn);
        void* hook_fn = reinterpret_cast<void*>(&HookedGetTickCount64);
        if (fn != hook_fn) {
            void* expected = nullptr;
            g_orig_GetTickCount64.compare_exchange_strong(
                expected, fn, std::memory_order_release, std::memory_order_relaxed);
        }
        return reinterpret_cast<FARPROC>(hook_fn);
    }
    return real_fn;
}

bool IsSlotRecordedForModuleLocked(HMODULE mod, void** slot) {
    for (const auto& patch : g_patched_slots) {
        if (patch.module_base == mod && patch.slot == slot) {
            return true;
        }
    }
    return false;
}

bool RestoreLocked(DeferredModuleList& deferred_frees, HMODULE target_module = nullptr) noexcept {
    ScopedRestoringFlag restoring_guard;

    // Advance virtual clock baselines continuously to 1.0x BEFORE restoring IAT slots
    // and draining in-flight hooks so any cached hooked function pointers immediately
    // run at 1.0x during the drain window with zero backward clock jump.
    if (g_baselines_initialized) {
        UpdateScaleContinuouslyLocked(kScaleOneNum);
    }

    bool all_target_restored = true;
    constexpr size_t kMaxTrackedBases = DeferredModuleList::kCapacity;
    HMODULE failed_bases[kMaxTrackedBases] = {};
    size_t failed_count = 0;
    size_t write_idx = 0;

    for (size_t i = 0; i < g_patched_slots.size(); ++i) {
        const IatPatchSlot patch = g_patched_slots[i];
        if (!patch.slot || !patch.original || !patch.hook) {
            continue;
        }
        if (target_module != nullptr && patch.module_base != target_module) {
            if (write_idx != i) {
                g_patched_slots[write_idx] = patch;
            }
            ++write_idx;
            continue;
        }
        if (std::find(failed_bases, failed_bases + failed_count, patch.module_base) !=
            failed_bases + failed_count) {
            continue;
        }
        const PinSlotResult pin_res =
            PinSlotModuleIfMatches(patch.module_base, patch.slot, deferred_frees);
        if (pin_res == PinSlotResult::kNotMatched) {
            if (failed_count < kMaxTrackedBases) {
                failed_bases[failed_count++] = patch.module_base;
            }
            continue;
        }
        if (pin_res == PinSlotResult::kCapacityFull) {
            // Deferred release list is full; keep slot tracked for a subsequent restore
            // without calling GetModuleHandleExW or FreeLibrary under g_writer_lock.
            if (write_idx != i) {
                g_patched_slots[write_idx] = patch;
            }
            ++write_idx;
            all_target_restored = false;
            continue;
        }
        const bool restored = WriteIatSlot(patch.slot, patch.original, patch.hook);
        if (!restored) {
            if (write_idx != i) {
                g_patched_slots[write_idx] = patch;
            }
            ++write_idx;
            all_target_restored = false;
        }
    }
    g_patched_slots.resize(write_idx);
    if (g_patched_slots.empty()) {
        g_clock_hooks_active.store(false, std::memory_order_seq_cst);
    }

    // Wait briefly (capped at <= 200ms wall time) for in-flight hooks to drain.
    const DWORD wait_start = ::GetTickCount();
    while (g_in_flight.load(std::memory_order_seq_cst) > 0) {
        if (static_cast<DWORD>(::GetTickCount() - wait_start) >= 180u) {
            break;
        }
        ::Sleep(1);
    }

    if (target_module == nullptr || g_patched_module == target_module) {
        g_hooks_installed = false;
        g_patched_module = nullptr;
    }

    if (g_patched_slots.empty()) {
        g_baselines_initialized = false;
        g_clock_hooks_active.store(false, std::memory_order_seq_cst);
    } else if (!g_hooks_installed) {
        g_clock_hooks_active.store(false, std::memory_order_seq_cst);
    }

    return all_target_restored;
}

void InitializeBaselinesLocked() {
    const DWORD tgt_now = ::timeGetTime();
    const DWORD gtc_now = ::GetTickCount();
    FnGetTickCount64 fn64 = ResolveRealGetTickCount64();
    const uint64_t gtc64_now = fn64 ? static_cast<uint64_t>(fn64()) : static_cast<uint64_t>(gtc_now);
    LARGE_INTEGER qpc_now = {};
    ::QueryPerformanceCounter(&qpc_now);

    const uint32_t s = g_state.seq.load(std::memory_order_relaxed);
    g_state.seq.store(s + 1, std::memory_order_relaxed);
    std::atomic_thread_fence(std::memory_order_release);

    g_state.scale_num.store(kScaleOneNum, std::memory_order_relaxed);

    InitClock32Locked(g_state.tgt, tgt_now);
    InitClock32Locked(g_state.gtc, gtc_now);
    InitClock64Locked(g_state.gtc64, gtc64_now);
    InitClock64Locked(g_state.qpc, static_cast<uint64_t>(qpc_now.QuadPart));

    g_state.seq.store(s + 2, std::memory_order_release);
    g_baselines_initialized = true;
}

bool InstallIatHooksLocked(HMODULE mod, DeferredModuleList& deferred_frees) {
    if (!mod || (reinterpret_cast<uintptr_t>(mod) & 3u) != 0) {
        return false;
    }

    // Pin target module reference during PE header validation and IAT patching so it
    // cannot be unloaded concurrently; release after unlocking g_writer_lock.
    if (!deferred_frees.Contains(mod)) {
        if (deferred_frees.IsFull()) {
            return false;
        }
        HMODULE pinned_mod = nullptr;
        if (!GetModuleHandleExW(
                GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS,
                reinterpret_cast<LPCWSTR>(mod),
                &pinned_mod)) {
            return false;
        }
        deferred_frees.Push(pinned_mod);
        if (pinned_mod != mod) {
            return false;
        }
    }

    auto* base = reinterpret_cast<uint8_t*>(mod);
    auto* dos = reinterpret_cast<IMAGE_DOS_HEADER*>(base);
    if (!IsReadableModuleRange(base, dos, sizeof(IMAGE_DOS_HEADER))) {
        return false;
    }
    if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew <= 0 ||
        static_cast<uint32_t>(dos->e_lfanew) > 0x100000u) {
        return false;
    }

    auto* nt = reinterpret_cast<IMAGE_NT_HEADERS32*>(base + static_cast<size_t>(dos->e_lfanew));
    if (!IsReadableModuleRange(base, nt, sizeof(IMAGE_NT_HEADERS32))) {
        return false;
    }
    if (nt->Signature != IMAGE_NT_SIGNATURE ||
        nt->FileHeader.SizeOfOptionalHeader < sizeof(IMAGE_OPTIONAL_HEADER32) ||
        nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR32_MAGIC) {
        return false;
    }

    const DWORD image_size = nt->OptionalHeader.SizeOfImage;
    const uint64_t nt_headers_size =
        static_cast<uint64_t>(offsetof(IMAGE_NT_HEADERS32, OptionalHeader)) +
        static_cast<uint64_t>(nt->FileHeader.SizeOfOptionalHeader);
    if (static_cast<uint64_t>(dos->e_lfanew) + sizeof(IMAGE_NT_HEADERS32) > image_size ||
        static_cast<uint64_t>(dos->e_lfanew) + nt_headers_size > image_size ||
        nt->OptionalHeader.NumberOfRvaAndSizes <= IMAGE_DIRECTORY_ENTRY_IMPORT) {
        return false;
    }

    const auto& imp_dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    if (imp_dir.VirtualAddress == 0 || imp_dir.Size < sizeof(IMAGE_IMPORT_DESCRIPTOR) ||
        imp_dir.VirtualAddress >= image_size ||
        imp_dir.Size > image_size - imp_dir.VirtualAddress) {
        return false;
    }
    if (!IsReadableModuleRange(base, base + imp_dir.VirtualAddress, imp_dir.Size)) {
        return false;
    }

    constexpr size_t kExpectedHooksPerModule = 16;
    try {
        if (g_patched_slots.capacity() - g_patched_slots.size() < kExpectedHooksPerModule) {
            g_patched_slots.reserve(g_patched_slots.size() + kExpectedHooksPerModule);
        }
    } catch (const std::bad_alloc&) {
        if (g_patched_slots.empty()) {
            g_clock_hooks_active.store(false, std::memory_order_seq_cst);
        }
        return false;
    }

    g_restoring.store(false, std::memory_order_seq_cst);
    if (!g_baselines_initialized) {
        InitializeBaselinesLocked();
    }
    g_clock_hooks_active.store(true, std::memory_order_seq_cst);

    auto* desc = reinterpret_cast<IMAGE_IMPORT_DESCRIPTOR*>(base + imp_dir.VirtualAddress);
    const size_t max_descs = imp_dir.Size / sizeof(IMAGE_IMPORT_DESCRIPTOR);
    int core_clocks_patched = 0;

    for (size_t di = 0; di < max_descs; ++di) {
        if (!IsReadableModuleRange(base, &desc[di], sizeof(IMAGE_IMPORT_DESCRIPTOR))) {
            break;
        }
        const auto& d = desc[di];
        if (d.Name == 0 && d.FirstThunk == 0 && d.OriginalFirstThunk == 0) {
            break;
        }
        if (d.Name == 0 || d.Name >= image_size ||
            d.FirstThunk == 0 || d.FirstThunk >= image_size ||
            d.OriginalFirstThunk == 0 || d.OriginalFirstThunk >= image_size) {
            continue;
        }
        if (!IsSafeCStringInImage(base, image_size, d.Name)) {
            continue;
        }
        const char* dll_name = reinterpret_cast<const char*>(base + d.Name);
        const bool is_winmm = EqualsIgnoreCaseAscii(dll_name, "WINMM.dll");
        const bool is_kernel32 = EqualsIgnoreCaseAscii(dll_name, "KERNEL32.dll") ||
                                 EqualsIgnoreCaseAscii(dll_name, "KERNELBASE.dll");
        const bool is_user32 = EqualsIgnoreCaseAscii(dll_name, "USER32.dll");
        if (!is_winmm && !is_kernel32 && !is_user32) {
            continue;
        }

        for (size_t ti = 0; ; ++ti) {
            const uint64_t orig_rva = static_cast<uint64_t>(d.OriginalFirstThunk) +
                                      static_cast<uint64_t>(ti) * sizeof(IMAGE_THUNK_DATA);
            const uint64_t iat_rva = static_cast<uint64_t>(d.FirstThunk) +
                                     static_cast<uint64_t>(ti) * sizeof(IMAGE_THUNK_DATA);
            if (orig_rva + sizeof(IMAGE_THUNK_DATA) > image_size ||
                iat_rva + sizeof(IMAGE_THUNK_DATA) > image_size) {
                break;
            }

            auto* orig_thunk = reinterpret_cast<IMAGE_THUNK_DATA*>(base + static_cast<size_t>(orig_rva));
            auto* iat_thunk = reinterpret_cast<IMAGE_THUNK_DATA*>(base + static_cast<size_t>(iat_rva));
            if (!IsReadableModuleRange(base, orig_thunk, sizeof(IMAGE_THUNK_DATA))) {
                break;
            }
            if (orig_thunk->u1.AddressOfData == 0) {
                break;
            }
            if (IMAGE_SNAP_BY_ORDINAL(orig_thunk->u1.Ordinal)) {
                continue;
            }

            const uint64_t ibn_rva64 = static_cast<uint64_t>(orig_thunk->u1.AddressOfData);
            if (ibn_rva64 >= image_size ||
                ibn_rva64 + sizeof(WORD) + 1 > image_size) {
                continue;
            }
            const DWORD name_rva = static_cast<DWORD>(ibn_rva64 + sizeof(WORD));
            if (!IsSafeCStringInImage(base, image_size, name_rva)) {
                continue;
            }
            auto* ibn = reinterpret_cast<IMAGE_IMPORT_BY_NAME*>(base + static_cast<size_t>(ibn_rva64));
            const char* fn_name = reinterpret_cast<const char*>(ibn->Name);

            void** slot = reinterpret_cast<void**>(&iat_thunk->u1.Function);
            if (!IsReadableModuleRange(base, slot, sizeof(void*))) {
                break;
            }
            void* orig_ptr = *slot;
            std::atomic<void*>* orig_storage = nullptr;
            void* target_hook = nullptr;
            bool is_core_clock = false;

            if (is_winmm && std::strcmp(fn_name, "timeGetTime") == 0) {
                orig_storage = &g_orig_timeGetTime;
                target_hook = reinterpret_cast<void*>(&HookedTimeGetTime);
                is_core_clock = true;
            } else if (is_winmm && std::strcmp(fn_name, "timeSetEvent") == 0) {
                orig_storage = &g_orig_timeSetEvent;
                target_hook = reinterpret_cast<void*>(&HookedTimeSetEvent);
            } else if (is_kernel32 && std::strcmp(fn_name, "GetTickCount") == 0) {
                orig_storage = &g_orig_GetTickCount;
                target_hook = reinterpret_cast<void*>(&HookedGetTickCount);
                is_core_clock = true;
            } else if (is_kernel32 && std::strcmp(fn_name, "GetTickCount64") == 0) {
                orig_storage = &g_orig_GetTickCount64;
                target_hook = reinterpret_cast<void*>(&HookedGetTickCount64);
                is_core_clock = true;
            } else if (is_kernel32 && std::strcmp(fn_name, "QueryPerformanceCounter") == 0) {
                orig_storage = &g_orig_QPC;
                target_hook = reinterpret_cast<void*>(&HookedQueryPerformanceCounter);
                is_core_clock = true;
            } else if (is_kernel32 && std::strcmp(fn_name, "Sleep") == 0) {
                orig_storage = &g_orig_Sleep;
                target_hook = reinterpret_cast<void*>(&HookedSleep);
            } else if (is_kernel32 && std::strcmp(fn_name, "SleepEx") == 0) {
                orig_storage = &g_orig_SleepEx;
                target_hook = reinterpret_cast<void*>(&HookedSleepEx);
            } else if (is_kernel32 && std::strcmp(fn_name, "SetWaitableTimer") == 0) {
                orig_storage = &g_orig_SetWaitableTimer;
                target_hook = reinterpret_cast<void*>(&HookedSetWaitableTimer);
            } else if (is_kernel32 && std::strcmp(fn_name, "SetWaitableTimerEx") == 0) {
                orig_storage = &g_orig_SetWaitableTimerEx;
                target_hook = reinterpret_cast<void*>(&HookedSetWaitableTimerEx);
            } else if (is_kernel32 && std::strcmp(fn_name, "GetProcAddress") == 0) {
                orig_storage = &g_orig_GetProcAddress;
                target_hook = reinterpret_cast<void*>(&HookedGetProcAddress);
            } else if (is_user32 && std::strcmp(fn_name, "SetTimer") == 0) {
                orig_storage = &g_orig_SetTimer;
                target_hook = reinterpret_cast<void*>(&HookedSetTimer);
            }

            if (target_hook && orig_storage && orig_ptr) {
                if (orig_ptr == target_hook) {
                    if (IsSlotRecordedForModuleLocked(mod, slot) && is_core_clock) {
                        ++core_clocks_patched;
                    }
                    continue;
                }
                void* expected = nullptr;
                orig_storage->compare_exchange_strong(
                    expected, orig_ptr, std::memory_order_release, std::memory_order_relaxed);
                try {
                    g_patched_slots.push_back(IatPatchSlot{mod, slot, orig_ptr, target_hook});
                } catch (const std::bad_alloc&) {
                    RestoreLocked(deferred_frees, mod);
                    return false;
                }
                if (WriteIatSlot(slot, target_hook, orig_ptr)) {
                    if (is_core_clock) {
                        ++core_clocks_patched;
                    }
                } else {
                    g_patched_slots.pop_back();
                    if (is_core_clock) {
                        // Roll back partial core clock patch for this module so clocks never desync.
                        RestoreLocked(deferred_frees, mod);
                        return false;
                    }
                }
            }
        }
    }

    if (core_clocks_patched == 0) {
        RestoreLocked(deferred_frees, mod);
        return false;
    }

    g_patched_module = mod;
    g_hooks_installed = true;
    return true;
}

void UpdateScaleContinuouslyLocked(uint32_t new_scale_num) {
    void* raw_tgt = g_orig_timeGetTime.load(std::memory_order_acquire);
    FnTimeGetTime orig_tgt = raw_tgt ? reinterpret_cast<FnTimeGetTime>(raw_tgt) : &::timeGetTime;
    void* raw_gtc = g_orig_GetTickCount.load(std::memory_order_acquire);
    FnGetTickCount orig_gtc = raw_gtc ? reinterpret_cast<FnGetTickCount>(raw_gtc) : &::GetTickCount;
    FnGetTickCount64 orig_gtc64 = ResolveRealGetTickCount64();
    void* raw_qpc = g_orig_QPC.load(std::memory_order_acquire);
    FnQueryPerformanceCounter orig_qpc = raw_qpc ? reinterpret_cast<FnQueryPerformanceCounter>(raw_qpc) : &::QueryPerformanceCounter;

    const uint32_t s = g_state.seq.load(std::memory_order_relaxed);
    // Publish odd seq followed by an explicit seq_cst fence (StoreLoad barrier) BEFORE sampling
    // the 4 system clocks, guaranteeing StoreLoad ordering in both the C++11 abstract memory
    // model and non-TSO architectures (e.g. ARM64) so any concurrent reader completing under
    // the old even seq sampled strictly before our rebase timestamp, preventing virtual clock
    // rollback on slowdown or reset to 1.0x.
    g_state.seq.store(s + 1, std::memory_order_relaxed);
    std::atomic_thread_fence(std::memory_order_seq_cst);

    const DWORD tgt_now = orig_tgt();
    const DWORD gtc_now = orig_gtc();
    const bool has_gtc64 = (orig_gtc64 != nullptr);
    const uint64_t gtc64_now = has_gtc64 ? static_cast<uint64_t>(orig_gtc64()) : 0ULL;
    LARGE_INTEGER qpc_now = {};
    const bool has_qpc = (orig_qpc(&qpc_now) != FALSE);

    const uint32_t old_num = g_state.scale_num.load(std::memory_order_relaxed);

    // 1. timeGetTime
    AdvanceClock32Locked(g_state.tgt, tgt_now, old_num);

    // 2. GetTickCount
    AdvanceClock32Locked(g_state.gtc, gtc_now, old_num);

    // 3. GetTickCount64
    if (has_gtc64) {
        AdvanceClock64Locked(g_state.gtc64, gtc64_now, old_num);
    }

    // 4. QueryPerformanceCounter
    if (has_qpc) {
        AdvanceClock64Locked(g_state.qpc, static_cast<uint64_t>(qpc_now.QuadPart), old_num);
    }

    g_state.scale_num.store(new_scale_num, std::memory_order_relaxed);
    g_state.seq.store(s + 2, std::memory_order_release);
}

} // namespace

bool SetFlashTimeScale(HMODULE flash_module, double scale) {
    if (!std::isfinite(scale) || scale < 0.1 - 1e-6 || scale > 15.0 + 1e-6) {
        return false;
    }

    long long rounded = std::llround(scale * static_cast<double>(kScaleDen));
    if (rounded < static_cast<long long>(kScaleMinNum)) rounded = kScaleMinNum;
    if (rounded > static_cast<long long>(kScaleMaxNum)) rounded = kScaleMaxNum;
    const uint32_t new_scale_num = static_cast<uint32_t>(rounded);

    DeferredModuleList deferred_frees;
    ScopedDeferredModuleRelease deferred_release(deferred_frees);
    bool ok = false;
    {
        ScopedSrwLockExclusive lock(g_writer_lock);

        // If user requests 1.0x before hooks were ever installed, keep IAT completely untouched.
        if (!g_hooks_installed && new_scale_num == kScaleOneNum) {
            ok = true;
        } else if (flash_module) {
            if (g_hooks_installed && g_patched_module != flash_module) {
                RestoreLocked(deferred_frees, g_patched_module);
            }

            bool ready = g_hooks_installed && g_patched_module == flash_module;
            if (!ready) {
                ready = InstallIatHooksLocked(flash_module, deferred_frees);
            }

            if (ready) {
                UpdateScaleContinuouslyLocked(new_scale_num);
                ok = true;
            }
        }
    }
    return ok;
}

double GetFlashTimeScale() {
    const uint32_t num = g_state.scale_num.load(std::memory_order_relaxed);
    return static_cast<double>(num) / static_cast<double>(kScaleDen);
}

void RestoreFlashTimeScale() {
    DeferredModuleList deferred_frees;
    ScopedDeferredModuleRelease deferred_release(deferred_frees);
    {
        ScopedSrwLockExclusive lock(g_writer_lock);

        if (g_hooks_installed || !g_patched_slots.empty()) {
            RestoreLocked(deferred_frees, nullptr);
        }
    }
}

} // namespace clean4399
