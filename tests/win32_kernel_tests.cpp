// Clean4399Launcher & SafeLaunchGuard - Real Windows Kernel & Core Integration Test Suite
// Compiled as a 32-bit native Win32 console executable and executed on real Windows NTFS/DPAPI/COM/JobObject.

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0600
#endif

#include <windows.h>
#include <objbase.h>
#include <shlobj.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

#include "common.h"
#include "config.h"
#include "credential_store.h"
#include "cross_il_mutex.h"
#include "flash_isolator.h"
#include "time_scale.h"

#include "guard_common.h"
#include "cold_storage.h"

namespace {

int g_passed = 0;
int g_failed = 0;

void LogPass(const char* name, const std::string& detail = "") {
    ++g_passed;
    if (detail.empty()) {
        std::printf("[PASS] %s\n", name);
    } else {
        std::printf("[PASS] %s (%s)\n", name, detail.c_str());
    }
    std::fflush(stdout);
}

void LogFail(const char* name, const std::string& detail) {
    ++g_failed;
    std::printf("[FAIL] %s: %s\n", name, detail.c_str());
    std::fflush(stdout);
}

#define ASSERT_TRUE(cond, name, msg) \
    do { if (!(cond)) { LogFail(name, msg); return; } } while (0)

std::wstring MakeTempTestRoot(const wchar_t* tag) {
    wchar_t tmp[MAX_PATH] = {};
    DWORD n = GetTempPathW(MAX_PATH, tmp);
    std::wstring base(tmp, n);
    std::wstring dir = base + L"Clean4399_CI_" + tag + L"_" +
                       std::to_wstring(GetCurrentProcessId()) + L"_" +
                       std::to_wstring(GetTickCount64());
    CreateDirectoryW(dir.c_str(), nullptr);
    return dir;
}

bool WriteBytesFile(const std::wstring& path, const std::string& data) {
    HANDLE h = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                           FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    DWORD written = 0;
    BOOL ok = WriteFile(h, data.data(), static_cast<DWORD>(data.size()), &written, nullptr);
    CloseHandle(h);
    return ok && written == data.size();
}

bool ReadBytesFile(const std::wstring& path, std::string& out) {
    out.clear();
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    LARGE_INTEGER sz = {};
    if (!GetFileSizeEx(h, &sz) || sz.QuadPart < 0 || sz.QuadPart > 64 * 1024 * 1024) {
        CloseHandle(h);
        return false;
    }
    out.resize(static_cast<size_t>(sz.QuadPart));
    DWORD read = 0;
    BOOL ok = (sz.QuadPart == 0) ? TRUE :
              ReadFile(h, &out[0], static_cast<DWORD>(sz.QuadPart), &read, nullptr);
    CloseHandle(h);
    return ok && read == static_cast<DWORD>(sz.QuadPart);
}

void DeleteTreeBestEffort(const std::wstring& dir) {
    WIN32_FIND_DATAW fd = {};
    HANDLE hFind = FindFirstFileW((dir + L"\\*").c_str(), &fd);
    if (hFind != INVALID_HANDLE_VALUE) {
        do {
            if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0) continue;
            std::wstring child = dir + L"\\" + fd.cFileName;
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) {
                RemoveDirectoryW(child.c_str());
                DeleteFileW(child.c_str());
            } else if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
                DeleteTreeBestEffort(child);
            } else {
                SetFileAttributesW(child.c_str(), FILE_ATTRIBUTE_NORMAL);
                DeleteFileW(child.c_str());
            }
        } while (FindNextFileW(hFind, &fd));
        FindClose(hFind);
    }
    SetFileAttributesW(dir.c_str(), FILE_ATTRIBUTE_NORMAL);
    RemoveDirectoryW(dir.c_str());
}

// Test 1: R2-H01 Real NTFS SaveAccounts / LoadAccounts DPAPI Round-Trip & Overwrite
void TestCredentialStoreDpapiNtfs() {
    const char* kName = "T1_CredentialStore_DPAPI_NTFS_R2H01";
    std::wstring tmp_root = MakeTempTestRoot(L"Vault");
    std::wstring fake_appdata = tmp_root + L"\\AppData";
    CreateDirectoryW(fake_appdata.c_str(), nullptr);

    // Save old APPDATA and point APPDATA to isolated temp dir
    wchar_t old_appdata[32768] = {};
    DWORD old_len = GetEnvironmentVariableW(L"APPDATA", old_appdata, 32768);
    SetEnvironmentVariableW(L"APPDATA", fake_appdata.c_str());

    // 1a. Empty vault should load cleanly as empty list
    std::vector<clean4399::AccountEntry> loaded;
    bool ok = clean4399::LoadAccounts(loaded);
    ASSERT_TRUE(ok && loaded.empty(), kName, "Initial empty LoadAccounts failed");

    // 1b. SaveAccounts (exercises CreateFileW(GENERIC_WRITE | FILE_READ_ATTRIBUTES) + GetFileInformationByHandle + DPAPI)
    std::vector<clean4399::AccountEntry> entries;
    entries.push_back({L"大号4399", L"hero_4399", L"P@ssw0rd!2026#Secret", L"造梦西游3"});
    entries.push_back({L"小号测试", L"alt_user", L"Another$ecret99", L"洛克/赛尔"});
    ok = clean4399::SaveAccounts(entries);
    ASSERT_TRUE(ok, kName, "First SaveAccounts failed on real NTFS (check R2-H01 handle permissions)");

    // 1c. Verify vault.dat exists and does NOT contain plaintext password
    std::wstring vault_path = fake_appdata + L"\\Clean4399Launcher\\vault.dat";
    std::string raw_vault;
    ASSERT_TRUE(ReadBytesFile(vault_path, raw_vault) && !raw_vault.empty(), kName, "vault.dat missing or empty");
    ASSERT_TRUE(raw_vault.find("P@ssw0rd!2026#Secret") == std::string::npos,
                kName, "Plaintext password leaked in vault.dat!");

    // 1d. Round-trip LoadAccounts
    loaded.clear();
    ok = clean4399::LoadAccounts(loaded);
    ASSERT_TRUE(ok && loaded.size() == 2, kName, "LoadAccounts count mismatch");
    ASSERT_TRUE(loaded[0].label == L"大号4399" &&
                loaded[0].username == L"hero_4399" &&
                loaded[0].password == L"P@ssw0rd!2026#Secret" &&
                loaded[1].username == L"alt_user",
                kName, "LoadAccounts round-trip data mismatch");

    // 1e. Second SaveAccounts (exercises atomic replace over existing vault.dat)
    entries.pop_back();
    ok = clean4399::SaveAccounts(entries);
    ASSERT_TRUE(ok, kName, "Second SaveAccounts (overwrite) failed");
    loaded.clear();
    ok = clean4399::LoadAccounts(loaded);
    ASSERT_TRUE(ok && loaded.size() == 1 && loaded[0].username == L"hero_4399",
                kName, "LoadAccounts after overwrite mismatch");

    // 1f. 0-byte corrupted vault.dat must return false (never silently treat as empty)
    ASSERT_TRUE(WriteBytesFile(vault_path, ""), kName, "Failed to write 0-byte vault");
    ok = clean4399::LoadAccounts(loaded);
    ASSERT_TRUE(!ok, kName, "0-byte vault.dat should fail LoadAccounts");

    // 1g. SecureWipeString
    std::wstring secret = L"TopSecretPassword123";
    clean4399::SecureWipeString(secret);
    ASSERT_TRUE(secret.empty(), kName, "SecureWipeString did not clear string");

    if (old_len > 0) {
        SetEnvironmentVariableW(L"APPDATA", old_appdata);
    }
    DeleteTreeBestEffort(tmp_root);
    LogPass(kName, "DPAPI encrypt/decrypt + NTFS atomic replace + 0-byte fail-closed");
}

// Test 2: GameCatalog & AppSettings Round-Trip + T-M03 JSON Node Limit
void TestConfigCatalogAndSettings() {
    const char* kName = "T2_Config_Catalog_Settings_TM03";
    std::wstring tmp_root = MakeTempTestRoot(L"Config");

    // 2a. Load real repo data/data.json
    std::wstring repo_json = clean4399::GetExeDir() + L"\\..\\data\\data.json";
    if (GetFileAttributesW(repo_json.c_str()) == INVALID_FILE_ATTRIBUTES) {
        repo_json = clean4399::GetExeDir() + L"\\data\\data.json";
    }
    clean4399::GameCatalog cat;
    bool ok = clean4399::LoadGameCatalog(repo_json, cat);
    ASSERT_TRUE(ok && !cat.games.empty(), kName, "Failed to load real data/data.json");
    size_t orig_count = cat.games.size();

    // 2b. Save to temp copy, add a new game, reload and verify
    std::wstring temp_json = tmp_root + L"\\data.json";
    clean4399::GameEntry added;
    added.id = cat.max_id + 1;
    added.name = L"内核测试游戏";
    added.url = L"https://www.4399.com/flash/130396.htm";
    added.type = 1;
    added.width = 1024;
    added.height = 640;
    cat.max_id = added.id;
    cat.order.push_back(added.id);
    cat.games[added.id] = added;

    ok = clean4399::SaveGameCatalog(temp_json, cat);
    ASSERT_TRUE(ok, kName, "SaveGameCatalog failed");

    clean4399::GameCatalog reloaded;
    ok = clean4399::LoadGameCatalog(temp_json, reloaded);
    ASSERT_TRUE(ok && reloaded.games.size() == orig_count + 1, kName, "Reloaded catalog count mismatch");
    ASSERT_TRUE(reloaded.games.count(added.id) == 1 &&
                reloaded.games[added.id].name == L"内核测试游戏" &&
                reloaded.games[added.id].width == 1024,
                kName, "Reloaded added game mismatch");

    // 2c. AppSettings round-trip
    std::wstring ini_path = tmp_root + L"\\settings.ini";
    clean4399::AppSettings s;
    s.confirm_exit = false;
    s.esc_to_exit = true;
    s.always_on_top = true;
    s.default_zoom = 125;
    s.custom_title = L"自定义窗口标题";
    s.favorite_speed_tenths = {5, 20, 50};
    ok = clean4399::SaveAppSettings(ini_path, s);
    ASSERT_TRUE(ok, kName, "SaveAppSettings failed");

    clean4399::AppSettings s2;
    ok = clean4399::LoadAppSettings(ini_path, s2);
    ASSERT_TRUE(ok && !s2.confirm_exit && s2.esc_to_exit && s2.always_on_top &&
                s2.default_zoom == 125 && s2.custom_title == L"自定义窗口标题" &&
                s2.favorite_speed_tenths.size() == 3 && s2.favorite_speed_tenths[1] == 20,
                kName, "LoadAppSettings round-trip mismatch");

    // 2d. T-M03: Malicious JSON with >200,000 nodes must be rejected cleanly
    std::wstring evil_json = tmp_root + L"\\evil.json";
    std::string big_arr = "{\"order\":[";
    big_arr.reserve(1024 * 1024);
    for (int i = 0; i < 205000; ++i) {
        if (i > 0) big_arr.push_back(',');
        big_arr.push_back('1');
    }
    big_arr += "],\"games\":{}}";
    ASSERT_TRUE(WriteBytesFile(evil_json, big_arr), kName, "Failed to write evil.json");
    clean4399::GameCatalog evil_cat;
    ok = clean4399::LoadGameCatalog(evil_json, evil_cat);
    ASSERT_TRUE(!ok, kName, "Oversized >200k node JSON should be rejected by T-M03");

    DeleteTreeBestEffort(tmp_root);
    LogPass(kName, "Loaded " + std::to_string(orig_count) + " games + settings round-trip + >200k JSON rejected");
}

// Test 3: Real Flash OCX PE32 Export Verification, Private COM Registration & TimeScale IAT Hook (T-M16 & T-H06)
void TestPrivateFlashAndTimeScale() {
    const char* kName = "T3_FlashIsolator_COM_And_TimeScale_TM16_TH06";
    HRESULT hr = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
    ASSERT_TRUE(SUCCEEDED(hr) || hr == S_FALSE, kName, "CoInitializeEx failed");

    std::wstring ocx = clean4399::FindPrivateFlashOcx();
    ASSERT_TRUE(!ocx.empty(), kName, "FindPrivateFlashOcx did not find real data/flash/Flash32_*.ocx");

    clean4399::FlashStatus st;
    bool ok = clean4399::InitPrivateFlash(st);
    ASSERT_TRUE(ok && st.private_ocx_found && st.private_ocx_active,
                kName, "InitPrivateFlash failed on real Flash32_34_0_0_376.ocx");

    HMODULE flash_mod = nullptr;
    ok = clean4399::AcquirePrivateFlashModule(&flash_mod);
    ASSERT_TRUE(ok && flash_mod != nullptr, kName, "AcquirePrivateFlashModule failed");

    // Exercise real PE IAT time-scale patching on the real Flash OCX
    double initial_scale = clean4399::GetFlashTimeScale();
    ASSERT_TRUE(initial_scale > 0.99 && initial_scale < 1.01, kName, "Initial time scale != 1.0");

    ok = clean4399::SetFlashTimeScale(flash_mod, 2.5);
    ASSERT_TRUE(ok, kName, "SetFlashTimeScale(2.5) failed on real Flash OCX");
    double scaled = clean4399::GetFlashTimeScale();
    ASSERT_TRUE(scaled > 2.49 && scaled < 2.51, kName, "GetFlashTimeScale != 2.5");

    // Verify out-of-range rejected cleanly
    ASSERT_TRUE(!clean4399::SetFlashTimeScale(flash_mod, 99.0), kName, "Out-of-range speed 99.0 should fail");

    clean4399::RestoreFlashTimeScale();
    double restored = clean4399::GetFlashTimeScale();
    ASSERT_TRUE(restored > 0.99 && restored < 1.01, kName, "RestoreFlashTimeScale did not reset to 1.0");

    FreeLibrary(flash_mod);

    // Session IE features symmetric init/shutdown
    ASSERT_TRUE(clean4399::InitSessionIeFeatures(), kName, "InitSessionIeFeatures failed");
    clean4399::ShutdownSessionIeFeatures();

    clean4399::ShutdownPrivateFlash();
    CoUninitialize();
    LogPass(kName, "Real Flash32_34_0_0_376.ocx COM init + IAT 2.5x/1.0x patch/restore + IE features cleanup");
}

// Test 4: SafeLaunchGuard Cold Storage C499PKG2 Round-Trip, Tamper Rejection & Read-Only Replace (T-H07)
void TestColdStoragePackage() {
    const char* kName = "T4_Guard_ColdStorage_C499PKG2_TH07";
    std::wstring tmp_root = MakeTempTestRoot(L"ColdPkg");
    std::wstring src_dir = tmp_root + L"\\src";
    std::wstring src_data = src_dir + L"\\data";
    std::wstring src_icon = src_data + L"\\icon";
    CreateDirectoryW(src_dir.c_str(), nullptr);
    CreateDirectoryW(src_data.c_str(), nullptr);
    CreateDirectoryW(src_icon.c_str(), nullptr);

    // Create minimal valid launcher structure
    std::string dummy_exe(4096, 'M');
    dummy_exe[0] = 'M'; dummy_exe[1] = 'Z';
    ASSERT_TRUE(WriteBytesFile(src_dir + L"\\Clean4399Launcher.exe", dummy_exe), kName, "Write dummy exe failed");
    std::string sample_json = "{\"order\":[1],\"max_id\":1,\"games\":{\"1\":{\"name\":\"Test\",\"url\":\"https://www.4399.com/\"}}}";
    ASSERT_TRUE(WriteBytesFile(src_data + L"\\data.json", sample_json), kName, "Write data.json failed");
    ASSERT_TRUE(WriteBytesFile(src_icon + L"\\4399.ico", "ICO_BYTES_123456"), kName, "Write ico failed");

    ASSERT_TRUE(guard::ValidateColdCatalogJson(src_dir), kName, "ValidateColdCatalogJson rejected valid json");

    guard::ColdDataSnapshot snap1;
    ASSERT_TRUE(guard::ComputeColdDataSnapshot(src_dir, snap1) && snap1.valid, kName, "ComputeColdDataSnapshot failed");

    std::wstring pkg_path = tmp_root + L"\\launcher.pkg";
    ASSERT_TRUE(guard::CreateColdPackageFromDir(src_dir, pkg_path), kName, "CreateColdPackageFromDir failed");
    ASSERT_TRUE(guard::HasColdPackage(tmp_root), kName, "HasColdPackage returned false");

    // Extract and verify
    std::wstring ext_dir = tmp_root + L"\\extracted";
    CreateDirectoryW(ext_dir.c_str(), nullptr);
    std::wstring out_exe;
    ASSERT_TRUE(guard::ExtractColdPackage(pkg_path, ext_dir, out_exe), kName, "ExtractColdPackage failed");
    std::string extracted_json;
    ASSERT_TRUE(ReadBytesFile(ext_dir + L"\\data\\data.json", extracted_json) && extracted_json == sample_json,
                kName, "Extracted data.json mismatch");

    // Test read-only launcher.pkg atomic replacement
    ASSERT_TRUE(SetFileAttributesW(pkg_path.c_str(), FILE_ATTRIBUTE_READONLY), kName, "Set readonly failed");
    ASSERT_TRUE(guard::CreateColdPackageFromDir(src_dir, pkg_path), kName, "Read-only launcher.pkg overwrite failed");

    // Test 1-byte tamper rejection
    std::string pkg_bytes;
    ASSERT_TRUE(ReadBytesFile(pkg_path, pkg_bytes) && pkg_bytes.size() > 64, kName, "Read pkg failed");
    pkg_bytes[pkg_bytes.size() - 5] ^= 0xFF;
    std::wstring tampered_pkg = tmp_root + L"\\tampered.pkg";
    ASSERT_TRUE(WriteBytesFile(tampered_pkg, pkg_bytes), kName, "Write tampered pkg failed");

    std::wstring ext_dir2 = tmp_root + L"\\extracted_tampered";
    CreateDirectoryW(ext_dir2.c_str(), nullptr);
    std::wstring out_exe2;
    ASSERT_TRUE(!guard::ExtractColdPackage(tampered_pkg, ext_dir2, out_exe2),
                kName, "Tampered C499PKG2 package MUST be rejected!");

    DeleteTreeBestEffort(tmp_root);
    LogPass(kName, "C499PKG2 pack/extract + readonly replace + 1-byte tamper rejected");
}

// Test 5: SafeLaunchGuard Session Cleaner & Real NTFS Junction Safety (T-H08)
void TestSessionCleanerNtfsJunction() {
    const char* kName = "T5_Guard_SessionCleaner_JunctionSafety_TH08";
    guard::SessionContext ctx;
    ASSERT_TRUE(guard::PrepareSessionTempDir(ctx), kName, "PrepareSessionTempDir failed");
    ASSERT_TRUE(!ctx.session_temp_dir.empty(), kName, "session_temp_dir empty");

    // Create a normal file inside session_temp_dir
    std::wstring normal_file = ctx.session_temp_dir + L"\\scratch.txt";
    ASSERT_TRUE(WriteBytesFile(normal_file, "temporary session data"), kName, "Write scratch.txt failed");

    // Create an external canary directory outside session_temp_dir
    std::wstring canary_dir = MakeTempTestRoot(L"CanaryOutside");
    std::wstring canary_file = canary_dir + L"\\canary_must_survive.txt";
    ASSERT_TRUE(WriteBytesFile(canary_file, "DO_NOT_DELETE_ME"), kName, "Write canary file failed");

    // Create a REAL NTFS junction inside session_temp_dir pointing to canary_dir
    std::wstring junction_path = ctx.session_temp_dir + L"\\evil_junction";
    std::wstring cmd = L"cmd.exe /c mklink /J \"" + junction_path + L"\" \"" + canary_dir + L"\" >nul 2>&1";
    STARTUPINFOW si = {};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi = {};
    std::vector<wchar_t> cmd_buf(cmd.begin(), cmd.end());
    cmd_buf.push_back(L'\0');
    BOOL mk_ok = CreateProcessW(nullptr, cmd_buf.data(), nullptr, nullptr, FALSE,
                                CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi);
    ASSERT_TRUE(mk_ok, kName, "Failed to spawn mklink /J");
    WaitForSingleObject(pi.hProcess, 10000);
    DWORD mk_exit = 1;
    GetExitCodeProcess(pi.hProcess, &mk_exit);
    CloseHandle(pi.hProcess);
    CloseHandle(pi.hThread);
    ASSERT_TRUE(mk_exit == 0, kName, "mklink /J failed to create NTFS junction");

    // Run real CleanupSessionAfterExit (skip WinINet cache for speed)
    guard::CleanupSessionAfterExit(ctx, false, false);

    // Verify session_temp_dir is gone AND canary_file outside junction survived!
    DWORD sess_attr = GetFileAttributesW(ctx.session_temp_dir.c_str());
    ASSERT_TRUE(sess_attr == INVALID_FILE_ATTRIBUTES, kName, "session_temp_dir was not deleted");

    std::string canary_read;
    ASSERT_TRUE(ReadBytesFile(canary_file, canary_read) && canary_read == "DO_NOT_DELETE_ME",
                kName, "CRITICAL: NTFS junction traversal deleted external canary file!");

    DeleteTreeBestEffort(canary_dir);
    LogPass(kName, "Session dir shredded + real NTFS junction did NOT delete external canary");
}

// Test 6: SafeLaunchGuard Job Object Sandbox Real Child Execution
void TestJobObjectSandbox() {
    const char* kName = "T6_Guard_JobObject_Sandbox";
    guard::SessionContext ctx;
    ASSERT_TRUE(guard::PrepareSessionTempDir(ctx), kName, "PrepareSessionTempDir failed");

    wchar_t sys_dir[MAX_PATH] = {};
    GetSystemDirectoryW(sys_dir, MAX_PATH);
    ctx.target_exe_path = std::wstring(sys_dir) + L"\\cmd.exe";
    ctx.target_work_dir = ctx.session_temp_dir;

    std::wstring err;
    bool ok = guard::RunInJobSandbox(ctx, L"/c exit 0", err);
    ASSERT_TRUE(ok && ctx.launched_target && ctx.exit_code == 0,
                kName, "RunInJobSandbox failed for cmd.exe /c exit 0");

    guard::CleanupSessionAfterExit(ctx, false, false);
    LogPass(kName, "Real Windows Job Object ran child process and exited cleanly with code 0");
}

// Test 7: Cross-IL Mutex with SDDL DACL (T-H01)
void TestCrossIlMutex() {
    const char* kName = "T7_CrossIL_Mutex_SDDL_TH01";
    std::wstring mutex_name = L"Local\\Clean4399_CI_Mutex_" + std::to_wstring(GetCurrentProcessId());
    Clean4399::ScopedKernelHandle h1(Clean4399::CreateOrOpenCrossIlMutex(mutex_name));
    ASSERT_TRUE(h1.Get() != nullptr, kName, "CreateOrOpenCrossIlMutex #1 failed");

    DWORD wait1 = WaitForSingleObject(h1.Get(), 1000);
    ASSERT_TRUE(wait1 == WAIT_OBJECT_0, kName, "Failed to lock mutex #1");

    Clean4399::ScopedKernelHandle h2(Clean4399::CreateOrOpenCrossIlMutex(mutex_name));
    ASSERT_TRUE(h2.Get() != nullptr, kName, "CreateOrOpenCrossIlMutex #2 (open existing) failed");

    ReleaseMutex(h1.Get());
    LogPass(kName, "SDDL DACL cross-IL mutex created, locked, re-opened, and released");
}

} // namespace

int wmain() {
    SetConsoleOutputCP(CP_UTF8);
    std::printf("=== Clean4399Launcher v3.3.50 Real Windows Kernel Integration Suite ===\n");
    std::fflush(stdout);

    TestCredentialStoreDpapiNtfs();
    TestConfigCatalogAndSettings();
    TestPrivateFlashAndTimeScale();
    TestColdStoragePackage();
    TestSessionCleanerNtfsJunction();
    TestJobObjectSandbox();
    TestCrossIlMutex();

    std::printf("\n=== SUMMARY: %d passed, %d failed ===\n", g_passed, g_failed);
    std::fflush(stdout);
    return (g_failed == 0) ? 0 : 1;
}
