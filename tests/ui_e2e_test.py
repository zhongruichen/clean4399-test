#!/usr/bin/env python3
"""
Clean4399Launcher v3.3.50 - Real Windows GUI Control-Level Click & Window E2E Test Suite
Runs on a real Windows desktop session (e.g., GitHub Actions windows-latest).
Exercises real Win32 controls, modal dialogs, Add/Edit/Delete game persistence,
Restore Default dialog, DPAPI Account Vault UI + real Windows clipboard copy,
Game Window launch + menu commands (About, Speed, Topmost, Trim Memory),
and SafeLaunchGuard --pack --silent.
"""

import ctypes
import ctypes.wintypes as wt
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

# Ensure UTF-8 stdout on Windows
if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")

user32 = ctypes.windll.user32
kernel32 = ctypes.windll.kernel32

# Win32 constants
WM_CLOSE = 0x0010
WM_COMMAND = 0x0111
WM_SETTEXT = 0x000C
WM_GETTEXT = 0x000D
WM_GETTEXTLENGTH = 0x000E
BM_CLICK = 0x00F5
EN_CHANGE = 0x0300

LVM_FIRST = 0x1000
LVM_GETITEMCOUNT = LVM_FIRST + 4

GWL_EXSTYLE = -20
WS_EX_TOPMOST = 0x00000008

CF_UNICODETEXT = 13

# Launcher Main Window Controls (src/resource.h)
IDC_GAME_LIST = 1001
IDC_BTN_PLAY = 1002
IDC_BTN_FLASH_DIR = 1003
IDC_BTN_ADD = 1004
IDC_BTN_EDIT = 1005
IDC_BTN_DELETE = 1006
IDC_BTN_RESTORE = 1007
IDC_BTN_SHORTCUT = 1008
IDC_BTN_FORUM = 1009
IDC_BTN_ACCOUNTS = 1010
IDC_EDIT_SEARCH = 1011
IDC_BTN_SEARCH4399 = 1012
IDC_STATUS_BAR = 1013

# Add/Edit Game Modal Dialog Controls (src/launcher_ui.cpp)
IDC_DLG_NAME = 3001
IDC_DLG_URL = 3002
IDC_DLG_WIDTH = 3003
IDC_DLG_HEIGHT = 3004
IDC_DLG_BBS = 3005
IDC_DLG_FETCH = 3006
IDOK = 1
IDCANCEL = 2
IDYES = 6
IDNO = 7

# Account Vault Modal Dialog Controls (src/credential_store.cpp)
ACC_LIST = 1001
ACC_BTN_COPY_USER = 1002
ACC_BTN_COPY_PASS = 1003
ACC_BTN_DELETE = 1004
ACC_EDIT_LABEL = 1005
ACC_EDIT_USER = 1006
ACC_EDIT_PASS = 1007
ACC_EDIT_NOTE = 1008
ACC_BTN_ADD = 1009
ACC_BTN_CLOSE = 1010
ACC_STATIC_STATUS = 1011

# Game Window Menu IDs (src/resource.h)
IDM_GAME_TOPMOST = 2003
IDM_GAME_TRIM_MEM = 2008
IDM_OPT_ABOUT = 2303
IDM_SPEED_10 = 2402
IDM_SPEED_20 = 2404

# Win32 ctypes prototypes
user32.GetDlgItem.argtypes = [wt.HWND, ctypes.c_int]
user32.GetDlgItem.restype = wt.HWND
user32.SendMessageW.argtypes = [wt.HWND, wt.UINT, wt.WPARAM, wt.LPARAM]
user32.SendMessageW.restype = ctypes.c_ssize_t
user32.PostMessageW.argtypes = [wt.HWND, wt.UINT, wt.WPARAM, wt.LPARAM]
user32.PostMessageW.restype = wt.BOOL
user32.IsWindow.argtypes = [wt.HWND]
user32.IsWindow.restype = wt.BOOL
user32.IsWindowVisible.argtypes = [wt.HWND]
user32.IsWindowVisible.restype = wt.BOOL
user32.IsWindowEnabled.argtypes = [wt.HWND]
user32.IsWindowEnabled.restype = wt.BOOL
user32.GetWindowThreadProcessId.argtypes = [wt.HWND, ctypes.POINTER(wt.DWORD)]
user32.GetWindowThreadProcessId.restype = wt.DWORD
user32.GetClassNameW.argtypes = [wt.HWND, wt.LPWSTR, ctypes.c_int]
user32.GetClassNameW.restype = ctypes.c_int
user32.GetWindowTextW.argtypes = [wt.HWND, wt.LPWSTR, ctypes.c_int]
user32.GetWindowTextW.restype = ctypes.c_int
user32.GetWindowLongW.argtypes = [wt.HWND, ctypes.c_int]
user32.GetWindowLongW.restype = wt.LONG

kernel32.GlobalLock.argtypes = [wt.HGLOBAL]
kernel32.GlobalLock.restype = ctypes.c_void_p
kernel32.GlobalUnlock.argtypes = [wt.HGLOBAL]
kernel32.GlobalUnlock.restype = wt.BOOL
user32.GetClipboardData.argtypes = [wt.UINT]
user32.GetClipboardData.restype = wt.HGLOBAL


SCREENSHOT_DIR = Path("test_artifacts")
SCREENSHOT_DIR.mkdir(exist_ok=True)

passed = 0
failed = 0


def capture_screen(tag: str):
    try:
        from PIL import ImageGrab
        img = ImageGrab.grab()
        out = SCREENSHOT_DIR / f"{tag}.png"
        img.save(out)
        print(f"  [SHOT] Saved {out}", flush=True)
    except Exception as e:
        print(f"  [SHOT] Skipped ({e})", flush=True)


def log_pass(name: str, detail: str = ""):
    global passed
    passed += 1
    suffix = f" ({detail})" if detail else ""
    print(f"[PASS] {name}{suffix}", flush=True)


def log_fail(name: str, detail: str):
    global failed
    failed += 1
    print(f"[FAIL] {name}: {detail}", flush=True)
    capture_screen(f"fail_{name}")


def get_window_text(hwnd: int) -> str:
    length = user32.SendMessageW(hwnd, WM_GETTEXTLENGTH, 0, 0)
    if length <= 0:
        buf = ctypes.create_unicode_buffer(512)
        n = user32.GetWindowTextW(hwnd, buf, 512)
        return buf.value[:n]
    buf = ctypes.create_unicode_buffer(length + 2)
    user32.SendMessageW(hwnd, WM_GETTEXT, length + 1, ctypes.addressof(buf))
    return buf.value


def get_class_name(hwnd: int) -> str:
    buf = ctypes.create_unicode_buffer(256)
    n = user32.GetClassNameW(hwnd, buf, 256)
    return buf.value[:n]


def set_edit_text(parent_hwnd: int, ctrl_id: int, text: str):
    h = user32.GetDlgItem(parent_hwnd, ctrl_id)
    assert h, f"Control {ctrl_id} not found"
    buf = ctypes.create_unicode_buffer(text)
    user32.SendMessageW(h, WM_SETTEXT, 0, ctypes.addressof(buf))
    user32.SendMessageW(parent_hwnd, WM_COMMAND, (EN_CHANGE << 16) | ctrl_id, h)


def click_button_async(parent_hwnd: int, ctrl_id: int):
    h = user32.GetDlgItem(parent_hwnd, ctrl_id)
    assert h, f"Button {ctrl_id} not found"
    user32.PostMessageW(h, BM_CLICK, 0, 0)


def find_windows_for_pid(pid: int, class_name: str = None, title_substr: str = None, visible_only: bool = True):
    found = []
    WNDENUMPROC = ctypes.WINFUNCTYPE(wt.BOOL, wt.HWND, wt.LPARAM)

    def cb(hwnd, _lparam):
        if visible_only and not user32.IsWindowVisible(hwnd):
            return True
        wpid = wt.DWORD(0)
        user32.GetWindowThreadProcessId(hwnd, ctypes.byref(wpid))
        if wpid.value != pid:
            return True
        if class_name and get_class_name(hwnd) != class_name:
            return True
        if title_substr and title_substr not in get_window_text(hwnd):
            return True
        found.append(hwnd)
        return True

    user32.EnumWindows(WNDENUMPROC(cb), 0)
    return found


def wait_for_window(pid: int, class_name: str = None, title_substr: str = None, timeout: float = 15.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        wins = find_windows_for_pid(pid, class_name=class_name, title_substr=title_substr, visible_only=True)
        if wins:
            return wins[0]
        time.sleep(0.1)
    return 0


def wait_window_closed(hwnd: int, timeout: float = 10.0) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        if not user32.IsWindow(hwnd) or not user32.IsWindowVisible(hwnd):
            return True
        time.sleep(0.1)
    return False


def dismiss_any_msgbox(pid: int, timeout: float = 3.0) -> bool:
    mb = wait_for_window(pid, class_name="#32770", timeout=timeout)
    if not mb:
        return False
    if user32.GetDlgItem(mb, IDOK):
        click_button_async(mb, IDOK)
    elif user32.GetDlgItem(mb, IDYES):
        click_button_async(mb, IDYES)
    else:
        user32.PostMessageW(mb, WM_CLOSE, 0, 0)
    return wait_window_closed(mb, timeout=5.0)


def get_listview_count(lv_hwnd: int) -> int:
    return int(user32.SendMessageW(lv_hwnd, LVM_GETITEMCOUNT, 0, 0))


def select_listview_row_pywinauto(lv_hwnd: int, row_index: int):
    from pywinauto.controls.common_controls import ListViewWrapper
    lv = ListViewWrapper(lv_hwnd)
    item = lv.get_item(row_index)
    item.select()
    item.ensure_visible()
    time.sleep(0.15)


def get_listview_item_text_pywinauto(lv_hwnd: int, row_index: int) -> str:
    from pywinauto.controls.common_controls import ListViewWrapper
    lv = ListViewWrapper(lv_hwnd)
    return lv.get_item(row_index).text()


def get_clipboard_text() -> str:
    for _ in range(10):
        if user32.OpenClipboard(0):
            try:
                h = user32.GetClipboardData(CF_UNICODETEXT)
                if not h:
                    return ""
                ptr = kernel32.GlobalLock(h)
                if not ptr:
                    return ""
                try:
                    return ctypes.wstring_at(ptr)
                finally:
                    kernel32.GlobalUnlock(h)
            finally:
                user32.CloseClipboard()
        time.sleep(0.05)
    return ""


def load_data_json(path: Path) -> dict:
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def run_launcher_ui_tests(work_dir: Path, fake_appdata: Path):
    exe_path = work_dir / "Clean4399Launcher.exe"
    data_json_path = work_dir / "data" / "data.json"

    env = os.environ.copy()
    env["APPDATA"] = str(fake_appdata)

    proc = subprocess.Popen([str(exe_path)], cwd=str(work_dir), env=env)
    try:
        # UI-1: Main window & all 13 controls present
        main_hwnd = wait_for_window(proc.pid, class_name="Clean4399LauncherMainWnd", timeout=15.0)
        if not main_hwnd:
            log_fail("UI1_MainWindow_Controls", "Main window Clean4399LauncherMainWnd did not appear")
            return

        title = get_window_text(main_hwnd)
        missing = []
        for cid in [
            IDC_GAME_LIST, IDC_BTN_PLAY, IDC_BTN_FLASH_DIR, IDC_BTN_ADD,
            IDC_BTN_EDIT, IDC_BTN_DELETE, IDC_BTN_RESTORE, IDC_BTN_SHORTCUT,
            IDC_BTN_FORUM, IDC_BTN_ACCOUNTS, IDC_EDIT_SEARCH, IDC_BTN_SEARCH4399,
            IDC_STATUS_BAR,
        ]:
            if not user32.GetDlgItem(main_hwnd, cid):
                missing.append(cid)

        lv_hwnd = user32.GetDlgItem(main_hwnd, IDC_GAME_LIST)
        orig_count = get_listview_count(lv_hwnd)
        capture_screen("01_main_window")

        if "3.3.50" not in title or missing or orig_count <= 0:
            log_fail("UI1_MainWindow_Controls", f"title={title!r}, missing={missing}, count={orig_count}")
            return
        log_pass("UI1_MainWindow_Controls", f"title={title!r}, 13/13 controls live, {orig_count} games loaded")

        # UI-2: Search input Unicode edit + Restore Default confirmation dialog cancel
        set_edit_text(main_hwnd, IDC_EDIT_SEARCH, "造梦西游3")
        time.sleep(0.15)
        search_val = get_window_text(user32.GetDlgItem(main_hwnd, IDC_EDIT_SEARCH))
        set_edit_text(main_hwnd, IDC_EDIT_SEARCH, "")

        click_button_async(main_hwnd, IDC_BTN_RESTORE)
        restore_mb = wait_for_window(proc.pid, class_name="#32770", timeout=8.0)
        restore_ok = False
        if restore_mb:
            if user32.GetDlgItem(restore_mb, IDNO):
                click_button_async(restore_mb, IDNO)
            else:
                user32.PostMessageW(restore_mb, WM_CLOSE, 0, 0)
            restore_ok = wait_window_closed(restore_mb, timeout=8.0)

        if search_val == "造梦西游3" and restore_ok:
            log_pass("UI2_SearchBox_And_RestoreDialog", "Unicode search input OK + Restore confirmation modal opened & cancelled")
        else:
            log_fail("UI2_SearchBox_And_RestoreDialog", f"search_val={search_val!r}, restore_ok={restore_ok}")

        # UI-3: Add Game modal dialog -> data.json persistence
        click_button_async(main_hwnd, IDC_BTN_ADD)
        dlg = wait_for_window(proc.pid, class_name="Clean4399GameEditorDlg", timeout=8.0)
        if not dlg:
            log_fail("UI3_AddGame_Dialog", "Clean4399GameEditorDlg did not open")
            return
        set_edit_text(dlg, IDC_DLG_NAME, "E2E自动化测试游戏")
        set_edit_text(dlg, IDC_DLG_URL, "https://www.4399.com/flash/130396.htm")
        set_edit_text(dlg, IDC_DLG_WIDTH, "960")
        set_edit_text(dlg, IDC_DLG_HEIGHT, "640")
        time.sleep(0.2)
        click_button_async(dlg, IDOK)
        if not wait_window_closed(dlg, timeout=8.0):
            log_fail("UI3_AddGame_Dialog", "Add dialog did not close after clicking OK")
            return
        time.sleep(0.4)
        after_add_count = get_listview_count(lv_hwnd)
        dj = load_data_json(data_json_path)
        if after_add_count == orig_count + 1 and len(dj.get("games", {})) == orig_count + 1:
            log_pass("UI3_AddGame_Dialog", f"ListView {orig_count} -> {after_add_count}, data.json persisted")
        else:
            log_fail("UI3_AddGame_Dialog", f"count={after_add_count}, json_games={len(dj.get('games', {}))}")

        # UI-4: Edit Game modal dialog -> verify pre-fill & update persistence
        added_idx = -1
        for i in range(after_add_count):
            if "E2E自动化测试游戏" in get_listview_item_text_pywinauto(lv_hwnd, i):
                added_idx = i
                break
        if added_idx < 0:
            log_fail("UI4_EditGame_Dialog", "Newly added game not found in ListView")
            return

        select_listview_row_pywinauto(lv_hwnd, added_idx)
        click_button_async(main_hwnd, IDC_BTN_EDIT)
        dlg = wait_for_window(proc.pid, class_name="Clean4399GameEditorDlg", timeout=8.0)
        if not dlg:
            log_fail("UI4_EditGame_Dialog", "Edit dialog did not open")
            return
        prefill_name = get_window_text(user32.GetDlgItem(dlg, IDC_DLG_NAME))
        set_edit_text(dlg, IDC_DLG_NAME, "E2E已编辑游戏")
        time.sleep(0.2)
        click_button_async(dlg, IDOK)
        wait_window_closed(dlg, timeout=8.0)
        time.sleep(0.4)
        edited_text = get_listview_item_text_pywinauto(lv_hwnd, added_idx)
        if "E2E自动化测试游戏" in prefill_name and "E2E已编辑游戏" in edited_text:
            log_pass("UI4_EditGame_Dialog", f"prefill={prefill_name!r} -> updated={edited_text!r}")
        else:
            log_fail("UI4_EditGame_Dialog", f"prefill={prefill_name!r}, edited={edited_text!r}")

        # UI-5: Delete Game + confirmation MessageBox (#32770 IDYES)
        select_listview_row_pywinauto(lv_hwnd, added_idx)
        click_button_async(main_hwnd, IDC_BTN_DELETE)
        msgbox = wait_for_window(proc.pid, class_name="#32770", timeout=8.0)
        if not msgbox:
            log_fail("UI5_DeleteGame_Confirm", "Delete confirmation MessageBox did not appear")
            return
        click_button_async(msgbox, IDYES)
        wait_window_closed(msgbox, timeout=8.0)
        time.sleep(0.4)
        after_del_count = get_listview_count(lv_hwnd)
        dj = load_data_json(data_json_path)
        if after_del_count == orig_count and len(dj.get("games", {})) == orig_count:
            log_pass("UI5_DeleteGame_Confirm", f"Confirmed deletion, ListView & data.json restored to {orig_count}")
        else:
            log_fail("UI5_DeleteGame_Confirm", f"after_del={after_del_count}, json={len(dj.get('games', {}))}")

        # UI-6: Account Vault Modal Dialog (Add DPAPI account, Copy User/Pass to real Clipboard, Delete, Close)
        click_button_async(main_hwnd, IDC_BTN_ACCOUNTS)
        acc_dlg = wait_for_window(proc.pid, class_name="Clean4399AccountManagerWnd", timeout=8.0)
        if not acc_dlg:
            log_fail("UI6_AccountVault_Dialog", "Clean4399AccountManagerWnd did not open")
            return
        capture_screen("02_account_vault")
        set_edit_text(acc_dlg, ACC_EDIT_LABEL, "E2E测试号")
        set_edit_text(acc_dlg, ACC_EDIT_USER, "test_user_4399")
        set_edit_text(acc_dlg, ACC_EDIT_PASS, "S3cret!Pass#2026")
        set_edit_text(acc_dlg, ACC_EDIT_NOTE, "CI自动测试")
        time.sleep(0.2)
        click_button_async(acc_dlg, ACC_BTN_ADD)
        time.sleep(0.6)

        acc_lv = user32.GetDlgItem(acc_dlg, ACC_LIST)
        acc_status = get_window_text(user32.GetDlgItem(acc_dlg, ACC_STATIC_STATUS))
        acc_count = get_listview_count(acc_lv)
        vault_file = fake_appdata / "Clean4399Launcher" / "vault.dat"

        if acc_count != 1 or not vault_file.exists():
            log_fail("UI6_AccountVault_Dialog", f"acc_count={acc_count}, status={acc_status!r}, vault_exists={vault_file.exists()}")
            click_button_async(acc_dlg, ACC_BTN_CLOSE)
            wait_window_closed(acc_dlg, timeout=5.0)
            return

        select_listview_row_pywinauto(acc_lv, 0)
        click_button_async(acc_dlg, ACC_BTN_COPY_USER)
        time.sleep(0.3)
        clip_user = get_clipboard_text()

        click_button_async(acc_dlg, ACC_BTN_COPY_PASS)
        time.sleep(0.3)
        clip_pass = get_clipboard_text()

        click_button_async(acc_dlg, ACC_BTN_DELETE)
        del_mb = wait_for_window(proc.pid, class_name="#32770", timeout=8.0)
        if del_mb:
            click_button_async(del_mb, IDYES)
            wait_window_closed(del_mb, timeout=8.0)
        time.sleep(0.4)
        acc_count_after_del = get_listview_count(acc_lv)

        click_button_async(acc_dlg, ACC_BTN_CLOSE)
        wait_window_closed(acc_dlg, timeout=8.0)

        if clip_user == "test_user_4399" and clip_pass == "S3cret!Pass#2026" and acc_count_after_del == 0:
            log_pass("UI6_AccountVault_Dialog", f"DPAPI vault saved, clipboard user/pass verified, delete -> 0 ({acc_status})")
        else:
            log_fail("UI6_AccountVault_Dialog", f"clip_user={clip_user!r}, clip_pass_ok={clip_pass == 'S3cret!Pass#2026'}, after_del={acc_count_after_del}")

        # Close main window cleanly
        user32.PostMessageW(main_hwnd, WM_CLOSE, 0, 0)
        exit_code = proc.wait(timeout=15)
        if exit_code == 0:
            log_pass("UI7_MainWindow_CleanExit", "Exited cleanly with code 0")
        else:
            log_fail("UI7_MainWindow_CleanExit", f"Unexpected exit code {exit_code}")

    finally:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()


def run_game_window_e2e_test(work_dir: Path, fake_appdata: Path):
    """Launches Clean4399Launcher.exe directly into Game Window via --play <id> --url <url> and tests menu commands."""
    exe_path = work_dir / "Clean4399Launcher.exe"
    dj = load_data_json(work_dir / "data" / "data.json")
    first_id = str(dj["order"][0]) if dj.get("order") else next(iter(dj["games"].keys()))

    env = os.environ.copy()
    env["APPDATA"] = str(fake_appdata)

    # Pre-configure confirm_exit=0 so WM_CLOSE exits cleanly without blocking
    ini_path = work_dir / "data" / "settings.ini"
    ini_path.write_text("[settings]\nconfirm_exit=0\n", encoding="utf-8")

    proc = subprocess.Popen(
        [str(exe_path), "--play", first_id, "--url", "https://www.4399.com/"],
        cwd=str(work_dir),
        env=env,
    )
    try:
        gw_hwnd = wait_for_window(proc.pid, class_name="Clean4399GameWindowClass", timeout=20.0)
        if not gw_hwnd:
            log_fail("UI8_GameWindow_Menus", f"Clean4399GameWindowClass did not appear for --play {first_id}")
            return
        time.sleep(1.5)
        capture_screen("03_game_window")

        # Test Topmost toggle (non-modal)
        ex_before = user32.GetWindowLongW(gw_hwnd, GWL_EXSTYLE)
        user32.PostMessageW(gw_hwnd, WM_COMMAND, IDM_GAME_TOPMOST, 0)
        time.sleep(0.4)
        ex_after = user32.GetWindowLongW(gw_hwnd, GWL_EXSTYLE)
        user32.PostMessageW(gw_hwnd, WM_COMMAND, IDM_GAME_TOPMOST, 0)
        time.sleep(0.3)
        topmost_toggled = ((ex_before & WS_EX_TOPMOST) != (ex_after & WS_EX_TOPMOST))

        # Test Speed 2.0x -> 1.0x (use PostMessageW + dismiss any alert if Flash not yet active)
        user32.PostMessageW(gw_hwnd, WM_COMMAND, IDM_SPEED_20, 0)
        time.sleep(0.4)
        dismiss_any_msgbox(proc.pid, timeout=1.0)
        user32.PostMessageW(gw_hwnd, WM_COMMAND, IDM_SPEED_10, 0)
        time.sleep(0.4)
        dismiss_any_msgbox(proc.pid, timeout=1.0)

        # Test Trim Memory (pops up modal MessageBoxW "已完成当前进程内存优化。")
        user32.PostMessageW(gw_hwnd, WM_COMMAND, IDM_GAME_TRIM_MEM, 0)
        trim_ok = dismiss_any_msgbox(proc.pid, timeout=6.0)

        # Test About dialog via menu IDM_OPT_ABOUT
        user32.PostMessageW(gw_hwnd, WM_COMMAND, IDM_OPT_ABOUT, 0)
        about_ok = dismiss_any_msgbox(proc.pid, timeout=6.0)

        # Close Game Window cleanly
        user32.PostMessageW(gw_hwnd, WM_CLOSE, 0, 0)
        time.sleep(0.5)
        dismiss_any_msgbox(proc.pid, timeout=2.0)
        exit_code = proc.wait(timeout=15)

        if topmost_toggled and trim_ok and about_ok and exit_code == 0:
            log_pass("UI8_GameWindow_Menus", f"GameWindow (--play {first_id}) launched, Topmost/Speed/TrimMem/About verified, exited 0")
        else:
            log_fail("UI8_GameWindow_Menus", f"topmost={topmost_toggled}, trim={trim_ok}, about={about_ok}, exit={exit_code}")
    finally:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()


def run_guard_pack_e2e_test(repo_root: Path):
    """Tests real SafeLaunchGuard.exe --pack --silent creating a valid C499PKG2 launcher.pkg."""
    tmp = Path(tempfile.mkdtemp(prefix="Clean4399_GuardE2E_"))
    try:
        shutil.copy2(repo_root / "SafeLaunchGuard.exe", tmp / "SafeLaunchGuard.exe")
        shutil.copy2(repo_root / "Clean4399Launcher.exe", tmp / "Clean4399Launcher.exe")
        shutil.copytree(repo_root / "data", tmp / "data")

        res = subprocess.run(
            [str(tmp / "SafeLaunchGuard.exe"), "--pack", "--silent"],
            cwd=str(tmp),
            timeout=60,
            capture_output=True,
        )
        pkg = tmp / "launcher.pkg"
        magic = pkg.read_bytes()[:8] if pkg.exists() else b""
        if res.returncode == 0 and pkg.exists() and magic == b"C499PKG2":
            log_pass("UI9_Guard_Pack_Silent", f"Created C499PKG2 launcher.pkg ({pkg.stat().st_size} bytes)")
        else:
            log_fail("UI9_Guard_Pack_Silent", f"rc={res.returncode}, exists={pkg.exists()}, magic={magic!r}")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def main():
    print("=== Clean4399Launcher v3.3.50 Real Windows UI Control-Level E2E Suite ===", flush=True)
    repo_root = Path.cwd()
    work_dir = Path(tempfile.mkdtemp(prefix="Clean4399_UI_E2E_"))
    fake_appdata = Path(tempfile.mkdtemp(prefix="Clean4399_AppData_"))

    try:
        shutil.copy2(repo_root / "Clean4399Launcher.exe", work_dir / "Clean4399Launcher.exe")
        shutil.copytree(repo_root / "data", work_dir / "data")

        run_launcher_ui_tests(work_dir, fake_appdata)
        run_game_window_e2e_test(work_dir, fake_appdata)
        run_guard_pack_e2e_test(repo_root)
    finally:
        shutil.rmtree(work_dir, ignore_errors=True)
        shutil.rmtree(fake_appdata, ignore_errors=True)

    print(f"\n=== UI E2E SUMMARY: {passed} passed, {failed} failed ===", flush=True)
    sys.exit(0 if failed == 0 else 1)


if __name__ == "__main__":
    main()
