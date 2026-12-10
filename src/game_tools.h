#pragma once
#include "common.h"

namespace clean4399 {

// Captures client area of target_hwnd and saves a 24-bit BMP to Desktop.
bool CaptureWindowToDesktopBmp(HWND target_hwnd, const std::wstring& game_name, std::wstring& out_saved_path);

// Mutes/unmutes audio for the current process safely (no global OS volume mutation).
// Returns true if the toggle operation succeeded, false otherwise; query the current
// mute state via IsProcessMuted().
bool ToggleProcessMute();
bool IsProcessMuted();

// Safely trims current process working set memory.
bool TrimProcessMemory();

// Clears only temporary internet files for 4399 session without wiping passwords/history.
bool ClearSessionCacheSafe(HWND parent_hwnd);

// Creates a Desktop .lnk shortcut pointing to SafeLaunchGuard (when launched under Guard)
// or Clean4399Launcher.exe with --play <game.id>, persisting temporary icons when needed.
bool CreateDesktopShortcut(const GameEntry& game, std::wstring& out_lnk_path);

// Opens an external http/https URL in the user's default browser. When running inside a
// Windows Job Object, prioritizes CREATE_BREAKAWAY_FROM_JOB with restored TEMP/TMP over
// ShellExecuteExW to avoid silent UILIMIT_DESKTOP failures.
// On failure, writes a detailed user-facing message (including error codes and target URL)
// to *out_error when non-null; displays a MessageBoxW internally only when owner != nullptr.
bool OpenExternalUrl(HWND owner, const std::wstring& url, std::wstring* out_error = nullptr);

// Constructs a double-null-terminated Unicode environment block restoring TEMP/TMP
// to CLEAN4399_ORIG_TEMP / CLEAN4399_ORIG_TMP (when set) and stripping any internal
// CLEAN4399_* vars. Returns an empty vector only if no TEMP restoration or stripping is needed.
std::vector<wchar_t> BuildRestoredTempEnvironmentBlock();

// Resolves a safe working directory for externally launched browser processes so they
// do not hold handles to the sandbox session directory or inherit a transient TEMP path.
std::wstring ResolveSafeExternalWorkingDirectory(const std::wstring& browser_exe_path);

// Validates that an external browser executable path is not a blocked system
// interpreter/script host (including 8.3 short-name and ADS bypass variants).
bool IsAllowedBrowserExecutablePath(const std::wstring& exe_path);

} // namespace clean4399
