#pragma once
#include "common.h"

namespace clean4399 {

// Runs an isolated game window hosting the selected GameEntry.
// If initial_launch_url is non-empty, navigates immediately without repeating WinHTTP resolution.
// Returns process exit code (0 on normal close).
int RunGameWindow(HINSTANCE hInstance,
                  const GameEntry& game,
                  AppSettings& settings,
                  const std::wstring& initial_launch_url = L"");

} // namespace clean4399
