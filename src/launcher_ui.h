#pragma once
#include "common.h"

namespace clean4399 {

// Runs the main game selector window.
// Returns process exit code.
int RunLauncherWindow(HINSTANCE hInstance, GameCatalog& catalog, AppSettings& settings);

} // namespace clean4399
