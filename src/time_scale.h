#pragma once

#include "common.h"

namespace clean4399 {

// Sets the in-process time scaling factor strictly for the loaded private Flash OCX module
// via its own PE Import Address Table (no external DLLs, no cross-process APIs).
// Valid range: [0.1, 15.0]. Default is 1.0 (normal speed).
bool SetFlashTimeScale(HMODULE flash_module, double scale);

// Returns the currently active Flash time scaling factor (1.0 when inactive).
double GetFlashTimeScale();

// Restores all patched IAT slots in the Flash OCX module back to their original pointers
// and quiesces in-flight hooks safely. Safe to call even if no scaling was ever activated.
void RestoreFlashTimeScale();

} // namespace clean4399
