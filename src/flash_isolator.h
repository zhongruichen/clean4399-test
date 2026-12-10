#pragma once
#include "common.h"

namespace clean4399 {

struct FlashStatus {
    bool private_ocx_found = false;
    bool private_ocx_active = false;
    std::wstring ocx_path;
    std::wstring status_text;
};

// Scans <exe_dir>\data\flash\ for 32-bit Flash32_*.ocx / Flash.ocx / *.ocx.
std::wstring FindPrivateFlashOcx();

// Activates process-private Flash COM registration (CoRegisterClassObject +
// cross-process-safe session-scoped HKCU CLSID) for Shockwave Flash CLSID
// {D27CDB6E-AE6D-11CF-96B8-444553540000} and private proxy CLSID.
bool InitPrivateFlash(FlashStatus& out_status);

// Decrements active session count; when the last session ends, restores time scale,
// revokes private COM class factories, cleans up session-created HKCU keys if no
// other Clean4399Launcher instance is active, and unloads OCX if safe.
void ShutdownPrivateFlash();

// Returns current private Flash status.
FlashStatus GetPrivateFlashStatus();

// Safely pins the loaded private Flash OCX module by incrementing its loader
// refcount inside the internal state lock. On success, returns true and stores
// the pinned handle in *out_mod; the caller must call FreeLibrary(*out_mod).
bool AcquirePrivateFlashModule(HMODULE* out_mod);

// Opens <exe_dir>\data\flash\ in Windows Explorer so user can drop Flash.ocx there.
// Returns true on success (setting *out_is_cold_session when running in a cold-storage
// temporary session so the UI layer can display a guarded reminder); on failure, writes
// a user-facing message into *out_error (if non-null) and returns false without
// displaying any modal dialog.
bool OpenPrivateFlashFolder(std::wstring* out_error = nullptr,
                            bool* out_is_cold_session = nullptr);

// Session-scoped IE Trident performance features:
// - In-process: disables navigation click sounds & increases per-host connection pool (zero registry writes).
// - HKCU FeatureControl (cross-process safe, symmetrically cleaned up on last process exit):
//   FEATURE_BROWSER_EMULATION=11000 (respects <!DOCTYPE>) and FEATURE_GPU_RENDERING=1 (enables D2D hardware composition).
bool InitSessionIeFeatures();
void ShutdownSessionIeFeatures();

} // namespace clean4399
