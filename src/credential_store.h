#pragma once
#include "common.h"

namespace clean4399 {

// Securely wipes the active character buffer of a wide string (size * sizeof(wchar_t)) without reallocating (noexcept) and clears it.
void SecureWipeString(std::wstring& s) noexcept;

// Loads DPAPI-encrypted local account entries from %APPDATA%\Clean4399Launcher\vault.dat.
// Returns true if the vault was loaded or does not exist yet (new empty vault).
// Returns false if the vault file exists (including a 0-byte file) but cannot be read, decrypted, or parsed.
bool LoadAccounts(std::vector<AccountEntry>& out_accounts);

// Saves account entries encrypted with Windows DPAPI (CryptProtectData, current-user scope).
bool SaveAccounts(const std::vector<AccountEntry>& accounts);

// Shows a modal Win32 dialog to view, add, copy, or delete saved accounts.
void ShowAccountManagerDialog(HWND parent_hwnd);

// Immediately clears any pending auto-clear clipboard password on app exit.
void FlushPendingClipboardClear();

// Lock-free, allocation-free emergency clipboard wipe for SEH / unhandled exception filters.
void EmergencyClearClipboardIfOursNoAlloc() noexcept;

} // namespace clean4399
