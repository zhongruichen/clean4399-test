#pragma once
#include "common.h"

namespace clean4399 {

bool LoadGameCatalog(const std::wstring& json_path, GameCatalog& out_catalog, bool* out_lock_timeout = nullptr);
bool SaveGameCatalog(const std::wstring& json_path, const GameCatalog& catalog, GameCatalog* out_merged = nullptr);
bool RestoreGameCatalog(const std::wstring& recovery_path, const std::wstring& data_path, GameCatalog& out_catalog);
std::wstring FindRecoveryJsonPath(const std::wstring& data_dir);

bool LoadAppSettings(const std::wstring& ini_path, AppSettings& out_settings, bool* out_lock_timeout = nullptr);
bool SaveAppSettings(const std::wstring& ini_path, const AppSettings& settings);

std::wstring GetIconPathForGame(const GameEntry& game);

} // namespace clean4399
