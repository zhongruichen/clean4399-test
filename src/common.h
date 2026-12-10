#pragma once

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif

#include <windows.h>
#include <string>
#include <vector>
#include <map>
#include <utility>

namespace clean4399 {

constexpr const wchar_t* APP_NAME = L"4399纯净页游启动器";
constexpr const wchar_t* APP_VERSION = L"3.3.49";
constexpr wchar_t kLauncherMainWindowClass[] = L"Clean4399LauncherMainWnd";

struct GameEntry {
    int id = 0;
    std::wstring name;       // Decoded UTF-16 display name
    std::string raw_name_b64; // Original Base64 GBK name for data.json compatibility
    std::wstring url;        // Info/page URL (e.g. https://www.4399.com/flash/130396.htm)
    std::wstring real_url;   // Optional realURL
    std::wstring src;        // Actual SWF / HTML frame URL
    int type = 1;            // 1 = 4399 game, 3 = direct URL / SWF
    int width = 950;
    int height = 600;
    std::wstring icon_file;  // Filename stem without .ico
    std::wstring bbs_id;     // Optional 4399 forum tag ID
    std::vector<std::pair<std::string, std::string>> extra_json_fields; // Preserved unknown JSON fields (key -> raw JSON value)
};

struct GameCatalog {
    std::vector<int> order;
    int max_id = 0;
    int last_selected_id = 0;
    std::map<int, GameEntry> games;
};

struct AppSettings {
    bool confirm_exit = true;
    bool esc_to_exit = false;
    bool always_on_top = false;
    bool clear_cache_on_exit = false;
    bool use_edge_fallback = false;
    int default_zoom = 100;
    std::wstring custom_title;
    std::vector<int> favorite_speed_tenths; // Up to 4 custom presets in tenths (1..150 = 0.1x..15.0x)
    bool dirty = false;
};

struct AccountEntry {
    std::wstring label;
    std::wstring username;
    std::wstring password;
    std::wstring note;
};

// Path helpers (implemented in config.cpp)
std::wstring GetExeDir();
std::wstring GetDataDir();
std::wstring GetAppDataDir();

// Encoding helpers (implemented in config.cpp)
std::wstring Utf8ToWide(const std::string& s);
std::string WideToUtf8(const std::wstring& w);
std::wstring GbkToWide(const std::string& s);
std::string WideToGbk(const std::wstring& w);
std::string Base64Decode(const std::string& in);
std::string Base64Encode(const std::string& in);

} // namespace clean4399
