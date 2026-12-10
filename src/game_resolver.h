#pragma once
#include "common.h"

namespace clean4399 {

// Ensures URL has https:// or http:// scheme.
std::wstring NormalizeGameUrl(const std::wstring& raw_url);

// Returns best launch URL for a GameEntry (resolving SWF if needed).
// If out_degraded_to_portal is non-null, sets it to true when a directory-prefix
// game fails live resolution and falls back to its portal page URL.
std::wstring ResolveLaunchUrl(const GameEntry& game, bool* out_degraded_to_portal = nullptr);

// Clears cached resolved launch URLs.
void ClearLaunchUrlCache();

// Attempts to fetch game page via WinHTTP (only 4399.com) to discover upload_swf URL and width/height.
bool Fetch4399GameMetadata(const std::wstring& page_url, std::wstring& out_swf_url, int& out_width, int& out_height);

// Launches a URL in Microsoft Edge or Chrome standalone --app mode (no Flash OCX required for HTML5/Ruffle).
bool LaunchInEdgeAppMode(const std::wstring& url, int width, int height);

// Official 4399 / QQ / WeChat OAuth URLs.
std::wstring Get4399LoginUrl();
std::wstring Get4399QQOAuthUrl();
std::wstring Get4399WeChatOAuthUrl();
std::wstring Get4399LogoutUrl();
std::wstring Get4399ForumUrl(const std::wstring& bbs_id);
std::wstring Get4399SearchUrl(const std::wstring& keyword);

} // namespace clean4399
