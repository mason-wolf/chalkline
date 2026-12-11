#pragma once
// The web view's files (webview/web/*), compiled in by webview/embed.sh. Keys are URL paths, e.g. "/app.js".
#include <map>
#include <string>
#include <string_view>

namespace webview {
extern const std::map<std::string, std::string_view> ASSETS;
}
