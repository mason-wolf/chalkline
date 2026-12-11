#pragma once

#include <string>

namespace webview {

// "webview [port] [--lan]" / "webview stop" at the > prompt. Returns true if handled.
bool handle_top_level(const std::string &input);

// The network as JSON (what the page draws).
std::string topology_json();

} // namespace webview
