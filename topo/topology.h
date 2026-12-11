#pragma once

#include <string>

namespace topo {

// At the > prompt:
//   import <script>                    run a file of CHALKLINE commands as if typed
//   apply <topology.yml> [--dry-run | --export <script>]
// Returns true if the input was one of these.
bool handle_top_level(const std::string &input);

// Title from the last applied topology ("" if none), for the web view.
std::string title();

} // namespace topo
