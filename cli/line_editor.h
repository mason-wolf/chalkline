#pragma once

#include <string>
#include <vector>

// Reads one line from stdin with up/down-arrow history navigation.
// Falls back to std::getline when stdin is not a terminal.
std::string read_command_with_history(const std::string &prompt, std::vector<std::string> &history);
