#pragma once

#include <string>
#include <vector>

// Reads one line from stdin with up/down-arrow history navigation.
// Falls back to std::getline when stdin is not a terminal.
std::string read_command_with_history(const std::string &prompt, std::vector<std::string> &history);

// Queue lines to be "typed" before the keyboard is read again (import/apply).
// They are echoed after their prompt so the output reads like a session.
// Lines go to the front, so a script can import another script.
void queue_script_lines(const std::vector<std::string> &lines);
