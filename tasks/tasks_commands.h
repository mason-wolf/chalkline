#pragma once

#include <string>

void scaffold_tasks(const std::string &root); // root = machine or image folder
void handle_schtasks(const std::string &machine_name, const std::string &input = "");
