#pragma once

#include <string>

// Active Directory simulation.
//
// Per-machine state lives in devices/<name>/domain.txt:
//   role=dc|member      (missing file = workgroup machine)
//   domain=lab.local
//   dc=dc01
// A domain controller keeps its computer accounts in devices/<dc>/ad/computers.txt
// (one "NAME,Operating System,Created" line per computer, the DC first).

bool is_valid_domain_name(const std::string &domain);

// Turns an already-scaffolded machine into the domain controller for `domain`.
void promote_to_dc(const std::string &machine_name, const std::string &domain);

// Joins / removes a machine. Return false (after printing why) on error.
bool join_domain(const std::string &machine_name, const std::string &domain);
bool leave_domain(const std::string &machine_name);

// Name of the DC that owns `domain`, or "" if there is none.
std::string find_dc_for_domain(const std::string &domain);
// Drops `domain` from the domain index (call when its DC is removed).
void forget_domain(const std::string &domain);

// "dc", "member" or "workgroup".
std::string machine_role(const std::string &machine_name);
std::string machine_domain(const std::string &machine_name);

// Top-level (> prompt) commands: list machines, show domain <d>.
void handle_list_machines();
void handle_show_domain(const std::string &domain);

// Commands typed inside a machine's shell. Returns true if handled.
bool handle_domain_shell_command(const std::string &machine_name, const std::string &input);
