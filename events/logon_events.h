#pragma once

#include <string>

// Logon auditing: 4624 (logon), 4625 (failed logon), 4648 (explicit credentials).
//
// Passwords live in devices/<name>/passwords as "user=password" lines. An
// account with no line there uses DEFAULT_PASSWORD. Domain accounts
// (LAB\bob) are checked against the domain controller's users/passwords.
//
// Shell commands that use these (all written to the Security log):
//   ssh <user>@<machine>              4624 / 4625 (logon type 8) on the machine
//   runas /user:[DOM\]user <program>  4648 + 4624 / 4625 (type 2) on this machine
//   net use \\host\share /user:[DOM\]user <password>
//                                     4648 on this machine, 4624 / 4625 (type 3) on host
//   bruteforce <host> <user> [count] [from <machine>]     (> prompt)

inline constexpr const char *DEFAULT_PASSWORD = "P@ssw0rd!";

enum class LogonType { Interactive = 2, Network = 3, NetworkCleartext = 8, NewCredentials = 9, RemoteInteractive = 10 };

struct LogonAttempt {
    std::string target;          // machine the account logs on to (where 4624/4625 is written)
    std::string user;            // account name as typed, without domain
    std::string domain;          // NetBIOS domain, or the target's name for a local account
    std::string password;
    LogonType type = LogonType::Network;
    std::string source;          // machine the attempt came from ("" = the CHALKLINE console)
    std::string process;         // caller process (full path) or "" for network logons
};

// Checks the credentials, writes 4624 or 4625 on attempt.target and returns true on success.
bool attempt_logon(const LogonAttempt &attempt);

// Writes 4648 on `source`: `subject_user` ran `process` with someone else's credentials.
void log_explicit_credentials(const std::string &source, const std::string &subject_user,
                              const std::string &user, const std::string &domain,
                              const std::string &target_server, const std::string &process);

// Splits "DOM\user", "user@dom.local" or "user" into {domain, user}. A bare user
// is local to `local_machine`.
void split_account(const std::string &account, const std::string &local_machine,
                   std::string &domain, std::string &user);

// Password of `user` in `store`'s passwords file (DEFAULT_PASSWORD if unset).
std::string account_password(const std::string &store, const std::string &user);

// The account that is logged in to a machine's shell (the ssh user).
std::string shell_user(const std::string &machine);

// Shell commands inside a Windows machine (runas, net use, net user <name> <password> [/add]).
bool handle_logon_shell_command(const std::string &machine, const std::string &input);

// > prompt commands (bruteforce). Returns true if handled.
bool handle_logon_top_level(const std::string &input);
