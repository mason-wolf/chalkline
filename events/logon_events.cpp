#include "logon_events.h"
#include "handle_get_security_events.h"
#include "../fs/vfs.h"
#include "../domain/domain_commands.h"
#include "../netsim/netsim.h"

#include <algorithm>
#include <cctype>
#include <fstream>
#include <functional>
#include <iomanip>
#include <iostream>
#include <random>
#include <sstream>
#include <string>
#include <vector>

std::string current_windows_time_string(); // handle_get_security_events.cpp

namespace {

std::string root_of(const std::string &machine) { return "devices/" + machine; }

std::string upper(std::string s)
{
    for (char &c : s)
        c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
    return s;
}

bool iequals(const std::string &a, const std::string &b) { return upper(a) == upper(b); }

// lab.local -> LAB
std::string netbios_name(const std::string &domain) { return upper(domain.substr(0, domain.find('.'))); }

std::string trim(const std::string &s)
{
    const size_t b = s.find_first_not_of(" \t\r\n");
    if (b == std::string::npos)
        return "";
    return s.substr(b, s.find_last_not_of(" \t\r\n") - b + 1);
}

std::vector<std::string> read_lines(const std::string &path)
{
    std::vector<std::string> lines;
    std::ifstream file(vfs::read_path(path));
    std::string line;
    while (std::getline(file, line))
    {
        line = trim(line);
        if (!line.empty())
            lines.push_back(line);
    }
    return lines;
}

void write_lines(const std::string &path, const std::vector<std::string> &lines)
{
    std::ofstream file(vfs::write_path(path), std::ios::trunc);
    for (const auto &l : lines)
        file << l << "\n";
}

std::vector<std::string> split_words(const std::string &s)
{
    std::vector<std::string> words;
    std::string cur;
    bool quoted = false;
    for (char c : s)
    {
        if (c == '"')
            quoted = !quoted;
        else if (std::isspace(static_cast<unsigned char>(c)) && !quoted)
        {
            if (!cur.empty())
                words.push_back(cur);
            cur.clear();
        }
        else
            cur += c;
    }
    if (!cur.empty())
        words.push_back(cur);
    return words;
}

std::mt19937 &rng()
{
    static std::mt19937 gen(std::random_device{}());
    return gen;
}

std::string hex(unsigned long v, bool upper_case = false)
{
    std::ostringstream ss;
    ss << "0x" << (upper_case ? std::uppercase : std::nouppercase) << std::hex << v;
    return ss.str();
}

std::string ephemeral_port() { return std::to_string(std::uniform_int_distribution<int>(49152, 65535)(rng())); }

std::string machine_ip(const std::string &machine)
{
    const std::string ip = netsim::host_ip(machine);
    return ip.empty() ? "192.168.10.10" : ip;
}

bool machine_exists(const std::string &machine)
{
    return !machine.empty() && vfs::exists(root_of(machine)) && !netsim::is_network_device(machine);
}

// The machine whose users/passwords files hold accounts of `domain` as seen from `target`.
// Returns "" if `target` doesn't know that domain.
std::string account_store(const std::string &target, const std::string &domain)
{
    if (iequals(domain, target) || domain == "." || domain.empty())
        return target;
    const std::string role = machine_role(target);
    if (role == "workgroup")
        return "";
    const std::string dns = machine_domain(target);
    if (iequals(domain, netbios_name(dns)) || iequals(domain, dns))
        return find_dc_for_domain(dns);
    return "";
}

// Canonical domain to show in the log for an account checked against `store`.
std::string display_domain(const std::string &target, const std::string &domain)
{
    const std::string role = machine_role(target);
    // a DC has no local accounts: DC01\bob is LAB\bob
    if (role == "dc" && (domain.empty() || domain == "." || iequals(domain, target)))
        return netbios_name(machine_domain(target));
    if (domain.empty() || domain == ".")
        return upper(target);
    if (role != "workgroup" && iequals(domain, machine_domain(target)))
        return netbios_name(machine_domain(target));
    return upper(domain);
}

std::string find_account(const std::string &store, const std::string &user)
{
    for (const auto &u : read_lines(root_of(store) + "/users"))
        if (iequals(u, user))
            return u;
    return "";
}

} // namespace

std::string account_password(const std::string &store, const std::string &user)
{
    for (const auto &line : read_lines(root_of(store) + "/passwords"))
    {
        const size_t eq = line.find('=');
        if (eq != std::string::npos && iequals(line.substr(0, eq), user))
            return line.substr(eq + 1);
    }
    return DEFAULT_PASSWORD;
}

namespace {

std::string password_of(const std::string &store, const std::string &user) { return account_password(store, user); }

void set_password(const std::string &store, const std::string &user, const std::string &password)
{
    auto lines = read_lines(root_of(store) + "/passwords");
    lines.erase(std::remove_if(lines.begin(), lines.end(), [&](const std::string &l) {
        return iequals(l.substr(0, l.find('=')), user);
    }), lines.end());
    lines.push_back(user + "=" + password);
    write_lines(root_of(store) + "/passwords", lines);
}

std::string account_sid(const std::string &store, const std::string &user)
{
    const unsigned long h = std::hash<std::string>{}(upper(store)) % 4000000000UL;
    std::string base = "S-1-5-21-1234567890-" + std::to_string(h) + "-1234567890-";
    if (iequals(user, "Administrator"))
        return base + "500";
    if (iequals(user, "Guest"))
        return base + "501";
    if (iequals(user, "krbtgt"))
        return base + "502";
    const auto users = read_lines(root_of(store) + "/users");
    int rid = 1000;
    for (const auto &u : users)
    {
        if (iequals(u, "Administrator") || iequals(u, "Guest") || iequals(u, "krbtgt"))
            continue;
        if (iequals(u, user))
            return base + std::to_string(rid);
        ++rid;
    }
    return base + "1000";
}

int next_record_id(const std::string &machine)
{
    int records = 0;
    std::ifstream file(vfs::read_path(root_of(machine) + "/security_events.txt"));
    std::string line;
    while (std::getline(file, line))
        if (line == "---")
            ++records;
    return 1839 + records;
}

void append_event(const std::string &machine, int id, bool success, const std::string &message,
                  const std::string &body, int task)
{
    const int record = next_record_id(machine);
    std::ofstream file(vfs::write_path(root_of(machine) + "/security_events.txt"), std::ios::app);
    if (!file.is_open())
        return;
    file << "TimeCreated       : " << current_windows_time_string() << "\n";
    file << "ProviderName      : Microsoft-Windows-Security-Auditing\n";
    file << "Id                : " << id << "\n";
    file << "LevelDisplayName  : Information\n";
    file << "Message           : " << message << "\n\n";
    file << body;
    file << "\nKeywords          : {" << (success ? "Audit Success" : "Audit Failure") << "}\n";
    file << "Task              : " << task << "\n";
    file << "Opcode            : Info\n";
    file << "RecordId          : " << record << "\n";
    file << "---\n";
}

std::string field(const std::string &name, const std::string &value)
{
    std::ostringstream ss;
    std::string label = name + ":";
    if (label.size() < 24)
        label.resize(24, ' ');
    else
        label += ' ';
    ss << "                        " << label << value << "\n";
    return ss.str();
}

std::string section(const std::string &name) { return "                      " + name + "\n"; }

struct LogonDetails {
    std::string logon_process, auth_package, caller_pid, caller_name, workstation, address, port;
};

LogonDetails details_for(const LogonAttempt &a)
{
    LogonDetails d;
    switch (a.type)
    {
    case LogonType::Interactive:
    case LogonType::NewCredentials:
        d = {"seclogo", "Negotiate", "0x" + std::string("1f4c"),
             "C:\\Windows\\System32\\svchost.exe", upper(a.target), "::1", "0"};
        break;
    case LogonType::NetworkCleartext:
        d = {"Advapi", "Negotiate", "0x" + std::string("d10"),
             "C:\\Windows\\System32\\OpenSSH\\sshd.exe", "-", "-", "-"};
        break;
    default:
        d = {"NtLmSsp", "NTLM", "0x0", "-",
             a.source.empty() ? "-" : upper(a.source),
             a.source.empty() ? "-" : machine_ip(a.source), ephemeral_port()};
        break;
    }
    if (!a.process.empty())
        d.caller_name = a.process;
    return d;
}

void log_4624(const LogonAttempt &a, const std::string &store, const std::string &user, const std::string &domain)
{
    const LogonDetails d = details_for(a);
    std::uniform_int_distribution<unsigned long> logon_id(0x100000, 0xFFFFFF);
    std::string body;
    body += section("Subject:");
    if (a.type == LogonType::Network)
    {
        body += field("Security ID", "S-1-0-0");
        body += field("Account Name", "-");
        body += field("Account Domain", "-");
        body += field("Logon ID", "0x0");
    }
    else
    {
        body += field("Security ID", "S-1-5-18");
        body += field("Account Name", upper(a.target) + "$");
        body += field("Account Domain", machine_role(a.target) == "workgroup" ? "WORKGROUP" : netbios_name(machine_domain(a.target)));
        body += field("Logon ID", "0x3E7");
    }
    body += "\n" + section("Logon Information:");
    body += field("Logon Type", std::to_string(static_cast<int>(a.type)));
    body += field("Restricted Admin Mode", "-");
    body += field("Virtual Account", "No");
    body += field("Elevated Token", iequals(user, "Administrator") ? "Yes" : "No");
    body += "\n" + field("Impersonation Level", a.type == LogonType::Network ? "Impersonation" : "Delegation");
    body += "\n" + section("New Logon:");
    body += field("Security ID", store.empty() ? "S-1-0-0" : account_sid(store, user));
    body += field("Account Name", user);
    body += field("Account Domain", domain);
    body += field("Logon ID", hex(logon_id(rng()), true));
    body += field("Linked Logon ID", "0x0");
    body += field("Network Account Name", "-");
    body += field("Network Account Domain", "-");
    body += field("Logon GUID", "{00000000-0000-0000-0000-000000000000}");
    body += "\n" + section("Process Information:");
    body += field("Process ID", d.caller_pid);
    body += field("Process Name", d.caller_name);
    body += "\n" + section("Network Information:");
    body += field("Workstation Name", d.workstation);
    body += field("Source Network Address", d.address);
    body += field("Source Port", d.port);
    body += "\n" + section("Detailed Authentication Information:");
    body += field("Logon Process", d.logon_process);
    body += field("Authentication Package", d.auth_package);
    body += field("Transited Services", "-");
    body += field("Package Name (NTLM only)", d.auth_package == "NTLM" ? "NTLM V2" : "-");
    body += field("Key Length", d.auth_package == "NTLM" ? "128" : "0");
    append_event(a.target, 4624, true, "An account was successfully logged on.", body, 12544);
}

void log_4625(const LogonAttempt &a, const std::string &user, const std::string &domain,
              const std::string &reason, const std::string &status, const std::string &sub_status)
{
    const LogonDetails d = details_for(a);
    std::string body;
    body += section("Subject:");
    if (a.type == LogonType::Network)
    {
        body += field("Security ID", "S-1-0-0");
        body += field("Account Name", "-");
        body += field("Account Domain", "-");
        body += field("Logon ID", "0x0");
    }
    else
    {
        body += field("Security ID", "S-1-5-18");
        body += field("Account Name", upper(a.target) + "$");
        body += field("Account Domain", machine_role(a.target) == "workgroup" ? "WORKGROUP" : netbios_name(machine_domain(a.target)));
        body += field("Logon ID", "0x3E7");
    }
    body += "\n" + field("Logon Type", std::to_string(static_cast<int>(a.type)));
    body += "\n" + section("Account For Which Logon Failed:");
    body += field("Security ID", "S-1-0-0");
    body += field("Account Name", user);
    body += field("Account Domain", domain);
    body += "\n" + section("Failure Information:");
    body += field("Failure Reason", reason);
    body += field("Status", status);
    body += field("Sub Status", sub_status);
    body += "\n" + section("Process Information:");
    body += field("Caller Process ID", d.caller_pid);
    body += field("Caller Process Name", d.caller_name);
    body += "\n" + section("Network Information:");
    body += field("Workstation Name", d.workstation);
    body += field("Source Network Address", d.address);
    body += field("Source Port", d.port);
    body += "\n" + section("Detailed Authentication Information:");
    body += field("Logon Process", d.logon_process);
    body += field("Authentication Package", d.auth_package);
    body += field("Transited Services", "-");
    body += field("Package Name (NTLM only)", "-");
    body += field("Key Length", "0");
    append_event(a.target, 4625, false, "An account failed to log on.", body, 12544);
}

std::string strip_quotes(std::string s)
{
    if (s.size() >= 2 && s.front() == '"' && s.back() == '"')
        s = s.substr(1, s.size() - 2);
    return s;
}

std::string read_secret(const std::string &prompt)
{
    std::cout << prompt << std::flush;
    std::string line;
    std::getline(std::cin, line);
    std::cout << "\n";
    return trim(line);
}

// Guesses used by bruteforce, in order.
const std::vector<std::string> &common_passwords()
{
    static const std::vector<std::string> list = {
        "Password1", "Welcome1", "123456", "password", "Winter2026!", "Summer2026!", "Passw0rd",
        "Admin123", "qwerty", "letmein", "Company1", "Changeme1", "P@ssword1", "Fall2026!",
        "abc123", "Spring2026!", "Welcome123", "Password123", "iloveyou", "monkey"};
    return list;
}

// runas [/netonly] /user:<account> <program>
bool handle_runas(const std::string &machine, const std::string &input)
{
    const auto w = split_words(input);
    bool netonly = false;
    std::string account, program;
    for (size_t i = 1; i < w.size(); ++i)
    {
        const std::string lw = upper(w[i]);
        if (lw == "/NETONLY")
            netonly = true;
        else if (lw.rfind("/USER:", 0) == 0)
            account = w[i].substr(6);
        else if (lw == "/NOPROFILE" || lw == "/PROFILE" || lw == "/ENV" || lw == "/SAVECRED")
            continue;
        else if (program.empty())
            program = w[i];
    }
    if (account.empty() || program.empty())
    {
        std::cout << "RUNAS USAGE:\n\n"
                  << "RUNAS [ [/noprofile | /profile] [/env] [/savecred | /netonly] ]\n"
                  << "        /user:<UserName> program\n\n"
                  << "   /netonly         use if the credentials specified are for remote access only.\n"
                  << "   /user            <UserName> should be in form USER@DOMAIN or DOMAIN\\USER\n"
                  << "   program         command line for EXE.  See below for examples\n\n"
                  << "Examples:\n"
                  << "> runas /noprofile /user:mymachine\\administrator cmd\n"
                  << "> runas /env /user:user@domain.microsoft.com \"notepad \\\"my file.txt\\\"\"\n";
        return true;
    }
    program = strip_quotes(program);

    std::string domain, user;
    split_account(account, machine, domain, user);
    const std::string shown = domain + "\\" + user;
    const std::string password = read_secret("Enter the password for " + account + ":");
    std::cout << "Attempting to start " << program << " as user \"" << shown << "\" ...\n";

    log_explicit_credentials(machine, shell_user(machine), user, domain, "localhost",
                             "C:\\Windows\\System32\\svchost.exe");

    LogonAttempt a;
    a.target = machine;
    a.user = user;
    a.domain = domain;
    a.password = password;
    a.type = netonly ? LogonType::NewCredentials : LogonType::Interactive;
    a.source = machine;

    if (!attempt_logon(a))
    {
        std::cout << "RUNAS ERROR: Unable to run - " << program << "\n"
                  << "1326: The user name or password is incorrect.\n";
        return true;
    }
    std::string exe = program.substr(0, program.find(' '));
    if (exe.find('.') == std::string::npos)
        exe += ".exe";
    log_command_security_event(machine, exe, program);
    return true;
}

// net use \\host[\share] [password | *] [/user:<account>]
bool handle_net_use(const std::string &machine, const std::string &input)
{
    const auto w = split_words(input);
    if (w.size() < 3 || w[2].rfind("\\\\", 0) != 0)
        return false; // plain `net use` / `net use X: ...` forms are left to other handlers

    const std::string unc = w[2];
    const std::string host = unc.substr(2, unc.find('\\', 2) == std::string::npos ? std::string::npos : unc.find('\\', 2) - 2);
    std::string account, password;
    bool have_password = false;
    for (size_t i = 3; i < w.size(); ++i)
    {
        if (upper(w[i]).rfind("/USER:", 0) == 0)
            account = w[i].substr(6);
        else if (w[i].front() != '/' && !have_password)
        {
            password = w[i];
            have_password = true;
        }
    }

    std::string target = host;
    if (!machine_exists(target))
    {
        // allow FQDNs (ws01.lab.local)
        target = host.substr(0, host.find('.'));
        if (!machine_exists(target))
        {
            std::cout << "System error 53 has occurred.\n\nThe network path was not found.\n\n";
            return true;
        }
    }

    LogonAttempt a;
    a.target = target;
    a.type = LogonType::Network;
    a.source = machine;

    if (account.empty())
    {
        // Uses the current logon; no explicit credentials, so no 4648.
        a.user = shell_user(machine);
        a.domain = upper(machine);
        a.password = password_of(machine, a.user);
        if (machine_role(machine) != "workgroup" && machine_role(target) != "workgroup" &&
            machine_domain(machine) == machine_domain(target))
            a.domain = netbios_name(machine_domain(machine));
        else if (!iequals(target, machine))
            a.domain = upper(target); // workgroup pass-through: same name + password on the target
    }
    else
    {
        if (!have_password || password == "*")
            password = read_secret("Enter the password for '" + account + "' to connect to '" + host + "':");
        split_account(account, target, a.domain, a.user);
        a.password = password;
        log_explicit_credentials(machine, shell_user(machine), a.user, a.domain, host,
                                 "C:\\Windows\\System32\\net.exe");
    }
    log_command_security_event(machine, "net.exe", input);

    if (attempt_logon(a))
        std::cout << "The command completed successfully.\n\n";
    else
        std::cout << "System error 1326 has occurred.\n\nThe user name or password is incorrect.\n\n";
    return true;
}

// net user <name> <password> [/add]   |   net user <name> /delete
bool handle_net_user_change(const std::string &machine, const std::string &input)
{
    const auto w = split_words(input);
    if (w.size() < 4 || !iequals(w[0], "net") || !iequals(w[1], "user"))
        return false;

    const bool domain_flag = std::any_of(w.begin(), w.end(), [](const std::string &s) { return iequals(s, "/domain"); });
    std::string store = machine;
    if (domain_flag)
    {
        if (machine_role(machine) == "workgroup")
        {
            std::cout << "System error 1355 has occurred.\n\nThe specified domain either does not exist or could not be contacted.\n\n";
            return true;
        }
        store = find_dc_for_domain(machine_domain(machine));
    }
    else if (machine_role(machine) == "dc")
        store = machine; // a DC's local accounts are the domain's accounts

    const std::string name = w[2];
    const bool add = std::any_of(w.begin(), w.end(), [](const std::string &s) { return iequals(s, "/add"); });
    const bool del = std::any_of(w.begin(), w.end(), [](const std::string &s) { return iequals(s, "/delete"); });
    const std::string existing = find_account(store, name);

    if (del)
    {
        if (existing.empty())
        {
            std::cout << "The user name could not be found.\n\n";
            return true;
        }
        auto users = read_lines(root_of(store) + "/users");
        users.erase(std::remove_if(users.begin(), users.end(), [&](const std::string &u) { return iequals(u, name); }), users.end());
        write_lines(root_of(store) + "/users", users);
        log_command_security_event(machine, "net.exe", input);
        std::cout << "The command completed successfully.\n\n";
        return true;
    }

    std::string password = w[3];
    if (password.front() == '/')
        return false;
    if (password == "*")
        password = read_secret("Type a password for the user:");

    if (add)
    {
        if (!existing.empty())
        {
            std::cout << "The account already exists.\n\n";
            return true;
        }
        auto users = read_lines(root_of(store) + "/users");
        users.push_back(name);
        write_lines(root_of(store) + "/users", users);
    }
    else if (existing.empty())
    {
        std::cout << "The user name could not be found.\n\n";
        return true;
    }
    set_password(store, existing.empty() ? name : existing, password);
    // the password is redacted from the logged command line
    log_command_security_event(machine, "net.exe", "net user " + name + " ****" + (add ? " /add" : ""));
    std::cout << "The command completed successfully.\n\n";
    return true;
}

} // namespace

void split_account(const std::string &account, const std::string &local_machine,
                   std::string &domain, std::string &user)
{
    const size_t bs = account.find('\\');
    const size_t at = account.find('@');
    if (bs != std::string::npos)
    {
        domain = account.substr(0, bs);
        user = account.substr(bs + 1);
        if (domain == "." )
            domain = upper(local_machine);
    }
    else if (at != std::string::npos)
    {
        user = account.substr(0, at);
        domain = account.substr(at + 1);
    }
    else
    {
        user = account;
        domain = upper(local_machine);
    }
    domain = upper(domain.substr(0, domain.find('.')));
}

std::string shell_user(const std::string &machine)
{
    std::ifstream file(vfs::read_path(root_of(machine) + "/ssh"));
    std::string user;
    std::getline(file, user);
    user = trim(user);
    return user.empty() ? "Administrator" : user;
}

bool attempt_logon(const LogonAttempt &a)
{
    const std::string store = account_store(a.target, a.domain);
    const std::string domain = display_domain(a.target, a.domain);
    const std::string account = store.empty() ? "" : find_account(store, a.user);

    if (a.type == LogonType::NewCredentials)
    {
        // runas /netonly: Windows doesn't check the password until it is used on the network.
        log_4624(a, store, a.user, domain);
        return true;
    }

    if (account.empty())
    {
        log_4625(a, a.user, domain, "Unknown user name or bad password.", "0xC000006D", "0xC0000064");
        return false;
    }
    if (iequals(account, "Guest") || iequals(account, "krbtgt"))
    {
        log_4625(a, a.user, domain, "Account currently disabled.", "0xC000006E", "0xC0000072");
        return false;
    }
    if (a.password != password_of(store, account))
    {
        log_4625(a, a.user, domain, "Unknown user name or bad password.", "0xC000006D", "0xC000006A");
        return false;
    }
    log_4624(a, store, account, domain);
    return true;
}

void log_explicit_credentials(const std::string &source, const std::string &subject_user,
                              const std::string &user, const std::string &domain,
                              const std::string &target_server, const std::string &process)
{
    const bool local = target_server == "localhost";
    // the shell user is a local account, except on a DC where every account is a domain account
    const std::string subject_domain = machine_role(source) == "dc" ? netbios_name(machine_domain(source))
                                                                    : upper(source);
    const std::string target = target_server.substr(0, target_server.find('.'));
    std::string body;
    body += section("Subject:");
    body += field("Security ID", account_sid(source, subject_user));
    body += field("Account Name", subject_user);
    body += field("Account Domain", subject_domain);
    body += field("Logon ID", "0x3E7A21");
    body += field("Logon GUID", "{00000000-0000-0000-0000-000000000000}");
    body += "\n" + section("Account Whose Credentials Were Used:");
    body += field("Account Name", user);
    body += field("Account Domain", domain);
    body += field("Logon GUID", "{00000000-0000-0000-0000-000000000000}");
    body += "\n" + section("Target Server:");
    body += field("Target Server Name", target_server);
    body += field("Additional Information", local ? "localhost" : "cifs/" + target_server);
    body += "\n" + section("Process Information:");
    body += field("Process ID", local ? "0x1f4c" : "0x4");
    body += field("Process Name", process);
    body += "\n" + section("Network Information:");
    body += field("Network Address", local ? "::1" : (machine_exists(target) ? machine_ip(target) : "-"));
    body += field("Port", local ? "0" : "445");
    append_event(source, 4648, true, "A logon was attempted using explicit credentials.", body, 12544);
}

bool handle_logon_shell_command(const std::string &machine, const std::string &input)
{
    const auto w = split_words(input);
    if (w.empty())
        return false;
    if (iequals(w[0], "runas"))
        return handle_runas(machine, input);
    if (w.size() >= 2 && iequals(w[0], "net") && iequals(w[1], "use"))
        return handle_net_use(machine, input);
    if (w.size() >= 2 && iequals(w[0], "net") && iequals(w[1], "user"))
        return handle_net_user_change(machine, input);
    return false;
}

bool handle_logon_top_level(const std::string &input)
{
    const auto w = split_words(input);
    if (w.empty() || (w[0] != "bruteforce" && w[0] != "spray"))
        return false;

    const bool spray = w[0] == "spray";
    const char *usage = spray ? "usage: spray <machine> <password> [from <machine>]\n"
                              : "usage: bruteforce <machine> <[DOM\\]user> [count] [from <machine>]\n";
    if (w.size() < 3)
    {
        std::cout << usage;
        return true;
    }

    std::string source;
    std::vector<std::string> args;
    for (size_t i = 1; i < w.size(); ++i)
    {
        if (w[i] == "from" && i + 1 < w.size())
            source = w[++i];
        else
            args.push_back(w[i]);
    }
    const std::string target = args[0];
    if (!machine_exists(target))
    {
        std::cout << "no machine named '" << target << "'\n";
        return true;
    }
    if (!source.empty() && !machine_exists(source))
    {
        std::cout << "no machine named '" << source << "'\n";
        return true;
    }

    // Each try: 4648 on the source (if any), then 4624/4625 (type 3) on the target.
    auto try_once = [&](const std::string &domain, const std::string &user, const std::string &password) {
        if (!source.empty())
            log_explicit_credentials(source, shell_user(source), user, domain, target,
                                     "C:\\Windows\\System32\\net.exe");
        LogonAttempt a;
        a.target = target;
        a.domain = domain;
        a.user = user;
        a.password = password;
        a.type = LogonType::Network;
        a.source = source;
        return attempt_logon(a);
    };

    const std::string from = source.empty() ? "the console" : source;
    if (spray)
    {
        const std::string password = args.size() > 1 ? args[1] : "";
        std::string domain = machine_role(target) == "workgroup" ? upper(target) : netbios_name(machine_domain(target));
        const std::string store = account_store(target, domain);
        int ok = 0, tried = 0;
        for (const auto &u : read_lines(root_of(store) + "/users"))
        {
            ++tried;
            if (try_once(domain, u, password))
            {
                ++ok;
                std::cout << "  valid: " << domain << "\\" << u << "\n";
            }
        }
        std::cout << tried << " accounts tried on " << target << " from " << from << ": "
                  << ok << " succeeded, " << tried - ok << " failed (4625)\n";
        return true;
    }

    std::string domain, user;
    split_account(args[1], target, domain, user);
    int count = 10;
    if (args.size() > 2)
    {
        try { count = std::max(1, std::min(10000, std::stoi(args[2]))); }
        catch (...) { std::cout << usage; return true; }
    }

    const auto &guesses = common_passwords();
    const std::string store = account_store(target, domain);
    const std::string real = store.empty() || find_account(store, user).empty() ? "" : password_of(store, user);
    int failed = 0;
    for (int i = 0; i < count; ++i)
    {
        // the real password shows up as the last guess when count is at least 1 + the list
        std::string guess = guesses[i % guesses.size()];
        if (i == static_cast<int>(guesses.size()) && !real.empty())
            guess = real;
        if (try_once(domain, user, guess))
        {
            std::cout << "  password found on try " << i + 1 << ": " << guess << "\n";
            break;
        }
        ++failed;
    }
    std::cout << failed << " failed logons (4625) for " << domain << "\\" << user << " on " << target
              << " from " << from << (source.empty() ? "" : " (4648 on " + source + ")") << "\n";
    return true;
}
