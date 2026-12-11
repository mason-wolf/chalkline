#include "domain_commands.h"
#include "../fs/vfs.h"
#include "../events/handle_get_security_events.h"
#include "../netsim/netsim.h"

#include <algorithm>
#include <cctype>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <sstream>
#include <vector>

namespace fs = std::filesystem;

std::string current_windows_time_string(); // events/handle_get_security_events.cpp

namespace {

const std::string DC_IP = "192.168.10.5";

// The DC's address: what netsim gave it once it's cabled, else the old default.
std::string dc_ip(const std::string &dc)
{
    const std::string ip = netsim::host_ip(dc);
    return ip.empty() ? DC_IP : ip;
}

std::string machine_root(const std::string &machine_name)
{
    return "devices/" + machine_name;
}

std::string upper(std::string s)
{
    for (auto &c : s)
        c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
    return s;
}

std::string lower(std::string s)
{
    for (auto &c : s)
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}

std::string trim(const std::string &s)
{
    size_t a = s.find_first_not_of(" \t\r\n");
    if (a == std::string::npos)
        return "";
    size_t b = s.find_last_not_of(" \t\r\n");
    return s.substr(a, b - a + 1);
}

std::vector<std::string> read_lines(const std::string &path)
{
    std::vector<std::string> lines;
    std::ifstream file(vfs::read_path(path));
    std::string line;
    while (std::getline(file, line))
    {
        if (!line.empty() && line.back() == '\r')
            line.pop_back();
        lines.push_back(line);
    }
    return lines;
}

void write_lines(const std::string &path, const std::vector<std::string> &lines)
{
    std::ofstream file(vfs::write_path(path), std::ios::trunc);
    for (const auto &line : lines)
        file << line << "\n";
}

// Replaces every line that starts with `prefix` (after leading spaces) with `replacement`.
void replace_line(const std::string &path, const std::string &prefix, const std::string &replacement)
{
    if (!vfs::exists(path))
        return;
    auto lines = read_lines(path);
    for (auto &line : lines)
    {
        if (trim(line).rfind(prefix, 0) == 0)
            line = replacement;
    }
    write_lines(path, lines);
}

// Replaces `from` with `to` everywhere in a file.
void replace_text(const std::string &path, const std::string &from, const std::string &to)
{
    if (!vfs::exists(path))
        return;
    auto lines = read_lines(path);
    for (auto &line : lines)
    {
        size_t pos = 0;
        while ((pos = line.find(from, pos)) != std::string::npos)
        {
            line.replace(pos, from.size(), to);
            pos += to.size();
        }
    }
    write_lines(path, lines);
}

void append_unique_line(const std::string &path, const std::string &line)
{
    auto lines = read_lines(path);
    if (std::find(lines.begin(), lines.end(), line) == lines.end())
    {
        lines.push_back(line);
        write_lines(path, lines);
    }
}

std::string read_key(const std::string &machine_name, const std::string &key)
{
    for (const auto &line : read_lines(machine_root(machine_name) + "/domain.txt"))
    {
        if (line.rfind(key + "=", 0) == 0)
            return line.substr(key.size() + 1);
    }
    return "";
}

void write_domain_state(const std::string &machine_name, const std::string &role,
                        const std::string &domain, const std::string &dc)
{
    write_lines(machine_root(machine_name) + "/domain.txt",
                {"role=" + role, "domain=" + domain, "dc=" + dc});
}

std::string netbios_name(const std::string &domain)
{
    return upper(domain.substr(0, domain.find('.')));
}

// lab.local -> DC=lab,DC=local
std::string domain_dn(const std::string &domain)
{
    std::string dn;
    std::stringstream ss(domain);
    std::string part;
    while (std::getline(ss, part, '.'))
        dn += (dn.empty() ? "" : ",") + std::string("DC=") + part;
    return dn;
}

std::string computers_path(const std::string &dc)
{
    return machine_root(dc) + "/ad/computers.txt";
}

struct Computer {
    std::string name;
    std::string os;
    std::string created;
};

std::vector<Computer> read_computers(const std::string &dc)
{
    std::vector<Computer> computers;
    for (const auto &line : read_lines(computers_path(dc)))
    {
        if (trim(line).empty())
            continue;
        std::stringstream ss(line);
        Computer c;
        std::getline(ss, c.name, ',');
        std::getline(ss, c.os, ',');
        std::getline(ss, c.created);
        computers.push_back(c);
    }
    return computers;
}

void write_computers(const std::string &dc, const std::vector<Computer> &computers)
{
    std::vector<std::string> lines;
    for (const auto &c : computers)
        lines.push_back(c.name + "," + c.os + "," + c.created);
    write_lines(computers_path(dc), lines);
}

std::string machine_os(const std::string &machine_name)
{
    for (const auto &line : read_lines(machine_root(machine_name) + "/systeminfo.txt"))
    {
        std::string t = trim(line);
        if (t.rfind("OS Name:", 0) == 0)
            return trim(t.substr(8));
    }
    return "Microsoft Windows 11 Pro";
}

// Security log record for computer-account changes on the DC (4741 created, 4743 deleted).
void log_computer_account_event(const std::string &dc, const std::string &domain,
                                const std::string &computer, bool created)
{
    std::ofstream file(vfs::write_path(machine_root(dc) + "/security_events.txt"), std::ios::app);
    if (!file.is_open())
        return;
    const std::string nb = netbios_name(domain);
    file << "TimeCreated       : " << current_windows_time_string() << "\n";
    file << "ProviderName      : Microsoft-Windows-Security-Auditing\n";
    file << "Id                : " << (created ? 4741 : 4743) << "\n";
    file << "LevelDisplayName  : Information\n";
    file << "Message           : " << (created ? "A computer account was created." : "A computer account was deleted.") << "\n\n";
    file << "                      Subject:\n";
    file << "                        Security ID:            S-1-5-21-1234567890-1234567890-1234567890-500\n";
    file << "                        Account Name:           Administrator\n";
    file << "                        Account Domain:         " << nb << "\n";
    file << "                        Logon ID:               0x3E7\n\n";
    file << "                      " << (created ? "New Computer Account:" : "Target Computer:") << "\n";
    file << "                        Account Name:           " << upper(computer) << "$\n";
    file << "                        Account Domain:         " << nb << "\n";
    if (created)
    {
        file << "\n                      Attributes:\n";
        file << "                        SAM Account Name:       " << upper(computer) << "$\n";
        file << "                        DNS Host Name:          " << lower(computer) << "." << domain << "\n";
        file << "                        User Account Control:   %%2087 (Workstation Trust Account)\n";
    }
    file << "\nKeywords          : {Audit Success}\n";
    file << "Task              : 13825\n";
    file << "Opcode            : Info\n";
    file << "RecordId          : 1843\n";
    file << "---\n";
}

std::vector<std::string> all_machines()
{
    std::vector<std::string> names;
    if (!fs::exists("devices"))
        return names;
    for (const auto &entry : fs::directory_iterator("devices"))
    {
        const std::string name = entry.path().filename().string();
        if (entry.is_directory() && name[0] != '.') // devices/.net holds switches/routers
            names.push_back(name);
    }
    std::sort(names.begin(), names.end());
    return names;
}

void print_not_recognized(const std::string &cmdlet)
{
    std::cout << cmdlet << " : The term '" << cmdlet << "' is not recognized as the name of a cmdlet.\n"
              << "(Active Directory tools are only available on a domain controller.)\n";
}

void print_ad_computer(const std::string &dc, const std::string &domain, const Computer &c)
{
    const bool is_dc = lower(c.name) == lower(dc);
    std::cout << "DistinguishedName : CN=" << upper(c.name) << ","
              << (is_dc ? "OU=Domain Controllers" : "CN=Computers") << "," << domain_dn(domain) << "\n";
    std::cout << "DNSHostName       : " << lower(c.name) << "." << domain << "\n";
    std::cout << "Enabled           : True\n";
    std::cout << "Name              : " << upper(c.name) << "\n";
    std::cout << "ObjectClass       : computer\n";
    std::cout << "OperatingSystem   : " << c.os << "\n";
    std::cout << "SamAccountName    : " << upper(c.name) << "$\n";
    std::cout << "WhenCreated       : " << c.created << "\n\n";
}

// Value following `flag` in a command line, e.g. "-DomainName lab.local" -> "lab.local".
std::string flag_value(const std::string &input, const std::string &flag)
{
    std::string lower_input = lower(input);
    size_t pos = lower_input.find(lower(flag) + " ");
    if (pos == std::string::npos)
        return "";
    std::string rest = trim(input.substr(pos + flag.size() + 1));
    std::string value = rest.substr(0, rest.find(' '));
    if (value.size() >= 2 && (value.front() == '"' || value.front() == '\''))
        value = value.substr(1, value.size() - 2);
    return value;
}

} // namespace

bool is_valid_domain_name(const std::string &domain)
{
    if (domain.empty() || domain.front() == '.' || domain.back() == '.' || domain.find("..") != std::string::npos)
        return false;
    for (unsigned char c : domain)
    {
        if (!(std::isalnum(c) || c == '-' || c == '.'))
            return false;
    }
    return true;
}

std::string machine_role(const std::string &machine_name)
{
    std::string role = read_key(machine_name, "role");
    return role.empty() ? "workgroup" : role;
}

std::string machine_domain(const std::string &machine_name)
{
    return read_key(machine_name, "domain");
}

namespace {

// devices/.domains maps each domain to its DC ("lab.local=dc01"), so joins don't
// have to open every machine to find the DC.
const std::string DOMAIN_INDEX = "devices/.domains";

void set_domain_index(const std::string &domain, const std::string &dc)
{
    std::vector<std::string> lines;
    for (const auto &line : read_lines(DOMAIN_INDEX))
        if (lower(line.substr(0, line.find('='))) != lower(domain) && !line.empty())
            lines.push_back(line);
    if (!dc.empty())
        lines.push_back(lower(domain) + "=" + dc);
    write_lines(DOMAIN_INDEX, lines);
}

bool is_dc_of(const std::string &name, const std::string &domain)
{
    return !name.empty() && fs::exists(machine_root(name)) && machine_role(name) == "dc" &&
           lower(machine_domain(name)) == lower(domain);
}

} // namespace

std::string find_dc_for_domain(const std::string &domain)
{
    for (const auto &line : read_lines(DOMAIN_INDEX))
    {
        const size_t eq = line.find('=');
        if (eq != std::string::npos && line.substr(0, eq) == lower(domain) && is_dc_of(line.substr(eq + 1), domain))
            return line.substr(eq + 1);
    }
    // Not in the index (or stale, e.g. devices/ from an older version): scan, then remember.
    for (const auto &name : all_machines())
    {
        if (is_dc_of(name, domain))
        {
            set_domain_index(domain, name);
            return name;
        }
    }
    return "";
}

void forget_domain(const std::string &domain)
{
    set_domain_index(domain, "");
}

void promote_to_dc(const std::string &machine_name, const std::string &domain)
{
    const std::string root = machine_root(machine_name);
    const std::string nb = netbios_name(domain);
    const std::string os = "Microsoft Windows Server 2022 Datacenter";

    write_domain_state(machine_name, "dc", domain, machine_name);
    set_domain_index(domain, machine_name);
    vfs::create_directories(root + "/ad");
    write_computers(machine_name, {{upper(machine_name), os, current_windows_time_string()}});

    // systeminfo
    const std::string si = root + "/systeminfo.txt";
    replace_line(si, "OS Name:", "OS Name:                  " + os);
    replace_line(si, "OS Version:", "OS Version:               10.0.20348 N/A Build 20348");
    replace_line(si, "Domain:", "Domain:                   " + domain);
    replace_line(si, "Logon Server:", "Logon Server:             \\\\" + upper(machine_name));
    replace_line(si, "DHCP Enabled:", "                                DHCP Enabled:    No");
    replace_text(si, "192.168.10.10", DC_IP);

    // network: static IP, DNS suffix, AD ports
    replace_text(root + "/ipconfig.txt", "192.168.10.10", DC_IP);
    replace_line(root + "/ipconfig.txt", "Connection-specific DNS Suffix", "   Connection-specific DNS Suffix  . : " + domain);
    replace_text(root + "/netstat.txt", "192.168.10.10", DC_IP);
    replace_text(root + "/arp.txt", "Interface: 192.168.10.10", "Interface: " + DC_IP);
    {
        std::ofstream ns(vfs::write_path(root + "/netstat.txt"), std::ios::app);
        ns << "TCP  0.0.0.0:53             0.0.0.0:0              LISTENING       2860\n";
        ns << "TCP  0.0.0.0:88             0.0.0.0:0              LISTENING       728\n";
        ns << "TCP  0.0.0.0:389            0.0.0.0:0              LISTENING       728\n";
        ns << "TCP  0.0.0.0:464            0.0.0.0:0              LISTENING       728\n";
        ns << "TCP  0.0.0.0:636            0.0.0.0:0              LISTENING       728\n";
        ns << "TCP  0.0.0.0:3268           0.0.0.0:0              LISTENING       728\n";
        ns << "TCP  0.0.0.0:3269           0.0.0.0:0              LISTENING       728\n";
        ns << "TCP  0.0.0.0:9389           0.0.0.0:0              LISTENING       3012\n";
        ns << "UDP  0.0.0.0:53             *:*                                    2860\n";
        ns << "UDP  0.0.0.0:88             *:*                                    728\n";
        ns << "UDP  0.0.0.0:389            *:*                                    728\n";
    }

    append_unique_line(root + "/users", "krbtgt");

    // AD services and processes
    {
        std::ofstream sc(vfs::write_path(root + "/services/sc_query.txt"), std::ios::app);
        const std::vector<std::pair<std::string, std::string>> ad_services = {
            {"ADWS", "Active Directory Web Services"},
            {"DFSR", "DFS Replication"},
            {"DNS", "DNS Server"},
            {"IsmServ", "Intersite Messaging"},
            {"Kdc", "Kerberos Key Distribution Center"},
            {"Netlogon", "Netlogon"},
            {"NTDS", "Active Directory Domain Services"},
        };
        for (const auto &svc : ad_services)
        {
            sc << "SERVICE_NAME: " << svc.first << "\n";
            sc << "DISPLAY_NAME: " << svc.second << "\n";
            sc << "        TYPE               : 10  WIN32_OWN_PROCESS\n";
            sc << "        STATE              : 4  RUNNING\n";
            sc << "                                (STOPPABLE, NOT_PAUSABLE, ACCEPTS_SHUTDOWN)\n";
            sc << "        WIN32_EXIT_CODE    : 0  (0x0)\n";
            sc << "        SERVICE_EXIT_CODE  : 0  (0x0)\n";
            sc << "        CHECKPOINT         : 0x0\n";
            sc << "        WAIT_HINT          : 0x0\n\n";
        }
    }
    {
        std::ofstream tl(vfs::write_path(root + "/C/Windows/System32/tasklist.txt"), std::ios::app);
        tl << "dns.exe,2860,Services,0,41,208 K\n";
        tl << "dfsrs.exe,2904,Services,0,22,716 K\n";
        tl << "ismserv.exe,2948,Services,0,6,104 K\n";
        tl << "Microsoft.ActiveDirectory.WebServices.exe,3012,Services,0,48,320 K\n";
    }
    vfs::create_directories(root + "/C/Windows/NTDS");
    vfs::create_directories(root + "/C/Windows/SYSVOL/domain/Policies");
    vfs::create_directories(root + "/C/Windows/SYSVOL/domain/scripts");
    { std::ofstream(vfs::write_path(root + "/C/Windows/NTDS/ntds.dit")); }

    std::cout << "domain controller '" << machine_name << "' created for domain " << domain
              << " (" << nb << ")\n";
}

bool join_domain(const std::string &machine_name, const std::string &domain)
{
    const std::string root = machine_root(machine_name);
    if (!vfs::exists(root))
    {
        std::cout << "machine '" << machine_name << "' does not exist\n";
        return false;
    }
    const std::string role = machine_role(machine_name);
    if (role == "dc")
    {
        std::cout << machine_name << " is a domain controller and can't join another domain\n";
        return false;
    }
    if (role == "member")
    {
        std::cout << machine_name << " is already joined to " << machine_domain(machine_name)
                  << " (leave it first)\n";
        return false;
    }
    const std::string dc = find_dc_for_domain(domain);
    if (dc.empty())
    {
        std::cout << "no domain controller found for domain '" << domain << "' (add one with: add dc <name> "
                  << domain << ")\n";
        return false;
    }
    const std::string real_domain = machine_domain(dc); // keep the DC's spelling

    {
        // Append instead of rewriting the whole list, so joins stay fast in big domains.
        std::ofstream file(vfs::write_path(computers_path(dc)), std::ios::app);
        file << upper(machine_name) << "," << machine_os(machine_name) << "," << current_windows_time_string() << "\n";
    }
    log_computer_account_event(dc, real_domain, machine_name, true);

    write_domain_state(machine_name, "member", real_domain, dc);
    replace_line(root + "/systeminfo.txt", "Domain:", "Domain:                   " + real_domain);
    replace_line(root + "/systeminfo.txt", "Logon Server:", "Logon Server:             \\\\" + upper(dc));
    replace_line(root + "/ipconfig.txt", "Connection-specific DNS Suffix", "   Connection-specific DNS Suffix  . : " + real_domain);

    std::cout << machine_name << " joined domain " << real_domain << " (DC: " << dc << ")\n";
    return true;
}

bool leave_domain(const std::string &machine_name)
{
    const std::string root = machine_root(machine_name);
    const std::string role = machine_role(machine_name);
    if (role == "dc")
    {
        std::cout << machine_name << " is a domain controller; remove the machine instead\n";
        return false;
    }
    if (role != "member")
    {
        std::cout << machine_name << " is not joined to a domain\n";
        return false;
    }
    const std::string domain = machine_domain(machine_name);
    const std::string dc = read_key(machine_name, "dc");

    if (vfs::exists(machine_root(dc)))
    {
        auto computers = read_computers(dc);
        computers.erase(std::remove_if(computers.begin(), computers.end(),
                                       [&](const Computer &c) { return lower(c.name) == lower(machine_name); }),
                        computers.end());
        write_computers(dc, computers);
        log_computer_account_event(dc, domain, machine_name, false);
    }

    vfs::remove(root + "/domain.txt");
    replace_line(root + "/systeminfo.txt", "Domain:", "Domain:                   WORKGROUP");
    replace_line(root + "/systeminfo.txt", "Logon Server:", "Logon Server:             \\\\" + upper(machine_name));
    replace_line(root + "/ipconfig.txt", "Connection-specific DNS Suffix", "   Connection-specific DNS Suffix  . : lab.local");

    std::cout << machine_name << " left domain " << domain << "\n";
    return true;
}

void handle_list_machines()
{
    const auto names = all_machines();
    const auto netdevs = netsim::network_devices();
    if (names.empty() && netdevs.empty())
    {
        std::cout << "no machines (add one with: add machine <name>)\n";
        return;
    }
    std::cout << std::left << std::setw(16) << "NAME" << std::setw(11) << "ROLE" << std::setw(16) << "DOMAIN" << "IP\n";
    for (const auto &name : names)
    {
        const std::string domain = machine_domain(name);
        const std::string ip = netsim::host_ip(name);
        std::cout << std::setw(16) << name << std::setw(11) << machine_role(name) << std::setw(16)
                  << (domain.empty() ? "WORKGROUP" : domain) << (ip.empty() ? "(not connected)" : ip) << "\n";
    }
    for (const auto &d : netdevs)
        std::cout << std::setw(16) << d[0] << std::setw(11) << d[1] << std::setw(16) << "-" << d[2] << "\n";
}

void handle_show_domain(const std::string &domain)
{
    const std::string dc = find_dc_for_domain(domain);
    if (dc.empty())
    {
        std::cout << "domain '" << domain << "' not found\n";
        return;
    }
    const std::string real_domain = machine_domain(dc);
    std::cout << "Domain:  " << real_domain << " (" << netbios_name(real_domain) << ")\n";
    std::cout << "DC:      " << dc << " (" << dc_ip(dc) << ")\n";
    std::cout << "Computers:\n";
    for (const auto &c : read_computers(dc))
        std::cout << "  " << std::left << std::setw(16) << c.name << c.os << "\n";
}

bool handle_domain_shell_command(const std::string &machine_name, const std::string &input)
{
    const std::string cmd = lower(trim(input));
    const std::string role = machine_role(machine_name);
    const std::string domain = machine_domain(machine_name);
    const std::string dc = role == "dc" ? machine_name : read_key(machine_name, "dc");

    // --- join / leave from inside the machine ---------------------------------
    if (cmd.rfind("add-computer", 0) == 0)
    {
        std::string target = flag_value(input, "-DomainName");
        if (target.empty())
        {
            std::cout << "Add-Computer : Missing an argument for parameter 'DomainName'.\n";
            return true;
        }
        if (join_domain(machine_name, target) && cmd.find("-restart") == std::string::npos)
            std::cout << "WARNING: The changes will take effect after you restart the computer "
                      << upper(machine_name) << ".\n";
        log_command_security_event(machine_name, "WindowsPowerShell\\v1.0\\powershell.exe", input);
        return true;
    }

    if (cmd.rfind("remove-computer", 0) == 0)
    {
        if (leave_domain(machine_name) && cmd.find("-restart") == std::string::npos)
            std::cout << "WARNING: The changes will take effect after you restart the computer "
                      << upper(machine_name) << ".\n";
        log_command_security_event(machine_name, "WindowsPowerShell\\v1.0\\powershell.exe", input);
        return true;
    }

    // --- domain lookups that work on any machine -------------------------------
    if (cmd.rfind("nltest /dsgetdc:", 0) == 0)
    {
        std::string target = trim(input.substr(std::string("nltest /dsgetdc:").size()));
        std::string target_dc = find_dc_for_domain(target);
        log_command_security_event(machine_name, "nltest.exe", input);
        if (role == "workgroup" || target_dc.empty() || lower(target) != lower(domain))
        {
            std::cout << "Getting DC name failed: Status = 1355 0x54b ERROR_NO_SUCH_DOMAIN\n";
            return true;
        }
        std::cout << "           DC: \\\\" << upper(target_dc) << "." << domain << "\n";
        std::cout << "      Address: \\\\" << dc_ip(target_dc) << "\n";
        std::cout << "     Dom Name: " << netbios_name(domain) << "\n";
        std::cout << "  Forest Name: " << domain << "\n";
        std::cout << " Dc Site Name: Default-First-Site-Name\n";
        std::cout << "Our Site Name: Default-First-Site-Name\n";
        std::cout << "        Flags: PDC GC DS LDAP KDC TIMESERV WRITABLE DNS_DC DNS_DOMAIN DNS_FOREST CLOSE_SITE FULL_SECRET WS\n";
        std::cout << "The command completed successfully\n";
        return true;
    }

    if (cmd == "net group \"domain computers\" /domain" || cmd == "net group \"domain controllers\" /domain")
    {
        log_command_security_event(machine_name, "net.exe", input);
        if (role == "workgroup")
        {
            std::cout << "This command can be used only on a Windows Domain Controller.\n";
            return true;
        }
        const bool want_dcs = cmd.find("controllers") != std::string::npos;
        if (role == "member")
            std::cout << "The request will be processed at a domain controller for domain " << domain << ".\n\n";
        std::cout << "Group name     Domain " << (want_dcs ? "Controllers" : "Computers") << "\n";
        std::cout << "Members\n\n";
        std::cout << "-------------------------------------------------------------------------------\n";
        int count = 0;
        for (const auto &c : read_computers(dc))
        {
            bool is_dc = lower(c.name) == lower(dc);
            if (is_dc != want_dcs)
                continue;
            std::cout << std::left << std::setw(25) << (c.name + "$");
            if (++count % 3 == 0)
                std::cout << "\n";
        }
        if (count % 3 != 0)
            std::cout << "\n";
        std::cout << "The command completed successfully.\n";
        return true;
    }

    // --- AD cmdlets: domain controller only ------------------------------------
    const bool is_ad_cmdlet = cmd.rfind("get-adcomputer", 0) == 0 || cmd.rfind("get-addomain", 0) == 0 ||
                              cmd.rfind("dsquery computer", 0) == 0;
    if (!is_ad_cmdlet)
        return false;

    if (role != "dc")
    {
        print_not_recognized(trim(input).substr(0, trim(input).find(' ')));
        return true;
    }

    if (cmd.rfind("dsquery computer", 0) == 0)
    {
        log_command_security_event(machine_name, "dsquery.exe", input);
        for (const auto &c : read_computers(dc))
        {
            bool is_dc = lower(c.name) == lower(dc);
            std::cout << "\"CN=" << c.name << "," << (is_dc ? "OU=Domain Controllers" : "CN=Computers") << ","
                      << domain_dn(domain) << "\"\n";
        }
        return true;
    }

    if (cmd.rfind("get-addomaincontroller", 0) == 0)
    {
        std::cout << "Domain            : " << domain << "\n";
        std::cout << "Forest            : " << domain << "\n";
        std::cout << "HostName          : " << lower(dc) << "." << domain << "\n";
        std::cout << "IPv4Address       : " << dc_ip(dc) << "\n";
        std::cout << "IsGlobalCatalog   : True\n";
        std::cout << "Name              : " << upper(dc) << "\n";
        std::cout << "OperatingSystem   : " << machine_os(dc) << "\n";
        std::cout << "Site              : Default-First-Site-Name\n\n";
        return true;
    }

    if (cmd.rfind("get-addomain", 0) == 0)
    {
        std::cout << "ComputersContainer : CN=Computers," << domain_dn(domain) << "\n";
        std::cout << "DistinguishedName  : " << domain_dn(domain) << "\n";
        std::cout << "DNSRoot            : " << domain << "\n";
        std::cout << "Forest             : " << domain << "\n";
        std::cout << "NetBIOSName        : " << netbios_name(domain) << "\n";
        std::cout << "PDCEmulator        : " << lower(dc) << "." << domain << "\n";
        std::cout << "DomainMode         : Windows2016Domain\n\n";
        return true;
    }

    // Get-ADComputer -Filter *  |  Get-ADComputer <name>  |  Get-ADComputer -Identity <name>
    const auto computers = read_computers(dc);
    if (cmd.find("-filter") != std::string::npos)
    {
        for (const auto &c : computers)
            print_ad_computer(dc, domain, c);
        return true;
    }
    std::string name = flag_value(input, "-Identity");
    if (name.empty())
        name = trim(trim(input).substr(std::string("Get-ADComputer").size()));
    if (name.empty())
    {
        std::cout << "usage: Get-ADComputer -Filter *   or   Get-ADComputer <name>\n";
        return true;
    }
    for (const auto &c : computers)
    {
        if (lower(c.name) == lower(name))
        {
            print_ad_computer(dc, domain, c);
            return true;
        }
    }
    std::cout << "Get-ADComputer : Cannot find an object with identity: '" << name << "' under: '"
              << domain_dn(domain) << "'.\n";
    return true;
}
