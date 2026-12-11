#include "machine_manager.h"
#include "fs/vfs.h"
#include <cctype>
#include <iostream>
#include <filesystem>
#include "sim_agent.h"
#include <fstream>
#include "tasks/tasks_commands.h"
#include <vector>
#include "cli/line_editor.h"
#include "domain/domain_commands.h"
#include "netsim/netsim.h"
#include "topo/topology.h"
#include "webview/webview.h"
#include "events/logon_events.h"
#include <iomanip>
#include <sstream>
#include <functional>

namespace fs = std::filesystem;

static const std::string WORKSTATION_IMAGE = "win11";

static std::string machine_root(const std::string &machine_name)
{
    return "devices/" + machine_name;
}

/**
 * Machine names become directory names under devices/, so only allow a plain
 * name: letters, digits, '-', '_' and '.', and never "." or "..". This stops
 * names like "../.." from reaching folders outside devices/.
 */
static bool is_valid_machine_name(const std::string &machine_name)
{
    if (machine_name.empty() || machine_name[0] == '.')
        return false;
    for (unsigned char c : machine_name)
    {
        if (!(std::isalnum(c) || c == '-' || c == '_' || c == '.'))
            return false;
    }
    return true;
}

static bool require_valid_machine_name(const std::string &machine_name)
{
    if (is_valid_machine_name(machine_name))
        return true;
    std::cout << "invalid machine name '" << machine_name
              << "' (use letters, digits, '-', '_' or '.')\n";
    return false;
}

void scaffold_services(const std::string &root);

/**
 * Handles exit command.
 */
bool handle_exit(const std::string &input)
{
    if (input == "exit" || input == "quit")
    {
        return true;
    }
    return false;
}

/**
 * Handles clear command.
 */
bool handle_clear(const std::string &input)
{
    if (input == "clear")
    {
        std::cout << "\033[2J\033[H";
        return true;
    }
    return false;
}

/**
 * Handles help command.
 */
bool handle_help(const std::string &input)
{
    if (input != "help" && input != "?")
        return false;
    std::cout <<
        "Machines   add machine <name>, add dc <name> <domain>, remove machine <name>\n"
        "           join <machine> <domain>, leave <machine>, list, show domain <domain>\n"
        "Network    add switch|router <name> [model], show models, show network\n"
        "           connect <a> [port] <b> [port], disconnect <machine> | <device> <port>\n"
        "           set ip <machine> <ip>/<prefix> [gw] | dhcp, renew <machine>|all\n"
        "Log in     ssh <user>@<machine>, ssh admin@<switch|router> (or console <name>)\n"
        "Build      apply <topology.yml> [--dry-run|--export <script>], import <script>\n"
        "View       webview [port] [--lan], webview stop   (draws the network in a browser)\n"
        "Attacks    bruteforce <machine> <user> [count] [from <m>], spray <machine> <pw> [from <m>]\n"
        "Other      clear, exit        Type help inside a machine or ? on a device. More: guide.txt\n";
    return true;
}

/**
 * Builds simulated file system.
 */
void scaffold_fs(const std::string &root)
{
    vfs::create_directories(root + "/C/Windows/System32");
    vfs::create_directories(root + "/C/Windows/System32/config");
    vfs::create_directories(root + "/C/Program Files");
    vfs::create_directories(root + "/C/Program Files (x86)");
    vfs::create_directories(root + "/C/Users/Administrator/Desktop");
    vfs::create_directories(root + "/C/Users/Administrator/Documents");
    vfs::create_directories(root + "/C/Users/Public");
    vfs::create_directories(root + "/C/PerfLogs");
    vfs::create_directories(root + "/C/Windows/Temp");
}

/**
 * Builds simulated network configuration.
 */
void scaffold_netconfig(const std::string &root)
{
    std::ofstream ipconfig_file(vfs::write_path(root + "/ipconfig.txt"));
    if (ipconfig_file.is_open())
    {
        ipconfig_file << "Windows IP Configuration\n\n";
        ipconfig_file << "Ethernet adapter Ethernet:\n\n";
        ipconfig_file << "   Connection-specific DNS Suffix  . : lab.local\n";
        ipconfig_file << "   IPv4 Address. . . . . . . . . . . : 192.168.10.10\n";
        ipconfig_file << "   Subnet Mask . . . . . . . . . . . : 255.255.255.0\n";
        ipconfig_file << "   Default Gateway . . . . . . . . . : 192.168.10.1\n";
        ipconfig_file.close();
    }
}

/**
 * Builds a simulated MAC.
 */
void scaffold_mac(const std::string &root)
{
    const std::string machine_name = fs::path(root).filename().string();
    std::ofstream file(vfs::write_path(root + "/mac.txt"));
    if (file.is_open())
    {
        // Seed from the name too, so machines made in the same second get different MACs.
        srand(static_cast<unsigned int>(time(nullptr)) ^ static_cast<unsigned int>(std::hash<std::string>{}(machine_name)));

        file << std::hex << std::uppercase << std::setfill('0');
        file << std::setw(2) << (rand() % 256) << "-";
        file << std::setw(2) << (rand() % 256) << "-";
        file << std::setw(2) << (rand() % 256) << "-";
        file << std::setw(2) << (rand() % 256) << "-";
        file << std::setw(2) << (rand() % 256) << "-";
        file << std::setw(2) << (rand() % 256);
        file << std::dec << "\n";

        file.close();
    }
}

/**
 * Builds simulated registry.
 */
void scaffold_registry(const std::string &root)
{
    vfs::create_directories(root + "/registry/HKLM/SOFTWARE/Microsoft/Windows/CurrentVersion/Run");
    vfs::create_directories(root + "/registry/HKLM/SOFTWARE/Microsoft/Windows/CurrentVersion/RunOnce");
    std::ofstream run_value(vfs::write_path(root + "/registry/HKLM/SOFTWARE/Microsoft/Windows/CurrentVersion/Run/SecurityHealth"));
    if (run_value.is_open())
    {
        run_value << "REG_SZ\n";
        run_value << "C:\\Program Files\\Windows Defender\\MSASCuiL.exe\n";
        run_value.close();
    }

    std::string services_base = root + "/registry/HKLM/SYSTEM/CurrentControlSet/Services";

    vfs::create_directories(services_base + "/ACPI");
    vfs::create_directories(services_base + "/AFD");
    vfs::create_directories(services_base + "/Appinfo");
    vfs::create_directories(services_base + "/BFE");
    vfs::create_directories(services_base + "/CryptSvc");
    vfs::create_directories(services_base + "/DcomLaunch");
    vfs::create_directories(services_base + "/Dhcp");
    vfs::create_directories(services_base + "/Dnscache");
    vfs::create_directories(services_base + "/EventLog");
    vfs::create_directories(services_base + "/gpsvc");
    vfs::create_directories(services_base + "/LanmanServer");
    vfs::create_directories(services_base + "/LanmanWorkstation");
    vfs::create_directories(services_base + "/RpcEptMapper");
    vfs::create_directories(services_base + "/RpcSs");
    vfs::create_directories(services_base + "/SamSs");
    vfs::create_directories(services_base + "/Schedule");
    vfs::create_directories(services_base + "/Spooler");
    vfs::create_directories(services_base + "/WinDefend");
    vfs::create_directories(services_base + "/Winmgmt");
    vfs::create_directories(services_base + "/W32Time");
}

/**
 * Builds simulated system information.
 */
void scaffold_systeminfo(const std::string &root)
{
    const std::string machine_name = fs::path(root).filename().string();
    std::ofstream file(vfs::write_path(root + "/systeminfo.txt"));
    if (file.is_open())
    {
        file << "Host Name:                 " << machine_name << "\n";
        file << "OS Name:                  Microsoft Windows 11 Pro\n";
        file << "OS Version:               10.0.19045 N/A Build 19045\n";
        file << "System Manufacturer:      WinSim Virtual\n";
        file << "System Model:             WinSim-PC\n";
        file << "System Type:              x64-based PC\n";
        file << "Processor(s):             1 Processor(s) Installed.\n";
        file << "                          [01]: Intel64 Family 6 Model 158 Stepping 10 GenuineIntel ~3600 Mhz\n";
        file << "BIOS Version:             WinSim BIOS 1.0, 1/1/2024\n";
        file << "Windows Directory:        C:\\Windows\n";
        file << "System Directory:         C:\\Windows\\System32\n";
        file << "Boot Device:              \\Device\\HarddiskVolume1\n";
        file << "System Locale:            en-us;English (United States)\n";
        file << "Input Locale:             en-us;English (United States)\n";
        file << "Time Zone:                (UTC-05:00) Eastern Time (US & Canada)\n";
        file << "Total Physical Memory:    8,192 MB\n";
        file << "Available Physical Memory: 5,124 MB\n";
        file << "Virtual Memory: Max Size: 9,472 MB\n";
        file << "Virtual Memory: Available: 6,201 MB\n";
        file << "Virtual Memory: In Use:   3,271 MB\n";
        file << "Page File Location(s):    C:\\pagefile.sys\n";
        file << "Domain:                   WORKGROUP\n";
        file << "Logon Server:             \\" << machine_name << "\n";
        file << "Hotfix(s):                7 Hotfix(s) Installed.\n";
        file << "Network Card(s):          1 NIC(s) Installed.\n";
        file << "                          [01]: WinSim Virtual Ethernet Adapter\n";
        file << "                                Connection Name: Ethernet\n";
        file << "                                DHCP Enabled:    Yes\n";
        file << "                                DHCP Server:     192.168.10.1\n";
        file << "                                IP address(es)\n";
        file << "                                [01]: 192.168.10.10\n";
        file.close();
    }
}

void scaffold_ssh(const std::string &root)
{
    std::ofstream file(vfs::write_path(root + "/ssh"));
    if (file.is_open())
    {
        file << "Administrator\n";
        file << "ssl_enabled=true\n";
        file.close();
    }
}

void scaffold_netstat(const std::string &root)
{
    std::ofstream file(vfs::write_path(root + "/netstat.txt"));
    if (file.is_open())
    {
        file << "TCP  0.0.0.0:135            0.0.0.0:0              LISTENING       912\n";
        file << "TCP  0.0.0.0:445            0.0.0.0:0              LISTENING       4\n";
        file << "TCP  0.0.0.0:3389           0.0.0.0:0              LISTENING       1204\n";
        file << "TCP  192.168.10.10:139      0.0.0.0:0              LISTENING       4\n";
        file << "TCP  127.0.0.1:49715        0.0.0.0:0              LISTENING       2148\n";
        file << "UDP  0.0.0.0:123            *:*                                    1108\n";
        file << "UDP  0.0.0.0:500            *:*                                    1204\n";
        file << "UDP  192.168.10.10:137      *:*                                    4\n";
        file << "UDP  192.168.10.10:138      *:*                                    4\n";
        file.close();
    }
}

void scaffold_users(const std::string &root)
{
    std::ofstream file(vfs::write_path(root + "/users"));
    if (file.is_open())
    {
        file << "Administrator\n";
        file << "Guest\n";
        file.close();
    }
}

void scaffold_arp(const std::string &root)
{
    std::ofstream file(vfs::write_path(root + "/arp.txt"));
    if (file.is_open())
    {
        file << "Interface: 192.168.10.10 --- 0x5\n";
        file << "192.168.10.1     00-11-22-33-44-55     dynamic\n";
        file << "192.168.10.5     66-77-88-99-aa-bb     dynamic\n";
        file.close();
    }
}

void scaffold_sessions(const std::string &root)
{
    std::ofstream file(vfs::write_path(root + "/sessions"));
    if (file.is_open())
    {
        file << "Administrator console 1 Active none 10/8/2026 8:01 AM\n";
        file.close();
    }
}

void scaffold_processes(const std::string &root)
{
    vfs::create_directories(root + "/C/Windows/System32");
    std::ofstream file(vfs::write_path(root + "/C/Windows/System32/tasklist.txt"));
    if (file.is_open())
    {
        file << "System Idle Process,0,Services,0,8 K\n";
        file << "System,4,Services,0,136 K\n";
        file << "Registry,112,Services,0,48,210 K\n";
        file << "smss.exe,444,Services,0,1,048 K\n";
        file << "csrss.exe,568,Services,0,5,212 K\n";
        file << "wininit.exe,644,Services,0,2,104 K\n";
        file << "csrss.exe,652,Console,1,6,152 K\n";
        file << "services.exe,712,Services,0,12,416 K\n";
        file << "lsass.exe,728,Services,0,18,924 K\n";
        file << "svchost.exe,812,Services,0,21,412 K\n";
        file << "winlogon.exe,832,Console,1,7,420 K\n";
        file << "svchost.exe,912,Services,0,14,816 K\n";
        file << "svchost.exe,1014,Services,0,8,912 K\n";
        file << "fontdrvhost.exe,1056,Services,0,3,114 K\n";
        file << "fontdrvhost.exe,1064,Console,1,4,118 K\n";
        file << "Memory Compression,1108,Services,0,82,416 K\n";
        file << "svchost.exe,1204,Services,0,19,214 K\n";
        file << "spoolsv.exe,1340,Services,0,9,420 K\n";
        file << "svchost.exe,1412,Services,0,11,204 K\n";
        file << "SearchIndexer.exe,2148,Services,0,34,812 K\n";
        file << "SecurityHealthService,2210,Services,0,10,214 K\n";
        file << "userinit.exe,2468,Console,1,4,912 K\n";
        file << "explorer.exe,2496,Console,1,98,124 K\n";
        file << "smartscreen.exe,3104,Console,1,14,104 K\n";
        file << "taskhostw.exe,3120,Console,1,12,408 K\n";
        file << "OneDrive.exe,3892,Console,1,28,416 K\n";
        file << "cmd.exe,4112,Console,1,5,116 K\n";
        file << "tasklist.exe,4160,Console,1,7,824 K\n";
        file.close();
    }
}

void scaffold_security_events(const std::string &root)
{
    std::ofstream file(vfs::write_path(root + "/security_events.txt"));
    if (!file.is_open())
        return;

    file << "TimeCreated       : 11/4/2026 2:18:45 PM\n";
    file << "ProviderName      : Microsoft-Windows-Security-Auditing\n";
    file << "Id                : 4624\n";
    file << "LevelDisplayName  : Information\n";
    file << "Message           : An account was successfully logged on.\n\n";
    file << "                      Creator Subject:\n";
    file << "                        Security ID:            S-1-5-18\n";
    file << "                        Account Name:           DT01$\n";
    file << "                        Account Domain:         WORKGROUP\n";
    file << "                        Logon ID:               0x3E7\n\n";
    file << "                      Target Subject:\n";
    file << "                        Security ID:            S-1-0-0\n";
    file << "                        Account Name:           -\n";
    file << "                        Account Domain:         -\n";
    file << "                        Logon ID:               0x0\n\n";
    file << "                      Process Information:\n";
    file << "                        New Process ID:         0x1a4c\n";
    file << "                        New Process Name:       C:\\Windows\\System32\\winlogon.exe\n";
    file << "                        Token Elevation Type:   %%1936\n";
    file << "                        Mandatory Label:        S-1-16-16384\n";
    file << "                        Creator Process ID:     0x2f8\n";
    file << "                        Creator Process Name:   C:\\Windows\\System32\\services.exe\n";
    file << "                        Process Command Line:   C:\\Windows\\System32\\winlogon.exe\n\n";
    file << "Keywords          : {Audit Success}\n";
    file << "Task              : 13312\n";
    file << "Opcode            : Info\n";
    file << "RecordId          : 1839\n";
    file << "---\n";

    file << "TimeCreated       : 11/4/2026 2:17:58 PM\n";
    file << "ProviderName      : Microsoft-Windows-Security-Auditing\n";
    file << "Id                : 4672\n";
    file << "LevelDisplayName  : Information\n";
    file << "Message           : Special privileges assigned to new logon.\n\n";
    file << "                      Creator Subject:\n";
    file << "                        Security ID:            S-1-5-18\n";
    file << "                        Account Name:           DT01$\n";
    file << "                        Account Domain:         WORKGROUP\n";
    file << "                        Logon ID:               0x3E7\n\n";
    file << "                      Target Subject:\n";
    file << "                        Security ID:            S-1-5-21-1234567890-1234567890-1234567890-1001\n";
    file << "                        Account Name:           Administrator\n";
    file << "                        Account Domain:         DT01\n";
    file << "                        Logon ID:               0x3E7\n\n";
    file << "Keywords          : {Audit Success}\n";
    file << "Task              : 13312\n";
    file << "Opcode            : Info\n";
    file << "RecordId          : 1840\n";
    file << "---\n";

    file.close();
}

/**
 * (Re)builds the shared base image every workstation starts from. It is rebuilt
 * on every start so it always matches this code. Per-machine files
 * (systeminfo.txt with the host name, mac.txt) are written by create_machine.
 */
static void build_base_images()
{
    const std::string root = vfs::image_root(WORKSTATION_IMAGE);
    fs::remove_all(root);
    fs::create_directories(root);
    scaffold_fs(root);
    scaffold_netconfig(root);
    scaffold_registry(root);
    scaffold_ssh(root);
    scaffold_netstat(root);
    scaffold_users(root);
    scaffold_arp(root);
    scaffold_sessions(root);
    scaffold_security_events(root);
    scaffold_processes(root);
    scaffold_tasks(root);
    scaffold_services(root);
}

/**
 * Creates and scaffolds a new machine. Returns false if the name is bad or taken.
 */
static bool create_machine(const std::string &machine_name)
{
    if (!require_valid_machine_name(machine_name))
        return false;
    const std::string root = machine_root(machine_name);
    if (vfs::exists(root) || netsim::is_network_device(machine_name))
    {
        std::cout << "machine '" << machine_name << "' already exists\n";
        return false;
    }
    fs::create_directories(root);
    vfs::set_machine_image(machine_name, WORKSTATION_IMAGE);
    // Everything else comes from the shared image until the machine changes it.
    scaffold_systeminfo(root);
    scaffold_mac(root);
    std::cout << "machine '" << machine_name << "' added\n";
    return true;
}

/**
 * Adds a machine.
 */
void handle_add_machine(const std::string &input)
{
    if (input.substr(0, 11) == "add machine")
    {
        if (input.length() > 12)
            create_machine(input.substr(12));
        else
            std::cout << "usage: add machine <machine_name>\n";
    }
}

static std::vector<std::string> split_words(const std::string &input)
{
    std::vector<std::string> words;
    std::stringstream ss(input);
    std::string word;
    while (ss >> word)
        words.push_back(word);
    return words;
}

/**
 * Active Directory commands at the > prompt. Returns true if handled.
 *   add dc <name> <domain>   join <machine> <domain>   leave <machine>
 *   list                     show domain <domain>
 */
static bool handle_domain_admin(const std::string &input)
{
    const auto w = split_words(input);
    if (w.empty())
        return false;

    if (w.size() >= 2 && w[0] == "add" && w[1] == "dc")
    {
        if (w.size() != 4)
        {
            std::cout << "usage: add dc <machine_name> <domain>   e.g. add dc dc01 lab.local\n";
            return true;
        }
        if (!is_valid_domain_name(w[3]))
        {
            std::cout << "invalid domain name '" << w[3] << "' (e.g. lab.local)\n";
            return true;
        }
        if (!find_dc_for_domain(w[3]).empty())
        {
            std::cout << "domain " << w[3] << " already has a DC (" << find_dc_for_domain(w[3]) << ")\n";
            return true;
        }
        if (create_machine(w[2]))
            promote_to_dc(w[2], w[3]);
        return true;
    }

    if (w[0] == "join")
    {
        if (w.size() != 3)
            std::cout << "usage: join <machine_name> <domain>\n";
        else if (require_valid_machine_name(w[1]))
            join_domain(w[1], w[2]);
        return true;
    }

    if (w[0] == "leave")
    {
        if (w.size() != 2)
            std::cout << "usage: leave <machine_name>\n";
        else if (require_valid_machine_name(w[1]) && vfs::exists(machine_root(w[1])))
            leave_domain(w[1]);
        else if (is_valid_machine_name(w[1]))
            std::cout << "machine '" << w[1] << "' does not exist\n";
        return true;
    }

    if (input == "list" || input == "list machines")
    {
        handle_list_machines();
        return true;
    }

    if (w.size() >= 2 && w[0] == "show" && w[1] == "domain")
    {
        if (w.size() != 3)
            std::cout << "usage: show domain <domain>\n";
        else
            handle_show_domain(w[2]);
        return true;
    }

    return false;
}

void handle_remove_machine(const std::string &input)
{
    std::string prefix = "remove machine ";
    std::string alt_prefix = "delete machine ";

    std::string command = input;
    std::string target_prefix = "";

    if (input.rfind(prefix, 0) == 0)
    {
        target_prefix = prefix;
    }
    else if (input.rfind(alt_prefix, 0) == 0)
    {
        target_prefix = alt_prefix;
    }
    else
    {
        return;
    }

    std::string machine_name = input.substr(target_prefix.size());
    if (machine_name.empty())
    {
        std::cout << "usage: remove machine <machine_name>\n";
        return;
    }

    if (!require_valid_machine_name(machine_name))
        return;

    const std::string root = machine_root(machine_name);
    if (!vfs::exists(root))
    {
        std::cout << "machine '" << machine_name << "' does not exist\n";
        return;
    }

    const std::string role = machine_role(machine_name);
    const std::string machine_domain_before = machine_domain(machine_name);
    if (role == "dc")
    {
        const std::string domain = machine_domain_before;
        for (const auto &entry : fs::directory_iterator("devices"))
        {
            const std::string other = entry.path().filename().string();
            if (other != machine_name && machine_role(other) == "member" && machine_domain(other) == domain)
            {
                std::cout << "'" << machine_name << "' is the DC for " << domain
                          << " and still has members (run: leave " << other << ")\n";
                return;
            }
        }
    }
    else if (role == "member")
    {
        leave_domain(machine_name);
    }

    std::error_code ec;
    std::uintmax_t removed = fs::remove_all(root, ec);

    if (ec || removed == 0)
    {
        std::cout << "failed to remove machine '" << machine_name << "'\n";
        return;
    }

    if (role == "dc")
        forget_domain(machine_domain_before);
    netsim::forget_host(machine_name);
    std::cout << "machine '" << machine_name << "' removed\n";
}

void handle_login(const std::string &input)
{
    if (input.substr(0, 4) == "ssh ")
    {
        std::string target = input.substr(4);

        size_t at_pos = target.find('@');
        if (at_pos == std::string::npos)
        {
            std::cout << "usage: ssh <user>@<machine>\n";
            return;
        }

        std::string user = target.substr(0, at_pos);
        std::string machine_name = target.substr(at_pos + 1);
        if (is_valid_machine_name(machine_name) && netsim::is_network_device(machine_name))
        {
            if (user != "admin")
            {
                std::cout << "Permission denied, please try again. (switches and routers use: ssh admin@" << machine_name << ")\n";
                return;
            }
            netsim::open_console(machine_name);
            return;
        }
        if (!is_valid_machine_name(machine_name))
        {
            std::cout << "ssh: Could not resolve hostname " << machine_name << "\n";
            return;
        }
        const std::string root = machine_root(machine_name);

        if (!vfs::exists(root))
        {
            std::cout << "ssh: Could not resolve hostname " << machine_name << "\n";
            return;
        }

        std::ifstream ssh_file(vfs::read_path(root + "/ssh"));

        if (!ssh_file.is_open())
        {
            std::cout << "ssh: Connection refused\n";
            return;
        }

        std::string stored_user;
        std::string ssl_line;
        std::getline(ssh_file, stored_user);
        std::getline(ssh_file, ssl_line);
        ssh_file.close();

        if (!stored_user.empty() && stored_user.back() == '\r')
            stored_user.pop_back();

        bool ssl_enabled = (ssl_line.find("ssl_enabled=true") != std::string::npos);

        if (!ssl_enabled)
        {
            std::cout << "ssh: Connection refused\n";
            return;
        }

        // sshd logs every try in the machine's Security log (logon type 8).
        LogonAttempt attempt;
        attempt.target = machine_name;
        split_account(user, machine_name, attempt.domain, attempt.user);
        attempt.type = LogonType::NetworkCleartext;
        if (attempt.user != stored_user)
        {
            attempt.password = "";
            attempt_logon(attempt); // unknown/blocked user -> 4625
            std::cout << "Permission denied, please try again.\n";
            return;
        }
        attempt.password = account_password(machine_name, stored_user); // key-based login
        attempt_logon(attempt);

        SimAgent agent;
        agent.login(machine_name);
        return;
    }
}

void MachineManager::run()
{
    build_base_images();
    std::string input;
    std::vector<std::string> history;

    while (true)
    {
        input = read_command_with_history("> ", history);
        if (!std::cin && input.empty())
            break; // end of input (e.g. a piped script)

        if (handle_exit(input))
        {
            break;
        }

        if (handle_clear(input) || handle_help(input))
        {
            continue;
        }

        if (topo::handle_top_level(input) || webview::handle_top_level(input))
        {
            continue;
        }

        if (netsim::handle_top_level(input))
        {
            continue;
        }

        if (handle_logon_top_level(input))
        {
            continue;
        }

        if (handle_domain_admin(input))
        {
            continue;
        }

        handle_add_machine(input);
        handle_remove_machine(input);
        handle_login(input);
    }
}

void scaffold_services(const std::string &root)
{
    vfs::create_directories(root + "/services");

    std::ofstream file(vfs::write_path(root + "/services/sc_query.txt"));
    if (!file.is_open())
        return;

    const std::vector<std::string> names = {
        "Appinfo", "AudioEndpointBuilder", "Audiosrv", "BFE", "BITS", "BrokerInfrastructure",
        "camsvc", "CDPSvc", "CertPropSvc", "ClipSVC", "CoreMessagingRegistrar", "CryptSvc",
        "DcomLaunch", "DeviceAssociationService", "Dhcp", "DiagTrack", "Dnscache", "DPS",
        "EventLog", "EventSystem", "FontCache", "gpsvc", "iphlpsvc", "LanmanServer",
        "LanmanWorkstation", "LSM", "mpssvc", "NlaSvc", "nsi", "Power", "ProfSvc",
        "RpcEptMapper", "RpcSs", "Schedule", "SecurityHealthService", "SENS",
        "ShellHWDetection", "Spooler", "StateRepository", "StorSvc", "SysMain",
        "SystemEventsBroker", "Themes", "UserManager", "UsoSvc", "Wcmsvc", "WinDefend",
        "Winmgmt", "WlanSvc", "WSearch", "wuauserv"
    };

    const std::vector<std::pair<std::string, std::string>> display = {
        {"Appinfo", "Application Information"},
        {"AudioEndpointBuilder", "Windows Audio Endpoint Builder"},
        {"Audiosrv", "Windows Audio"},
        {"BFE", "Base Filtering Engine"},
        {"BITS", "Background Intelligent Transfer Service"},
        {"BrokerInfrastructure", "Background Tasks Infrastructure Service"},
        {"camsvc", "Capability Access Manager Service"},
        {"CDPSvc", "Connected Devices Platform Service"},
        {"CertPropSvc", "Certificate Propagation"},
        {"ClipSVC", "Client License Service (ClipSVC)"},
        {"CoreMessagingRegistrar", "CoreMessaging"},
        {"CryptSvc", "Cryptographic Services"},
        {"DcomLaunch", "DCOM Server Process Launcher"},
        {"DeviceAssociationService", "Device Association Service"},
        {"Dhcp", "DHCP Client"},
        {"DiagTrack", "Connected User Experiences and Telemetry"},
        {"Dnscache", "DNS Client"},
        {"DPS", "Diagnostic Policy Service"},
        {"EventLog", "Windows Event Log"},
        {"EventSystem", "COM+ Event System"},
        {"FontCache", "Windows Font Cache Service"},
        {"gpsvc", "Group Policy Client"},
        {"iphlpsvc", "IP Helper"},
        {"LanmanServer", "Server"},
        {"LanmanWorkstation", "Workstation"},
        {"LSM", "Local Session Manager"},
        {"mpssvc", "Windows Defender Firewall"},
        {"NlaSvc", "Network Location Awareness"},
        {"nsi", "Network Store Interface Service"},
        {"Power", "Power"},
        {"ProfSvc", "User Profile Service"},
        {"RpcEptMapper", "RPC Endpoint Mapper"},
        {"RpcSs", "Remote Procedure Call (RPC)"},
        {"Schedule", "Task Scheduler"},
        {"SecurityHealthService", "Windows Security Service"},
        {"SENS", "System Event Notification Service"},
        {"ShellHWDetection", "Shell Hardware Detection"},
        {"Spooler", "Print Spooler"},
        {"StateRepository", "State Repository Service"},
        {"StorSvc", "Storage Service"},
        {"SysMain", "SysMain"},
        {"SystemEventsBroker", "System Events Broker"},
        {"Themes", "Themes"},
        {"UserManager", "User Manager"},
        {"UsoSvc", "Update Orchestrator Service"},
        {"Wcmsvc", "Windows Connection Manager"},
        {"WinDefend", "Microsoft Defender Antivirus Service"},
        {"Winmgmt", "Windows Management Instrumentation"},
        {"WlanSvc", "WLAN AutoConfig"},
        {"WSearch", "Windows Search"},
        {"wuauserv", "Windows Update"}
    };

    for (const auto &svc : display)
    {
        file << "SERVICE_NAME: " << svc.first << "\n";
        file << "DISPLAY_NAME: " << svc.second << "\n";
        file << "        TYPE               : 20  WIN32_SHARE_PROCESS\n";
        file << "        STATE              : 4  RUNNING\n";
        file << "                                (STOPPABLE, NOT_PAUSABLE, IGNORES_SHUTDOWN)\n";
        file << "        WIN32_EXIT_CODE    : 0  (0x0)\n";
        file << "        SERVICE_EXIT_CODE  : 0  (0x0)\n";
        file << "        CHECKPOINT         : 0x0\n";
        file << "        WAIT_HINT          : 0x0\n\n";
    }

    file.close();
}