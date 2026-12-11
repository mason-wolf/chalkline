// Whole-program tests: type commands at the > prompt and check what comes back
// and what ends up on disk. Each test starts with an empty devices/ folder.

#include "test.h"
#include "../domain/domain_commands.h"
#include "../fs/vfs.h"
#include "../webview/webview.h"

#include <filesystem>
#include <fstream>

namespace fs = std::filesystem;

TEST(console_add_and_remove_machine)
{
    std::string out = test::session({"add machine ws01", "list"});
    CHECK_HAS(out, "machine 'ws01' added");
    CHECK_HAS(out, "ws01            workgroup");
    CHECK(fs::is_directory("devices/ws01"));
    CHECK(fs::is_directory("images/win11"));

    out = test::session({"remove machine ws01", "list"});
    CHECK(!fs::exists("devices/ws01"));
    CHECK_LACKS(out, "ws01            workgroup");
}

TEST(console_unknown_command_is_harmless)
{
    const std::string out = test::session({"frobnicate", "help"});
    CHECK_HAS(out, "add machine");
}

TEST(console_domain_join_and_leave)
{
    std::string out = test::session({"add machine ws01", "add dc dc01 lab.local", "join ws01 lab.local"});
    CHECK_HAS(out, "domain controller 'dc01' created for domain lab.local (LAB)");
    CHECK_HAS(out, "ws01 joined domain lab.local (DC: dc01)");
    CHECK_EQ(machine_role("dc01"), "dc");
    CHECK_EQ(machine_role("ws01"), "member");
    CHECK_EQ(machine_domain("ws01"), "lab.local");
    CHECK_EQ(find_dc_for_domain("lab.local"), "dc01");

    test::session({"leave ws01"});
    CHECK_EQ(machine_role("ws01"), "workgroup");
}

TEST(console_dc_with_members_cannot_be_removed)
{
    test::session({"add machine ws01", "add dc dc01 lab.local", "join ws01 lab.local", "remove machine dc01"});
    CHECK(fs::exists("devices/dc01"));
}

TEST(console_shell_files)
{
    const std::string out = test::session({
        "add machine ws01",
        "ssh Administrator@ws01",
        "hostname",
        "mkdir work",
        "cd work",
        "echo first > notes.txt",
        "echo second >> notes.txt",
        "type notes.txt",
        "exit",
    });
    CHECK_HAS(out, "ws01\n");
    CHECK_HAS(out, "first\nsecond");
    CHECK_HAS(out, "Logged out from ws01");
}

TEST(console_commands_are_audited_as_4688)
{
    const std::string out = test::session({
        "add machine ws01",
        "ssh Administrator@ws01",
        "whoami",
        "Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4688} -MaxEvents 5",
        "exit",
    });
    CHECK_HAS(out, "4688");
    CHECK_HAS(out, "whoami");
}

TEST(console_ssh_logon_writes_4624)
{
    const std::string out = test::session({
        "add machine ws01",
        "ssh Administrator@ws01",
        "Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4624} -MaxEvents 5",
        "exit",
    });
    CHECK_HAS(out, "4624");
}

TEST(console_bruteforce_writes_failed_logons)
{
    std::string out = test::session({"add machine ws01", "bruteforce ws01 bob 3"});
    CHECK_HAS(out, "3 failed logons (4625) for WS01\\bob on ws01");

    out = test::session({
        "ssh Administrator@ws01",
        "Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4625} -MaxEvents 10",
        "exit",
    });
    CHECK_HAS(out, "4625");
}

TEST(console_unplugged_hosts_get_apipa_on_a_bare_switch)
{
    const std::string out = test::session({
        "add machine ws01",
        "add switch sw01",
        "connect ws01 sw01 gi1/0/1",
        "show network",
    });
    CHECK_HAS(out, "switch 'sw01' added");
    CHECK_HAS(out, "connected ws01 <-> sw01 Gi1/0/1");
    CHECK_HAS(out, "APIPA");
    CHECK_HAS(out, "sw01          switch  C9300-24T");
}

// The router-on-a-stick example from guide.txt section 4.
static std::vector<std::string> two_vlans()
{
    return {
        "add machine ws01", "add machine dc01",
        "add switch sw01", "add router r1",
        "connect ws01 sw01 gi1/0/1", "connect dc01 sw01 gi1/0/10",
        "connect sw01 gi1/0/24 r1 gi0/0/0",
        "ssh admin@sw01", "en", "conf t",
        "vlan 10", "vlan 20",
        "int gi1/0/1", "sw acc vlan 10",
        "int gi1/0/10", "sw acc vlan 20",
        "int gi1/0/24", "sw mode trunk",
        "end", "exit",
        "ssh admin@r1", "en", "conf t",
        "int gi0/0/0", "no shut",
        "int gi0/0/0.10", "encapsulation dot1Q 10", "ip address 10.0.10.1 255.255.255.0",
        "int gi0/0/0.20", "encapsulation dot1Q 20", "ip address 10.0.20.1 255.255.255.0",
        "end", "exit",
        "renew all",
        "set ip dc01 10.0.20.5/24 10.0.20.1",
    };
}

TEST(console_router_on_a_stick_routes_between_vlans)
{
    auto lines = two_vlans();
    lines.insert(lines.end(), {"show network", "ssh Administrator@ws01", "ping -n 1 10.0.20.5", "tracert dc01", "exit"});
    const std::string out = test::session(lines);
    CHECK_HAS(out, "10.0.10.11");                 // ws01 got DHCP-like address on VLAN 10
    CHECK_HAS(out, "Reply from 10.0.20.5");
    CHECK_HAS(out, "10.0.10.1");                  // tracert passes the router
    CHECK(fs::exists("devices/.net/r1.cfg"));
}

TEST(console_acl_blocks_and_counts)
{
    auto lines = two_vlans();
    lines.insert(lines.end(), {
        "ssh admin@r1", "en", "conf t",
        "access-list 101 deny icmp any host 10.0.20.5 log",
        "access-list 101 permit ip any any",
        "int gi0/0/0.10", "ip access-group 101 in",
        "end", "exit",
        "ssh Administrator@ws01", "ping -n 1 10.0.20.5", "exit",
        "ssh admin@r1", "en", "show access-lists", "show logging", "exit",
    });
    const std::string out = test::session(lines);
    CHECK_LACKS(out, "Reply from 10.0.20.5: bytes");
    CHECK_HAS(out, "deny icmp any host 10.0.20.5 log (1 match");
    CHECK_HAS(out, "%SEC-6-IPACCESSLOGDP");
}

TEST(console_device_config_survives_restart)
{
    test::session({"add switch sw01", "ssh admin@sw01", "en", "conf t", "vlan 30", "name SERVERS", "end", "write memory", "exit"});
    const std::string out = test::session({"ssh admin@sw01", "en", "show vlan brief", "exit"});
    CHECK_HAS(out, "SERVERS");
}

TEST(console_apply_sample_topology)
{
    const std::string out = test::session({"apply samples/corp/topology.yml", "list"});
    CHECK_LACKS(out, "Error");
    // 10,000 devices in all: 229 switches/routers + 9,772 machines.
    CHECK_HAS(out, "229 switches/routers, 9772 machines");
    CHECK_HAS(out, "no problems");
    CHECK_HAS(out, "kestrel.local");
    CHECK(fs::exists("devices/.net/hq-core01.cfg"));
    CHECK(fs::exists("devices/.net/edge-rtr01.cfg"));
    CHECK(fs::exists("devices/bos-ws0188"));

    const std::string json = webview::topology_json();
    CHECK_HAS(json, "\"hq-core01\"");
    CHECK_HAS(json, "Kestrel Logistics corporate network");
}

TEST(console_apply_dry_run_changes_nothing)
{
    test::session({"apply samples/corp/topology.yml --dry-run"});
    CHECK(!fs::exists("devices/.net/hq-core01.cfg"));
}

TEST(console_apply_export_writes_a_script)
{
    test::session({"apply samples/corp/topology.yml --export corp.chalk"});
    const std::string script = test::read_file("corp.chalk");
    CHECK_HAS(script, "add switch hq-core01");
    CHECK(!fs::exists("devices/.net/hq-core01.cfg"));
}

TEST(console_import_runs_a_script)
{
    std::ofstream("setup.chalk") << "add machine ws01\nadd switch sw01\nconnect ws01 sw01\n";
    const std::string out = test::session({"import setup.chalk", "show network"});
    CHECK_HAS(out, "machine 'ws01' added");
    CHECK_HAS(out, "sw01");
    CHECK(fs::exists("devices/ws01"));
}

TEST(console_bad_topology_reports_the_line)
{
    std::ofstream("bad.yml") << "switches:\n  sw01:\n    model: NOPE-9000\n";
    const std::string out = test::session({"apply bad.yml"});
    CHECK_HAS(out, "line 3");
    CHECK(!fs::exists("devices/.net/sw01.cfg"));
}
