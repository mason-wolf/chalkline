// Cisco IOS XE style CLI for simulated switches and routers.

#include "model.h"
#include "netsim.h"
#include "../cli/line_editor.h"

#include <algorithm>
#include <chrono>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <sstream>

namespace fs = std::filesystem;

namespace netsim {

namespace {

bool kw(const std::vector<std::string> &w, size_t i, const std::string &word, size_t min = 1)
{
    if (i >= w.size())
        return false;
    const std::string l = lower(w[i]);
    return l.size() >= min && word.rfind(l, 0) == 0;
}

void invalid()
{
    std::cout << "% Invalid input detected at '^' marker.\n";
}

std::string pad(const std::string &s, size_t n)
{
    return s.size() >= n ? s + " " : s + std::string(n - s.size(), ' ');
}

const Network::Route *lpm(const std::vector<Network::Route> &rt, uint32_t dst)
{
    const Network::Route *best = nullptr;
    for (const auto &r : rt)
        if ((dst & r.mask) == r.net && (!best || r.mask > best->mask))
            best = &r;
    return best;
}

std::string clock_string()
{
    const std::time_t t = std::time(nullptr);
    std::tm tm{};
    localtime_r(&t, &tm);
    std::ostringstream o;
    o << std::put_time(&tm, "*%H:%M:%S.000 %Z %a %b %e %Y");
    return o.str();
}

class Session
{
public:
    Session(Network &n, const std::string &name) : net(n), dev_name(name) {}
    void run();

private:
    Network &net;
    std::string dev_name;
    bool priv = false;
    ConfigContext ctx;
    bool in_config = false;
    bool changed = false;
    std::vector<std::string> history;

    Device &dev() { return net.devices.at(dev_name); }
    std::string prompt();
    bool exec(const std::string &line); // false = leave session
    void config_line(const std::string &line);
    void leave_config();
    void save() { net.save_device(dev_name); }

    void show(const std::vector<std::string> &w);
    void show_ip_int_brief();
    void show_int_status();
    void show_int_trunk();
    void show_vlan();
    void show_mac(const std::vector<std::string> &w);
    void show_ip_route();
    void show_arp();
    void show_acls(const std::string &only);
    void show_cdp();
    void show_logging();
    void show_version();
    void ping(const std::vector<std::string> &w);
    void traceroute(const std::vector<std::string> &w);
    void help();
};

std::string Session::prompt()
{
    if (!in_config)
        return dev_name + (priv ? "#" : ">");
    if (ctx.mode == "if")
    {
        if (ctx.ifs.size() > 1)
            return dev_name + "(config-if-range)#";
        if (ctx.ifs.size() == 1 && ctx.ifs[0].find('.') != std::string::npos)
            return dev_name + "(config-subif)#";
        return dev_name + "(config-if)#";
    }
    if (ctx.mode == "vlan")
        return dev_name + "(config-vlan)#";
    if (ctx.mode == "nacl")
    {
        auto it = dev().acls.find(ctx.acl);
        const bool ext = it == dev().acls.end() || it->second.extended;
        return dev_name + (ext ? "(config-ext-nacl)#" : "(config-std-nacl)#");
    }
    return dev_name + "(config)#";
}

void Session::run()
{
    std::cout << "\n" << dev_name << " - " << dev().model << " (CHALKLINE)\n\n";
    while (true)
    {
        std::string line = read_command_with_history(prompt(), history);
        if (!std::cin && line.empty())
            break;
        const auto w = split_words(line);
        if (w.empty())
            continue;
        if (in_config)
        {
            config_line(line);
            continue;
        }
        if (!exec(line))
            break;
    }
    if (in_config)
        leave_config();
    std::cout << "\nConnection to " << dev_name << " closed.\n";
}

void Session::leave_config()
{
    in_config = false;
    ctx = ConfigContext{};
    if (changed)
    {
        net.log(dev_name, "%SYS-5-CONFIG_I: Configured from console by admin on vty0");
        changed = false;
    }
}

void Session::config_line(const std::string &line)
{
    const auto w = split_words(line);
    if (kw(w, 0, "end", 3) || line == "\x1a")
    {
        leave_config();
        return;
    }
    if (kw(w, 0, "exit", 2) && w.size() == 1)
    {
        if (ctx.mode == "config")
            leave_config();
        else
            ctx = ConfigContext{};
        return;
    }
    if (kw(w, 0, "do", 2) && w.size() > 1)
    {
        exec(line.substr(line.find(w[0]) + w[0].size()));
        return;
    }
    if (w[0] == "?" || w.back() == "?" || (w.size() == 1 && w[0] == "help"))
    {
        help();
        return;
    }
    const std::string err = apply_config(net, dev(), ctx, line, true);
    if (!err.empty())
    {
        if (err.rfind("% Invalid input", 0) == 0)
            std::cout << std::string(prompt().size() + line.find(w[0]), ' ') << "^\n";
        std::cout << err << "\n";
        return;
    }
    changed = true;
    save();
}

bool Session::exec(const std::string &line)
{
    const auto w = split_words(line);
    if (w.empty())
        return true;
    if (w[0] == "?" || w.back() == "?" || (w.size() == 1 && w[0] == "help"))
    {
        help();
        return true;
    }
    if (kw(w, 0, "exit", 2) || kw(w, 0, "logout", 2) || kw(w, 0, "quit", 1))
        return false;
    if (kw(w, 0, "enable", 2))
    {
        priv = true;
        return true;
    }
    if (kw(w, 0, "disable", 4))
    {
        priv = false;
        return true;
    }
    if (kw(w, 0, "show", 2))
    {
        show(w);
        return true;
    }
    if (kw(w, 0, "ping", 2))
    {
        ping(w);
        return true;
    }
    if (kw(w, 0, "traceroute", 3))
    {
        traceroute(w);
        return true;
    }
    if (kw(w, 0, "terminal", 2))
        return true;
    if (!priv)
    {
        std::cout << "% Unknown command or not available in user mode (type 'enable' first).\n";
        return true;
    }
    if (kw(w, 0, "configure", 4))
    {
        if (w.size() > 1 && !kw(w, 1, "terminal", 1))
        {
            invalid();
            return true;
        }
        std::cout << "Enter configuration commands, one per line.  End with CNTL/Z.\n";
        in_config = true;
        ctx = ConfigContext{};
        return true;
    }
    if (kw(w, 0, "write", 2) || (kw(w, 0, "copy", 3) && kw(w, 1, "running-config", 2) && kw(w, 2, "startup-config", 2)))
    {
        save();
        std::cout << "Building configuration...\n[OK]\n";
        return true;
    }
    if (kw(w, 0, "clear", 2))
    {
        if (kw(w, 1, "access-list", 3) && kw(w, 2, "counters", 1))
        {
            if (w.size() > 3)
                dev().hits.erase(w[3]);
            else
                dev().hits.clear();
            net.save_counters(dev_name);
            return true;
        }
        if (kw(w, 1, "logging", 3))
        {
            std::cout << "Clear logging buffer [confirm]\n";
            std::ofstream(NET_DIR + "/" + dev_name + ".log", std::ios::trunc);
            return true;
        }
        invalid();
        return true;
    }
    invalid();
    return true;
}

void Session::help()
{
    if (!in_config)
    {
        std::cout << "Exec commands:\n"
                     "  enable / disable        enter / leave privileged mode\n"
                     "  configure terminal      enter configuration mode\n"
                     "  show ...                running-config, ip interface brief, interfaces status|trunk, vlan brief,\n"
                     "                          mac address-table, ip route, ip arp, access-lists, cdp neighbors,\n"
                     "                          logging, version, clock\n"
                     "  ping <ip>               traceroute <ip>\n"
                     "  clear access-list counters [acl]   clear logging\n"
                     "  write memory            exit\n";
        return;
    }
    if (ctx.mode == "if")
        std::cout << "Interface configuration commands:\n"
                     "  description <text>                  shutdown / no shutdown\n"
                     "  switchport mode access|trunk        switchport access vlan <n>\n"
                     "  switchport trunk allowed vlan <list>|add <list>|remove <list>\n"
                     "  switchport trunk native vlan <n>    no switchport (routed port)\n"
                     "  ip address <ip> <mask>              ip access-group <acl> in|out\n"
                     "  encapsulation dot1Q <vlan>          (subinterfaces, e.g. Gi0/0/0.10)\n"
                     "  exit / end / do <exec command>\n";
    else if (ctx.mode == "vlan")
        std::cout << "VLAN configuration commands:\n  name <name>\n  exit / end\n";
    else if (ctx.mode == "nacl")
        std::cout << "Access list entry commands:\n"
                     "  [seq] permit|deny <protocol> <source> [port] <destination> [port] [established] [log]\n"
                     "  [seq] permit|deny <source> [log]      (standard ACLs)\n"
                     "  remark <text>   no <seq>   exit / end\n"
                     "  addresses: any | host <ip> | <ip> <wildcard>   ports: eq|neq|lt|gt <port>, range <a> <b>\n";
    else
        std::cout << "Configure commands:\n"
                     "  interface <name>                    interface range gi1/0/1 - 12\n"
                     "  vlan <id>[,<id>-<id>]               ip routing (switches)\n"
                     "  ip route <net> <mask> <next-hop>|<interface>\n"
                     "  ip default-gateway <ip>             (layer 2 switches)\n"
                     "  access-list <1-99|100-199> permit|deny ...\n"
                     "  ip access-list standard|extended <name>\n"
                     "  no <command>   do <exec command>   exit / end\n";
}

// ---- show ---------------------------------------------------------------------

void Session::show(const std::vector<std::string> &w)
{
    if (w.size() < 2)
    {
        std::cout << "% Type \"show ?\" for a list of subcommands\n";
        return;
    }
    if (kw(w, 1, "running-config", 2) || kw(w, 1, "startup-config", 3))
    {
        if (!priv)
            return invalid();
        if (w.size() >= 4 && kw(w, 2, "interface", 3))
        {
            std::string joined;
            for (size_t k = 3; k < w.size(); ++k)
                joined += w[k];
            const std::string c = canonical_if(joined);
            const std::string cfg = running_config(net, dev());
            const auto pos = c.empty() ? std::string::npos : cfg.find("interface " + c + "\n");
            if (pos == std::string::npos)
                return invalid();
            std::cout << "Building configuration...\n\n";
            std::cout << cfg.substr(pos, cfg.find("!\n", pos) + 2 - pos) << "end\n\n";
            return;
        }
        std::cout << running_config(net, dev()) << "\n";
        return;
    }
    if (kw(w, 1, "ip", 2) && kw(w, 2, "interface", 3) && kw(w, 3, "brief", 1))
        return show_ip_int_brief();
    if (kw(w, 1, "interfaces", 3) && kw(w, 2, "status", 2))
        return show_int_status();
    if (kw(w, 1, "interfaces", 3) && kw(w, 2, "trunk", 1))
        return show_int_trunk();
    if (kw(w, 1, "vlan", 2))
        return show_vlan();
    if (kw(w, 1, "mac", 2) && kw(w, 2, "address-table", 1))
        return show_mac(w);
    if (kw(w, 1, "ip", 2) && kw(w, 2, "route", 2))
        return show_ip_route();
    if ((kw(w, 1, "ip", 2) && kw(w, 2, "arp", 2)) || kw(w, 1, "arp", 2))
        return show_arp();
    if (kw(w, 1, "access-lists", 3) || (kw(w, 1, "ip", 2) && kw(w, 2, "access-lists", 3)))
    {
        const size_t k = kw(w, 1, "ip", 2) ? 3 : 2;
        return show_acls(k < w.size() ? w[k] : "");
    }
    if (kw(w, 1, "cdp", 2) && kw(w, 2, "neighbors", 1))
        return show_cdp();
    if (kw(w, 1, "logging", 3))
        return show_logging();
    if (kw(w, 1, "version", 3))
        return show_version();
    if (kw(w, 1, "clock", 2))
    {
        std::cout << clock_string() << "\n";
        return;
    }
    invalid();
}

void Session::show_ip_int_brief()
{
    const Device &d = dev();
    std::cout << "Interface              IP-Address      OK? Method Status                Protocol\n";
    for (const auto &i : d.ifs)
    {
        const bool admin = net.if_admin_up(d, i);
        const bool up = net.if_up(d, i);
        const std::string status = !admin ? "administratively down" : (up || (!i.parent.empty() && up)) ? "up" : "down";
        std::cout << pad(i.name, 23) << pad(i.ip ? ip_str(i.ip) : "unassigned", 16) << "YES "
                  << pad(i.ip ? "manual" : "unset", 7) << pad(status, 22) << (up ? "up" : "down") << "\n";
    }
}

void Session::show_int_status()
{
    const Device &d = dev();
    if (d.type != "switch")
        return invalid();
    std::cout << "\nPort         Name               Status       Vlan       Duplex  Speed Type\n";
    for (const auto &i : d.ifs)
    {
        if (i.svi_vlan || !i.parent.empty())
            continue;
        const bool up = net.port_up(d.name, i.name);
        const std::string status = i.shutdown ? "disabled" : up ? "connected" : "notconnect";
        const std::string vlan = !i.switchport ? "routed" : i.trunk ? "trunk" : std::to_string(i.access_vlan);
        const bool ten = i.name.rfind("Ten", 0) == 0;
        std::cout << pad(short_if(i.name), 13) << pad(i.description.substr(0, 18), 19) << pad(status, 13)
                  << pad(vlan, 11) << (up ? "a-full" : "  auto") << " " << (up ? (ten ? "a-10G " : "a-1000") : "  auto")
                  << " " << (ten ? "SFP-10GBase-SR" : "10/100/1000BaseTX") << "\n";
    }
    std::cout << "\n";
}

static std::string vlan_list_str(const std::vector<int> &v)
{
    std::string out;
    for (size_t k = 0; k < v.size();)
    {
        size_t j = k;
        while (j + 1 < v.size() && v[j + 1] == v[j] + 1)
            ++j;
        if (!out.empty())
            out += ",";
        out += std::to_string(v[k]);
        if (j > k)
            out += "-" + std::to_string(v[j]);
        k = j + 1;
    }
    return out.empty() ? "none" : out;
}

void Session::show_int_trunk()
{
    const Device &d = dev();
    std::vector<const Interface *> trunks;
    for (const auto &i : d.ifs)
        if (i.switchport && i.trunk && net.port_up(d.name, i.name))
            trunks.push_back(&i);
    if (trunks.empty())
        return;
    std::cout << "\nPort        Mode             Encapsulation  Status        Native vlan\n";
    for (auto *i : trunks)
        std::cout << pad(short_if(i->name), 12) << pad("on", 17) << pad("802.1q", 15) << pad("trunking", 14)
                  << i->native_vlan << "\n";
    std::cout << "\nPort        Vlans allowed on trunk\n";
    for (auto *i : trunks)
    {
        std::vector<int> v(i->allowed.begin(), i->allowed.end());
        std::cout << pad(short_if(i->name), 12) << (i->allowed_all ? "1-4094" : vlan_list_str(v)) << "\n";
    }
    std::cout << "\nPort        Vlans allowed and active in management domain\n";
    for (auto *i : trunks)
    {
        std::vector<int> v;
        for (const auto &[id, n] : d.vlans)
            if (i->carries(id))
                v.push_back(id);
        std::cout << pad(short_if(i->name), 12) << vlan_list_str(v) << "\n";
    }
    std::cout << "\nPort        Vlans in spanning tree forwarding state and not pruned\n";
    for (auto *i : trunks)
    {
        std::vector<int> v;
        for (const auto &[id, n] : d.vlans)
            if (i->carries(id))
                v.push_back(id);
        std::cout << pad(short_if(i->name), 12) << vlan_list_str(v) << "\n";
    }
    std::cout << "\n";
}

void Session::show_vlan()
{
    const Device &d = dev();
    if (d.type != "switch")
        return invalid();
    std::cout << "\nVLAN Name                             Status    Ports\n"
                 "---- -------------------------------- --------- -------------------------------\n";
    auto row = [](const std::string &id, const std::string &name, const std::string &status,
                  const std::vector<std::string> &ports) {
        std::string first = pad(id, 5) + pad(name, 33) + pad(status, 10);
        std::string line = first;
        bool any = false;
        for (const auto &p : ports)
        {
            const std::string add = (any ? ", " : "") + p;
            if (line.size() + add.size() > 78)
            {
                std::cout << line << (any ? "," : "") << "\n";
                line = std::string(48, ' ') + p;
            }
            else
                line += add;
            any = true;
        }
        std::cout << line << "\n";
    };
    for (const auto &[id, name] : d.vlans)
    {
        std::vector<std::string> ports;
        for (const auto &i : d.ifs)
            if (i.switchport && !i.trunk && i.access_vlan == id)
                ports.push_back(short_if(i.name));
        row(std::to_string(id), name, "active", ports);
    }
    row("1002", "fddi-default", "act/unsup", {});
    row("1003", "token-ring-default", "act/unsup", {});
    row("1004", "fddinet-default", "act/unsup", {});
    row("1005", "trnet-default", "act/unsup", {});
    std::cout << "\n";
}

void Session::show_mac(const std::vector<std::string> &w)
{
    const Device &d = dev();
    if (d.type != "switch")
        return invalid();
    int vlan = 0;
    std::string port, mac;
    for (size_t k = 3; k + 1 < w.size(); ++k)
    {
        if (kw(w, k, "vlan", 1))
            vlan = std::atoi(w[k + 1].c_str());
        else if (kw(w, k, "interface", 1))
        {
            std::string joined;
            for (size_t j = k + 1; j < w.size(); ++j)
                joined += w[j];
            port = short_if(canonical_if(joined));
        }
        else if (kw(w, k, "address", 1))
            mac = lower(w[k + 1]);
    }
    std::cout << "          Mac Address Table\n-------------------------------------------\n\n"
                 "Vlan    Mac Address       Type        Ports\n"
                 "----    -----------       --------    -----\n";
    int n = 0;
    for (const auto &e : net.mac_table(dev_name))
    {
        if ((vlan && e.vlan != vlan) || (!port.empty() && e.port != port) || (!mac.empty() && e.mac != mac))
            continue;
        std::cout << std::right << std::setw(4) << e.vlan << std::left << "    " << pad(e.mac, 18) << pad("DYNAMIC", 12)
                  << e.port << "\n";
        ++n;
    }
    std::cout << "Total Mac Addresses for this criterion: " << n << "\n";
}

void Session::show_ip_route()
{
    const Device &d = dev();
    const auto rt = net.routing_table(dev_name);
    if (!d.routes_packets())
    {
        if (d.default_gateway)
            std::cout << "Default gateway is " << ip_str(d.default_gateway) << "\n\n";
        std::cout << "Host               Gateway           Last Use    Total Uses  Interface\n"
                     "ICMP redirect cache is empty\n";
        return;
    }
    std::cout << "Codes: L - local, C - connected, S - static, R - RIP, M - mobile, B - BGP\n"
                 "       D - EIGRP, EX - EIGRP external, O - OSPF, IA - OSPF inter area\n"
                 "       N1 - OSPF NSSA external type 1, N2 - OSPF NSSA external type 2\n"
                 "       E1 - OSPF external type 1, E2 - OSPF external type 2\n"
                 "       i - IS-IS, su - IS-IS summary, L1 - IS-IS level-1, L2 - IS-IS level-2\n"
                 "       * - candidate default, U - per-user static route, o - ODR\n\n";
    const Network::Route *def = nullptr;
    for (const auto &r : rt)
        if (r.mask == 0 && (!def || r.distance < def->distance))
            def = &r;
    if (def)
        std::cout << "Gateway of last resort is " << ip_str(def->next_hop) << " to network 0.0.0.0\n\n";
    else
        std::cout << "Gateway of last resort is not set\n\n";
    if (def)
        std::cout << "S*    0.0.0.0/0 [" << def->distance << "/0] via " << ip_str(def->next_hop) << "\n";

    // group by classful network, like IOS
    auto classful = [](uint32_t ip) -> std::pair<uint32_t, int> {
        if ((ip >> 31) == 0)
            return {ip & 0xFF000000u, 8};
        if ((ip >> 30) == 2)
            return {ip & 0xFFFF0000u, 16};
        return {ip & 0xFFFFFF00u, 24};
    };
    std::vector<Network::Route> rest;
    for (const auto &r : rt)
        if (r.mask != 0)
            rest.push_back(r);
    std::sort(rest.begin(), rest.end(), [](const Network::Route &a, const Network::Route &b) {
        return a.net != b.net ? a.net < b.net : a.mask < b.mask;
    });
    std::map<uint32_t, std::vector<Network::Route>> groups;
    std::map<uint32_t, int> group_len;
    for (const auto &r : rest)
    {
        auto [major, len] = classful(r.net);
        groups[major].push_back(r);
        group_len[major] = len;
    }
    for (const auto &[major, routes] : groups)
    {
        std::set<uint32_t> masks;
        for (const auto &r : routes)
            masks.insert(r.mask);
        std::cout << "      " << ip_str(major) << "/" << group_len[major] << " is "
                  << (masks.size() > 1 ? "variably subnetted, " : "subnetted, ") << routes.size()
                  << (routes.size() == 1 ? " subnet" : " subnets");
        if (masks.size() > 1)
            std::cout << ", " << masks.size() << " masks";
        std::cout << "\n";
        for (const auto &r : routes)
        {
            const std::string pfx = ip_str(r.net) + "/" + std::to_string(mask_to_prefix(r.mask));
            std::cout << r.code << std::string(8, ' ') << pfx;
            if (r.code == 'S')
                std::cout << " [" << r.distance << "/0] via " << ip_str(r.next_hop) << "\n";
            else
                std::cout << " is directly connected, " << r.out_if << "\n";
        }
    }
}

void Session::show_arp()
{
    std::cout << "Protocol  Address          Age (min)  Hardware Addr   Type   Interface\n";
    for (const auto &own : net.l3_interfaces(dev_name))
    {
        for (const auto &e : net.segment(dev_name, own.ifname))
        {
            const bool self = e.node == dev_name;
            std::cout << "Internet  " << pad(ip_str(e.ip), 17) << std::right << std::setw(9)
                      << (self ? "-" : std::to_string(1 + (e.ip % 13))) << std::left << "   " << pad(e.mac, 16)
                      << "ARPA   " << own.ifname << "\n";
        }
    }
}

void Session::show_acls(const std::string &only)
{
    Device &d = dev();
    for (const auto &[name, acl] : d.acls)
    {
        if (!only.empty() && name != only)
            continue;
        std::cout << (acl.extended ? "Extended" : "Standard") << " IP access list " << name << "\n";
        for (const auto &e : acl.entries)
        {
            if (e.remark)
                continue;
            std::cout << "    " << e.seq << " " << e.show_text();
            const long long h = d.hits.count(name) && d.hits[name].count(e.seq) ? d.hits[name][e.seq] : 0;
            if (h)
                std::cout << " (" << h << (h == 1 ? " match)" : " matches)");
            std::cout << "\n";
        }
    }
}

void Session::show_cdp()
{
    const Device &d = dev();
    std::cout << "Capability Codes: R - Router, T - Trans Bridge, B - Source Route Bridge\n"
                 "                  S - Switch, H - Host, I - IGMP, r - Repeater, P - Phone,\n"
                 "                  D - Remote, C - CVTA, M - Two-port Mac Relay\n\n"
                 "Device ID        Local Intrfce     Holdtme    Capability  Platform  Port ID\n";
    int n = 0;
    for (const auto &i : d.ifs)
    {
        if (!net.port_up(d.name, i.name))
            continue;
        const auto p = net.peer(d.name, i.name);
        const Device *pd = net.devices.count(p.first) ? &net.devices.at(p.first) : nullptr;
        if (!pd)
            continue;
        const std::string cap = pd->type == "router" ? "R B S I" : pd->ip_routing ? "R S I" : "S I";
        std::cout << pad(pd->name, 17) << pad(cdp_if(i.name), 18) << pad(std::to_string(120 + (n * 17) % 60), 11)
                  << pad(cap, 12) << pad(pd->model.substr(0, 9), 10) << cdp_if(p.second) << "\n";
        ++n;
    }
    std::cout << "\nTotal cdp entries displayed : " << n << "\n";
}

void Session::show_logging()
{
    std::vector<std::string> lines;
    {
        std::ifstream f(NET_DIR + "/" + dev_name + ".log");
        std::string l;
        while (std::getline(f, l))
            lines.push_back(l);
    }
    std::cout << "Syslog logging: enabled (0 messages dropped, 0 messages rate-limited, 0 flushes, 0 overruns, "
                 "xml disabled, filtering disabled)\n\n"
                 "No Active Message Discriminator.\n\n"
                 "    Console logging: level debugging, "
              << lines.size()
              << " messages logged, xml disabled,\n"
                 "                     filtering disabled\n"
                 "    Buffer logging:  level debugging, "
              << lines.size()
              << " messages logged, xml disabled,\n"
                 "                    filtering disabled\n"
                 "    Trap logging: level informational, "
              << lines.size() << " message lines logged\n\nLog Buffer (102400 bytes):\n\n";
    for (const auto &l : lines)
        std::cout << l << "\n";
}

void Session::show_version()
{
    const Device &d = dev();
    const bool sw = d.type == "switch";
    std::cout << "Cisco IOS XE Software, Version 17.09.04a\n"
              << "Cisco IOS Software [Cupertino], "
              << (sw ? "Catalyst L3 Switch Software (CAT9K_IOSXE)" : "c8000be Software (X86_64_LINUX_IOSD-UNIVERSALK9-M)")
              << ", Version 17.9.4a, RELEASE SOFTWARE (fc3)\n"
                 "Technical Support: http://www.cisco.com/techsupport\n"
                 "Copyright (c) 1986-2023 by Cisco Systems, Inc.\n\n"
              << d.name << " uptime is 12 days, 4 hours, 37 minutes\n"
              << "System image file is \"flash:" << (sw ? "cat9k_iosxe.17.09.04a.SPA.bin" : "c8000be-universalk9.17.09.04a.SPA.bin")
              << "\"\n\ncisco " << d.model << " (X86) processor with 1331521K/6147K bytes of memory.\n"
              << d.ifs.size() << " interfaces\n\n"
              << "Base Ethernet MAC Address          : " << d.mac_for("Vlan1") << "\n"
              << "Model Number                       : " << d.model << "\n"
              << "System Serial Number               : FOC" << (std::hash<std::string>{}(d.name) % 90000000 + 10000000)
              << "\n\nConfiguration register is 0x102\n\n";
}

// ---- ping / traceroute ----------------------------------------------------------

void Session::ping(const std::vector<std::string> &w)
{
    uint32_t dst;
    if (w.size() < 2 || !parse_ip(w[1], dst))
    {
        std::cout << "% Unrecognized host or address, or protocol not running.\n";
        return;
    }
    std::cout << "Type escape sequence to abort.\nSending 5, 100-byte ICMP Echos to " << ip_str(dst)
              << ", timeout is 2 seconds:\n";
    const auto rt = net.routing_table(dev_name);
    const Network::Route *r = lpm(rt, dst);
    uint32_t src = 0;
    for (const auto &e : net.l3_interfaces(dev_name))
        if (r && e.ifname == r->out_if)
            src = e.ip;
    bool ok = false, unreach = false;
    if (r && src)
    {
        Network::Packet p;
        p.src = src;
        p.dst = dst;
        const auto res = net.send(dev_name, p, 5);
        if (res.delivered)
        {
            Network::Packet back;
            back.src = dst;
            back.dst = src;
            back.icmp_type = 0;
            back.reply = true;
            ok = net.send(res.dst_node, back, 5).delivered;
        }
        else
            unreach = res.fail == "acl" || res.fail == "net-unreachable";
    }
    std::cout << (ok ? "!!!!!" : unreach ? "U.U.U" : ".....") << "\n";
    if (ok)
        std::cout << "Success rate is 100 percent (5/5), round-trip min/avg/max = 1/1/2 ms\n";
    else
        std::cout << "Success rate is 0 percent (0/5)\n";
}

void Session::traceroute(const std::vector<std::string> &w)
{
    uint32_t dst;
    if (w.size() < 2 || !parse_ip(w[1], dst))
    {
        std::cout << "% Unrecognized host or address, or protocol not running.\n";
        return;
    }
    std::cout << "Type escape sequence to abort.\nTracing the route to " << ip_str(dst)
              << "\nVRF info: (vrf in name/id, vrf out name/id)\n";
    const auto rt = net.routing_table(dev_name);
    const Network::Route *r = lpm(rt, dst);
    uint32_t src = 0;
    for (const auto &e : net.l3_interfaces(dev_name))
        if (r && e.ifname == r->out_if)
            src = e.ip;
    Network::Packet p;
    p.src = src;
    p.dst = dst;
    p.proto = "udp";
    p.sport = 49152 + static_cast<int>(dst % 1000);
    p.dport = 33434;
    Network::Result res;
    if (r && src)
        res = net.send(dev_name, p, 3);
    int n = 0;
    for (const auto &h : res.hops)
    {
        ++n;
        std::cout << "  " << n << " " << ip_str(h.ip) << " " << n << " msec " << n << " msec " << n + 1 << " msec\n";
    }
    if (!res.delivered)
        for (int k = 0; k < 3; ++k)
            std::cout << "  " << ++n << "  *  *  * \n";
}

} // namespace

void run_console(Network &net, const std::string &name)
{
    Session s(net, name);
    s.run();
}

} // namespace netsim
