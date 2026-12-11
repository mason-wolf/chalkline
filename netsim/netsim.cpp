// Top-level (> prompt) network commands and the network side of the Windows hosts.

#include "netsim.h"
#include "model.h"
#include "../fs/vfs.h"
#include "../domain/domain_commands.h"
#include "../events/handle_get_security_events.h"

#include <algorithm>
#include <cctype>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iomanip>
#include <iostream>
#include <sstream>

namespace fs = std::filesystem;

namespace netsim {

// One in-memory copy of the network per run; every change is written straight to disk.
Network &shared()
{
    static Network net;
    static bool loaded = false;
    if (!loaded)
    {
        net.load();
        loaded = true;
    }
    return net;
}

namespace {

bool valid_name(const std::string &n)
{
    if (n.empty() || n[0] == '.')
        return false;
    for (unsigned char c : n)
        if (!(std::isalnum(c) || c == '-' || c == '_' || c == '.'))
            return false;
    return true;
}

bool is_host(const std::string &n)
{
    return valid_name(n) && vfs::exists("devices/" + n);
}

std::string legacy_ip(const std::string &host)
{
    return machine_role(host) == "dc" ? "192.168.10.5" : "192.168.10.10";
}

std::vector<std::string> file_lines(const std::string &path)
{
    std::vector<std::string> out;
    std::ifstream f(vfs::read_path(path));
    std::string l;
    while (std::getline(f, l))
    {
        if (!l.empty() && l.back() == '\r')
            l.pop_back();
        out.push_back(l);
    }
    return out;
}

void write_file_lines(const std::string &path, const std::vector<std::string> &lines)
{
    std::ofstream f(vfs::write_path(path));
    for (const auto &l : lines)
        f << l << "\n";
}

void replace_in_file(const std::string &path, const std::string &from, const std::string &to)
{
    if (from == to || !vfs::exists(path))
        return;
    auto lines = file_lines(path);
    bool hit = false;
    for (auto &l : lines)
        for (size_t p = l.find(from); p != std::string::npos; p = l.find(from, p + to.size()))
        {
            // whole address only: 10.0.10.1 must not match inside 10.0.10.11
            const size_t e = p + from.size();
            if ((p > 0 && (std::isdigit(static_cast<unsigned char>(l[p - 1])) || l[p - 1] == '.')) ||
                (e < l.size() && (std::isdigit(static_cast<unsigned char>(l[e])))))
            {
                p += 1;
                continue;
            }
            l.replace(p, from.size(), to);
            hit = true;
        }
    if (hit)
        write_file_lines(path, lines);
}

// Rewrites a host's ipconfig/systeminfo/netstat to match its addressing.
// addr == nullptr means the cable is unplugged.
void update_host_files(const std::string &host, const std::string &old_ip, const HostAddr *addr)
{
    const std::string root = "devices/" + host;
    std::string suffix;
    for (const auto &l : file_lines(root + "/ipconfig.txt"))
        if (l.find("Connection-specific DNS Suffix") != std::string::npos)
            suffix = l.substr(l.find(':') + 1);
    if (!suffix.empty() && suffix[0] == ' ')
        suffix = suffix.substr(1);

    std::vector<std::string> ip = {"Windows IP Configuration", "", "Ethernet adapter Ethernet:", ""};
    if (!addr)
    {
        ip.push_back("   Media State . . . . . . . . . . . : Media disconnected");
        ip.push_back("   Connection-specific DNS Suffix  . : " + suffix);
    }
    else
    {
        ip.push_back("   Connection-specific DNS Suffix  . : " + suffix);
        if (addr->method == "apipa")
            ip.push_back("   Autoconfiguration IPv4 Address. . : " + ip_str(addr->ip));
        else
            ip.push_back("   IPv4 Address. . . . . . . . . . . : " + ip_str(addr->ip));
        ip.push_back("   Subnet Mask . . . . . . . . . . . : " + ip_str(addr->mask));
        ip.push_back("   Default Gateway . . . . . . . . . : " + (addr->gw ? ip_str(addr->gw) : std::string()));
    }
    write_file_lines(root + "/ipconfig.txt", ip);
    if (!addr)
        return;

    replace_in_file(root + "/systeminfo.txt", old_ip, ip_str(addr->ip));
    replace_in_file(root + "/netstat.txt", old_ip, ip_str(addr->ip));
    {
        // re-align the columns (addresses change length)
        auto ns = file_lines(root + "/netstat.txt");
        for (auto &l : ns)
        {
            const auto w = split_words(l);
            auto padto = [](const std::string &x, size_t n) { return x.size() >= n ? x + " " : x + std::string(n - x.size(), ' '); };
            if (w.size() == 5 && w[0] == "TCP")
                l = "TCP  " + padto(w[1], 23) + padto(w[2], 23) + padto(w[3], 16) + w[4];
            else if (w.size() == 4 && w[0] == "UDP")
                l = "UDP  " + padto(w[1], 23) + padto(w[2], 39) + w[3];
        }
        write_file_lines(root + "/netstat.txt", ns);
    }
    auto si = file_lines(root + "/systeminfo.txt");
    bool changed = false;
    for (auto &l : si)
    {
        if (l.find("DHCP Enabled:") != std::string::npos)
        {
            l = "                                DHCP Enabled:    " + std::string(addr->method == "dhcp" ? "Yes" : "No");
            changed = true;
        }
        else if (l.find("DHCP Server:") != std::string::npos)
        {
            l = "                                DHCP Server:     " +
                (addr->method == "dhcp" && addr->gw ? ip_str(addr->gw) : std::string("N/A"));
            changed = true;
        }
    }
    if (changed)
        write_file_lines(root + "/systeminfo.txt", si);
}

std::string current_file_ip(const Network &net, const std::string &host)
{
    auto it = net.hosts.find(host);
    return it != net.hosts.end() ? ip_str(it->second.ip) : legacy_ip(host);
}

void set_host_addr(Network &net, const std::string &host, const HostAddr &a)
{
    const std::string old = current_file_ip(net, host);
    const bool is_new = !net.hosts.count(host);
    net.set_host(host, a);
    if (is_new)
        net.append_host(host); // big networks: don't rewrite the whole file for each new host
    else
        net.save_hosts();
    update_host_files(host, old, &a);
}

// DHCP-like: the gateway on the host's VLAN/segment hands out the next free address.
std::string dhcp(Network &net, const std::string &host)
{
    if (!net.port_up(host, HOST_PORT))
        return "";
    std::vector<Endpoint> gws;
    for (const auto &e : net.segment(host, HOST_PORT, false))
        if (!e.host)
            gws.push_back(e);
    std::sort(gws.begin(), gws.end(), [](const Endpoint &a, const Endpoint &b) { return a.ip < b.ip; });
    HostAddr a;
    if (!gws.empty())
    {
        const Endpoint &g = gws.front();
        std::set<uint32_t> dev_ips;
        for (const auto &[n, d] : net.devices)
            for (const auto &i : d.ifs)
                if (i.ip)
                    dev_ips.insert(i.ip);
        const auto self = net.hosts.find(host);
        auto used_set = [&](uint32_t ip) {
            if (dev_ips.count(ip))
                return true;
            const size_t n = net.host_ips.count(ip);
            const bool mine = self != net.hosts.end() && self->second.ip == ip;
            return n > (mine ? 1u : 0u);
        };
        struct Used { std::function<bool(uint32_t)> f; size_t count(uint32_t ip) const { return f(ip) ? 1 : 0; } } used{used_set};
        const uint32_t netw = g.ip & g.mask, bcast = netw | ~g.mask;
        const uint32_t size = bcast - netw;
        auto prev = net.hosts.find(host);
        // keep the previous lease if it still fits
        if (prev != net.hosts.end() && (prev->second.ip & g.mask) == netw && prev->second.ip != netw &&
            prev->second.ip != bcast && !used.count(prev->second.ip) && prev->second.method != "static")
            a.ip = prev->second.ip;
        for (uint32_t c = netw + (size >= 32 ? 11 : 1); !a.ip && c < bcast; ++c)
            if (!used.count(c))
                a.ip = c;
        if (a.ip)
        {
            a.mask = g.mask;
            a.gw = g.ip;
            a.method = "dhcp";
        }
    }
    if (!a.ip)
    {
        const size_t h = std::hash<std::string>{}(host);
        a.ip = (169u << 24) | (254u << 16) | (static_cast<uint32_t>(1 + h % 254) << 8) | static_cast<uint32_t>(1 + (h >> 8) % 254);
        a.mask = prefix_to_mask(16);
        a.method = "apipa";
    }
    set_host_addr(net, host, a);
    return ip_str(a.ip) + "/" + std::to_string(mask_to_prefix(a.mask)) +
           (a.gw ? " (gateway " + ip_str(a.gw) + ")" : " (no DHCP server answered: APIPA address)");
}

std::string free_port(const Network &net, const Device &d)
{
    for (const auto &i : d.ifs)
        if (i.svi_vlan == 0 && i.parent.empty() && !net.linked(d.name, i.name))
            return i.name;
    return "";
}

void log_link(Network &net, const std::string &node, const std::string &port, bool up)
{
    Device *d = net.device(node);
    if (!d)
        return;
    const Interface *i = d->find_if(port);
    if (!i || i->shutdown)
        return;
    net.log(node, "%LINK-3-UPDOWN: Interface " + port + ", changed state to " + (up ? "up" : "down"));
    net.log(node, "%LINEPROTO-5-UPDOWN: Line protocol on Interface " + port + ", changed state to " + (up ? "up" : "down"));
}

void cmd_add(Network &net, const std::vector<std::string> &w)
{
    const std::string type = w[1];
    if (w.size() < 3 || w.size() > 4)
    {
        std::cout << "usage: add " << type << " <name> [model]   (see: show models)\n";
        return;
    }
    const std::string name = w[2];
    const std::string model = w.size() == 4 ? w[3] : (type == "switch" ? "C9300-24T" : "C8300-1N1S-6T");
    const Model *m = find_model(model);
    if (!m || m->type != type)
    {
        std::cout << "unknown " << type << " model '" << model << "' (see: show models)\n";
        return;
    }
    if (!valid_name(name))
    {
        std::cout << "invalid name '" << name << "' (use letters, digits, '-', '_' or '.')\n";
        return;
    }
    if (net.device(name) || is_host(name))
    {
        std::cout << "'" << name << "' already exists\n";
        return;
    }
    net.devices[name] = make_device(name, type, m->name);
    net.save_device(name);
    net.log(name, "%SYS-5-RESTART: System restarted --");
    std::cout << type << " '" << name << "' added (" << m->name << ", " << m->ports.size() << " ports: "
              << short_if(m->ports.front()) << " - " << short_if(m->ports.back()) << ")\n";
}

void cmd_remove(Network &net, const std::vector<std::string> &w)
{
    if (w.size() != 3)
    {
        std::cout << "usage: remove " << w[1] << " <name>\n";
        return;
    }
    Device *d = net.device(w[2]);
    if (!d || d->type != w[1])
    {
        std::cout << w[1] << " '" << w[2] << "' does not exist\n";
        return;
    }
    std::vector<std::string> unplugged_hosts;
    for (const auto &i : d->ifs)
    {
        const auto p = net.peer(d->name, i.name);
        if (p.first.empty())
            continue;
        log_link(net, p.first, p.second, false);
        if (!net.device(p.first))
            unplugged_hosts.push_back(p.first);
        net.disconnect(d->name, i.name);
    }
    const std::string name = d->name;
    net.devices.erase(name);
    net.save_device(name);
    net.save_links();
    for (const auto &h : unplugged_hosts)
        update_host_files(h, current_file_ip(net, h), nullptr);
    std::cout << w[1] << " '" << name << "' removed\n";
}

void cmd_connect(Network &net, const std::vector<std::string> &w)
{
    // connect <a> [port] <b> [port]
    size_t k = 1;
    auto take = [&](std::string &node, std::string &port) -> bool {
        if (k >= w.size())
            return false;
        node = w[k++];
        if (Device *d = net.device(node))
        {
            if (k < w.size() && !net.device(w[k]) && !is_host(w[k]))
            {
                std::string joined = w[k];
                // allow "gi 1/0/1"
                if (canonical_if(joined).empty() && k + 1 < w.size())
                    joined += w[k + 1], ++k;
                port = canonical_if(joined);
                ++k;
                if (port.empty() || !d->find_if(port) || d->find_if(port)->svi_vlan || !d->find_if(port)->parent.empty())
                {
                    std::cout << node << " (" << d->model << ") has no port '" << w[k - 1] << "'\n";
                    node.clear();
                    return true;
                }
            }
            else
                port = free_port(net, *d);
            return true;
        }
        if (is_host(node))
        {
            port = HOST_PORT;
            return true;
        }
        std::cout << "'" << node << "' does not exist\n";
        node.clear();
        return true;
    };
    std::string a, ap, b, bp;
    if (!take(a, ap) || !take(b, bp) || k != w.size())
    {
        std::cout << "usage: connect <machine|device> [port] <device> [port]   e.g. connect ws01 sw01 gi1/0/1\n";
        return;
    }
    if (a.empty() || b.empty())
        return;
    if (a == b)
    {
        std::cout << "can't connect " << a << " to itself\n";
        return;
    }
    if (!net.device(a) && !net.device(b))
    {
        std::cout << "connect a machine to a switch or router, not to another machine\n";
        return;
    }
    for (auto [n, p] : {std::pair{a, ap}, std::pair{b, bp}})
    {
        if (p.empty())
        {
            std::cout << n << " has no free ports\n";
            return;
        }
        const auto peer = net.peer(n, p);
        if (!peer.first.empty())
        {
            std::cout << n << (p == HOST_PORT ? "" : " " + short_if(p)) << " is already connected to " << peer.first
                      << (peer.second == HOST_PORT ? "" : " " + short_if(peer.second)) << " (disconnect it first)\n";
            return;
        }
    }
    net.connect(a, ap, b, bp);
    net.append_link(a, ap, b, bp);
    const bool up = net.port_up(a, ap);
    if (up)
    {
        log_link(net, a, ap, true);
        log_link(net, b, bp, true);
    }
    auto label = [](const std::string &n, const std::string &p) { return p == HOST_PORT ? n : n + " " + short_if(p); };
    std::cout << "connected " << label(a, ap) << " <-> " << label(b, bp);
    if (!up)
        std::cout << "  (link is down: a port is shut down; routers start with ports shut, use 'no shutdown')";
    std::cout << "\n";
    for (const auto &h : {a, b})
    {
        if (net.device(h))
            continue;
        const auto prev = net.hosts.find(h);
        if (prev != net.hosts.end() && prev->second.method == "static")
        {
            set_host_addr(net, h, prev->second);
            std::cout << h << " keeps its static address " << ip_str(prev->second.ip) << "\n";
        }
        else if (up)
            std::cout << h << " got " << dhcp(net, h) << "\n";
    }
}

void cmd_disconnect(Network &net, const std::vector<std::string> &w)
{
    if (w.size() < 2)
    {
        std::cout << "usage: disconnect <machine>   or   disconnect <device> <port>\n";
        return;
    }
    std::string node = w[1], port;
    if (Device *d = net.device(node))
    {
        std::string joined;
        for (size_t k = 2; k < w.size(); ++k)
            joined += w[k];
        port = canonical_if(joined);
        if (port.empty() || !d->find_if(port))
        {
            std::cout << "usage: disconnect " << node << " <port>\n";
            return;
        }
    }
    else if (is_host(node))
        port = HOST_PORT;
    else
    {
        std::cout << "'" << node << "' does not exist\n";
        return;
    }
    const auto p = net.peer(node, port);
    if (p.first.empty())
    {
        std::cout << node << (port == HOST_PORT ? "" : " " + short_if(port)) << " is not connected\n";
        return;
    }
    log_link(net, node, port, false);
    log_link(net, p.first, p.second, false);
    net.disconnect(node, port);
    net.save_links();
    for (const auto &h : {node, p.first})
        if (!net.device(h))
            update_host_files(h, current_file_ip(net, h), nullptr);
    std::cout << "disconnected " << node << " from " << p.first << "\n";
}

bool parse_cidr(const std::vector<std::string> &w, size_t &k, uint32_t &ip, uint32_t &mask)
{
    if (k >= w.size())
        return false;
    const auto slash = w[k].find('/');
    if (slash != std::string::npos)
    {
        const std::string len = w[k].substr(slash + 1);
        if (!parse_ip(w[k].substr(0, slash), ip) || len.empty() || len.size() > 2 ||
            !std::all_of(len.begin(), len.end(), ::isdigit) || std::stoi(len) < 1 || std::stoi(len) > 30)
            return false;
        mask = prefix_to_mask(std::stoi(len));
        ++k;
        return true;
    }
    if (k + 1 >= w.size() || !parse_ip(w[k], ip) || !parse_ip(w[k + 1], mask) || mask_to_prefix(mask) < 1)
        return false;
    k += 2;
    return true;
}

void cmd_set_ip(Network &net, const std::vector<std::string> &w)
{
    const char *usage = "usage: set ip <machine> <ip>/<prefix> [gateway]   or   set ip <machine> dhcp\n"
                        "       e.g. set ip dc01 10.0.20.5/24 10.0.20.1\n";
    if (w.size() < 4 || !is_host(w[2]))
    {
        if (w.size() >= 3 && !is_host(w[2]))
            std::cout << "machine '" << w[2] << "' does not exist"
                      << (net.device(w[2]) ? " (switches/routers are configured from their CLI: ssh admin@" + w[2] + ")" : "")
                      << "\n";
        else
            std::cout << usage;
        return;
    }
    const std::string host = w[2];
    if (lower(w[3]) == "dhcp")
    {
        auto it = net.hosts.find(host);
        if (it != net.hosts.end())
            it->second.method = "dhcp";
        if (!net.port_up(host, HOST_PORT))
        {
            if (it != net.hosts.end())
                net.save_hosts();
            std::cout << host << " will use DHCP once it is connected\n";
            return;
        }
        std::cout << host << " got " << dhcp(net, host) << "\n";
        return;
    }
    size_t k = 3;
    HostAddr a;
    if (!parse_cidr(w, k, a.ip, a.mask))
    {
        std::cout << usage;
        return;
    }
    if (k < w.size() && !parse_ip(w[k++], a.gw))
    {
        std::cout << usage;
        return;
    }
    if (k != w.size() || (a.ip & ~a.mask) == 0 || (a.ip | a.mask) == 0xFFFFFFFFu)
    {
        std::cout << "invalid address for that prefix\n";
        return;
    }
    if (a.gw && (a.gw & a.mask) != (a.ip & a.mask))
    {
        std::cout << "gateway " << ip_str(a.gw) << " is not in " << ip_str(a.ip & a.mask) << "/" << mask_to_prefix(a.mask)
                  << "\n";
        return;
    }
    const std::string owner = net.owner_of(a.ip);
    if (!owner.empty() && owner != host)
    {
        std::cout << ip_str(a.ip) << " is already used by " << owner << "\n";
        return;
    }
    a.method = "static";
    set_host_addr(net, host, a);
    std::cout << host << " set to " << ip_str(a.ip) << "/" << mask_to_prefix(a.mask)
              << (a.gw ? " gateway " + ip_str(a.gw) : std::string()) << "\n";
}

void cmd_show_network(Network &net)
{
    std::cout << "Switches and routers\n";
    if (net.devices.empty())
        std::cout << "  (none: add switch <name> / add router <name>)\n";
    for (const auto &[n, d] : net.devices)
        std::cout << "  " << std::left << std::setw(14) << n << std::setw(8) << d.type << d.model
                  << (d.type == "switch" ? (d.ip_routing ? "  (ip routing)" : "  (layer 2)") : "") << "\n";
    std::cout << "\nCables\n";
    std::set<std::string> done;
    int n = 0;
    for (const auto &[key, peer] : net.links)
    {
        const std::string other = peer.first + "|" + peer.second;
        if (done.count(other))
            continue;
        done.insert(key);
        const std::string node = key.substr(0, key.find('|')), port = key.substr(key.find('|') + 1);
        auto label = [](const std::string &nd, const std::string &p) {
            return p == HOST_PORT ? nd : nd + " " + short_if(p);
        };
        const std::string l = label(node, port);
        std::cout << "  " << std::left << std::setw(22) << l << "<-> " << std::setw(22) << label(peer.first, peer.second)
                  << (net.port_up(node, port) ? "up" : "down") << "\n";
        ++n;
    }
    if (!n)
        std::cout << "  (none: connect <machine> <switch> [port])\n";
    std::cout << "\nAddressed machines\n";
    if (net.hosts.empty())
        std::cout << "  (none)\n";
    for (const auto &[h, a] : net.hosts)
        std::cout << "  " << std::left << std::setw(14) << h << std::setw(20)
                  << (ip_str(a.ip) + "/" + std::to_string(mask_to_prefix(a.mask))) << std::setw(18)
                  << (a.gw ? "gw " + ip_str(a.gw) : "no gateway") << a.method
                  << (net.port_up(h, HOST_PORT) ? "" : "  (unplugged)") << "\n";
}

void cmd_show_models()
{
    for (const auto &m : models())
        std::cout << "  " << std::left << std::setw(16) << m.name << std::setw(8) << m.type << m.description << "\n";
    std::cout << "Default: switch C9300-24T, router C8300-1N1S-6T\n";
}

} // namespace

// ---- public -----------------------------------------------------------------

bool is_network_device(const std::string &name)
{
    Network &net = shared();
    return net.device(name) != nullptr;
}

std::vector<std::vector<std::string>> network_devices()
{
    Network &net = shared();
    std::vector<std::vector<std::string>> out;
    for (const auto &[n, d] : net.devices)
        out.push_back({n, d.type, d.model});
    return out;
}

std::string host_ip(const std::string &machine)
{
    const Network &net = shared();
    auto it = net.hosts.find(machine);
    return it == net.hosts.end() ? "" : ip_str(it->second.ip);
}

void forget_host(const std::string &machine)
{
    Network &net = shared();
    const auto p = net.peer(machine, HOST_PORT);
    if (!p.first.empty())
    {
        log_link(net, p.first, p.second, false);
        net.disconnect(machine, HOST_PORT);
        net.save_links();
    }
    net.forget_mac(machine);
    if (net.hosts.count(machine))
    {
        net.erase_host(machine);
        net.save_hosts();
    }
}

void open_console(const std::string &name)
{
    Network &net = shared();
    if (!net.device(name))
    {
        std::cout << "'" << name << "' is not a switch or router\n";
        return;
    }
    run_console(net, name);
}

bool handle_top_level(const std::string &input)
{
    const auto w = split_words(input);
    if (w.empty())
        return false;
    const std::string c0 = lower(w[0]), c1 = w.size() > 1 ? lower(w[1]) : "";
    const bool net_cmd = ((c0 == "add" || c0 == "remove" || c0 == "delete") && (c1 == "switch" || c1 == "router")) ||
                         c0 == "connect" || c0 == "disconnect" || c0 == "console" || c0 == "renew" ||
                         (c0 == "set" && c1 == "ip") ||
                         (c0 == "show" && (c1 == "network" || c1 == "topology" || c1 == "models"));
    if (!net_cmd)
        return false;

    Network &net = shared();
    if (c0 == "add")
    {
        auto args = w;
        args[1] = c1;
        cmd_add(net, args);
    }
    else if (c0 == "remove" || c0 == "delete")
    {
        auto args = w;
        args[1] = c1;
        cmd_remove(net, args);
    }
    else if (c0 == "connect")
        cmd_connect(net, w);
    else if (c0 == "disconnect")
        cmd_disconnect(net, w);
    else if (c0 == "set")
        cmd_set_ip(net, w);
    else if (c0 == "renew")
    {
        if (w.size() != 2)
        {
            std::cout << "usage: renew <machine>|all\n";
            return true;
        }
        std::vector<std::string> targets;
        if (lower(w[1]) == "all")
        {
            for (const auto &[key, peer] : net.links)
            {
                const std::string node = key.substr(0, key.find('|'));
                if (!net.device(node))
                    targets.push_back(node);
            }
        }
        else if (is_host(w[1]))
            targets.push_back(w[1]);
        else
        {
            std::cout << "machine '" << w[1] << "' does not exist\n";
            return true;
        }
        for (const auto &h : targets)
        {
            auto it = net.hosts.find(h);
            if (it != net.hosts.end() && it->second.method == "static")
                std::cout << h << ": static address " << ip_str(it->second.ip) << " (unchanged)\n";
            else if (!net.port_up(h, HOST_PORT))
                std::cout << h << ": not connected\n";
            else
                std::cout << h << " got " << dhcp(net, h) << "\n";
        }
    }
    else if (c0 == "console")
    {
        if (w.size() != 2)
            std::cout << "usage: console <switch|router>\n";
        else if (!net.device(w[1]))
            std::cout << "'" << w[1] << "' is not a switch or router\n";
        else
            run_console(net, w[1]);
    }
    else if (c1 == "models")
        cmd_show_models();
    else
        cmd_show_network(net);
    return true;
}

// ---- Windows host commands ---------------------------------------------------

namespace {

struct Target
{
    bool ok = false;
    uint32_t ip = 0;
    std::string label; // what Windows prints: "ws02 [10.0.20.12]" or "10.0.20.12"
};

Target resolve(const Network &net, const std::string &text)
{
    Target t;
    if (parse_ip(text, t.ip))
    {
        t.ok = true;
        t.label = text;
        return t;
    }
    const std::string name = text.substr(0, text.find('.'));
    auto h = net.hosts.find(name);
    if (h != net.hosts.end() && is_host(name))
        t.ip = h->second.ip;
    else if (net.devices.count(name))
        for (const auto &e : net.l3_interfaces(name))
        {
            t.ip = e.ip;
            break;
        }
    if (!t.ip)
        return t;
    std::string fq = text;
    if (fq.find('.') == std::string::npos && is_host(name) && !machine_domain(name).empty())
        fq += "." + machine_domain(name);
    t.ok = true;
    t.label = fq + " [" + ip_str(t.ip) + "]";
    return t;
}

std::string flag(const std::vector<std::string> &w, const std::string &name)
{
    for (size_t k = 0; k + 1 < w.size(); ++k)
        if (lower(w[k]) == lower(name))
            return w[k + 1];
    return "";
}

int ephemeral_port(const std::string &seed)
{
    return 49152 + static_cast<int>(std::hash<std::string>{}(seed + std::to_string(std::time(nullptr))) % 16000);
}

void remember_arp(const std::string &host, uint32_t ip)
{
    const std::string path = NET_DIR + "/" + host + ".arp";
    std::ifstream in(path);
    std::string l;
    while (std::getline(in, l))
        if (l == ip_str(ip))
            return;
    fs::create_directories(NET_DIR);
    std::ofstream(path, std::ios::app) << ip_str(ip) << "\n";
}

void host_ping(Network &net, const std::string &host, const std::vector<std::string> &w)
{
    int count = 4;
    std::string target;
    for (size_t k = 1; k < w.size(); ++k)
    {
        if ((lower(w[k]) == "-n") && k + 1 < w.size())
            count = std::max(1, std::min(100, std::atoi(w[++k].c_str())));
        else if (w[k][0] != '-')
            target = w[k];
    }
    if (target.empty())
    {
        std::cout << "\nUsage: ping [-n count] target_name\n\n";
        return;
    }
    const Target t = resolve(net, target);
    if (!t.ok)
    {
        std::cout << "Ping request could not find host " << target << ". Please check the name and try again.\n";
        return;
    }
    auto src = net.hosts.find(host);
    const bool can_send = src != net.hosts.end() && net.port_up(host, HOST_PORT);
    std::cout << "\nPinging " << t.label << " with 32 bytes of data:\n";
    int received = 0;
    std::string line;
    if (!can_send)
        line = "PING: transmit failed. General failure.";
    else
    {
        Network::Packet p;
        p.src = src->second.ip;
        p.dst = t.ip;
        const auto r = net.send(host, p, count);
        if (r.delivered)
        {
            Network::Packet back;
            back.src = t.ip;
            back.dst = p.src;
            back.icmp_type = 0;
            back.reply = true;
            const auto b = net.send(r.dst_node, back, count);
            if (b.delivered)
            {
                const int ttl = (net.devices.count(r.dst_node) ? 255 : 128) - static_cast<int>(b.hops.size()) + 1;
                line = "Reply from " + ip_str(t.ip) + ": bytes=32 time" + (r.hops.size() > 1 ? "=1ms" : "<1ms") +
                       " TTL=" + std::to_string(ttl);
                received = count;
                if (r.hops.size() == 1)
                    remember_arp(host, t.ip);
            }
            else
                line = "Request timed out.";
        }
        else if (r.fail == "net-unreachable" && r.fail_node == host)
            line = "PING: transmit failed. General failure.";
        else if (r.fail == "host-unreachable" || r.fail == "net-unreachable" || r.fail == "acl")
        {
            line = "Reply from " + ip_str(r.fail_ip) + ": Destination " +
                   (r.fail == "host-unreachable" ? "host" : "net") + " unreachable.";
            received = count; // Windows counts these as received
        }
        else if (r.fail == "ttl")
            line = "Reply from " + ip_str(r.fail_ip) + ": TTL expired in transit.";
        else
            line = "Request timed out.";
        if (!r.hops.empty() || r.delivered)
            if (src->second.gw)
                remember_arp(host, src->second.gw);
    }
    for (int k = 0; k < count; ++k)
        std::cout << line << "\n";
    const int lost = count - received;
    std::cout << "\nPing statistics for " << ip_str(t.ip) << ":\n    Packets: Sent = " << count
              << ", Received = " << received << ", Lost = " << lost << " (" << (lost * 100 / count) << "% loss),\n";
    if (line.rfind("Reply from " + ip_str(t.ip) + ": bytes", 0) == 0)
    {
        const std::string ms = line.find("time<1ms") != std::string::npos ? "0ms" : "1ms";
        std::cout << "Approximate round trip times in milli-seconds:\n    Minimum = " << ms << ", Maximum = " << ms
                  << ", Average = " << ms << "\n";
    }
}

void host_tracert(Network &net, const std::string &host, const std::vector<std::string> &w)
{
    if (w.size() < 2)
    {
        std::cout << "\nUsage: tracert target_name\n\n";
        return;
    }
    const Target t = resolve(net, w.back());
    if (!t.ok)
    {
        std::cout << "Unable to resolve target system name " << w.back() << ".\n";
        return;
    }
    std::cout << "\nTracing route to " << t.label << "\nover a maximum of 30 hops:\n\n";
    auto src = net.hosts.find(host);
    if (src == net.hosts.end() || !net.port_up(host, HOST_PORT))
    {
        std::cout << "Unable to contact IP driver. General failure.\n";
        return;
    }
    Network::Packet p;
    p.src = src->second.ip;
    p.dst = t.ip;
    const auto r = net.send(host, p, 3);
    int n = 0;
    for (const auto &h : r.hops)
    {
        ++n;
        const std::string ms = n == 1 ? "  <1 ms" : "   " + std::to_string(n - 1) + " ms";
        std::cout << std::right << std::setw(3) << n << "  " << ms << "  " << ms << "  " << ms << "  " << ip_str(h.ip) << "\n";
    }
    if (!r.delivered)
    {
        if (r.fail == "host-unreachable" || r.fail == "net-unreachable" || r.fail == "acl")
        {
            if (r.fail_node != host)
                std::cout << std::right << std::setw(3) << ++n << "  " << ip_str(r.fail_ip) << "  reports: Destination "
                          << (r.fail == "host-unreachable" ? "host" : "net") << " unreachable.\n";
            else
                std::cout << "  1  " << ip_str(p.src) << "  reports: Destination host unreachable.\n";
        }
        else
            for (int k = 0; k < 3; ++k)
                std::cout << std::right << std::setw(3) << ++n << "     *        *        *     Request timed out.\n";
    }
    std::cout << "\nTrace complete.\n";
}

bool listening(const Network &net, const std::string &node, int port)
{
    if (net.devices.count(node))
        return port == 22; // ssh on switches/routers
    for (const auto &l : file_lines("devices/" + node + "/netstat.txt"))
    {
        const auto w = split_words(l);
        if (w.size() >= 4 && w[0] == "TCP" && w[3] == "LISTENING")
        {
            const std::string local = w[1];
            if (local.substr(local.rfind(':') + 1) == std::to_string(port))
                return true;
        }
    }
    return false;
}

void host_tnc(Network &net, const std::string &host, const std::vector<std::string> &w)
{
    std::string target = flag(w, "-ComputerName");
    if (target.empty() && w.size() > 1 && w[1][0] != '-')
        target = w[1];
    const std::string port_s = flag(w, "-Port");
    const int port = port_s.empty() ? 0 : std::atoi(port_s.c_str());
    if (target.empty())
        target = "internetbeacon.msedge.net";
    const Target t = resolve(net, target);
    auto src = net.hosts.find(host);
    const std::string src_ip = src != net.hosts.end() ? ip_str(src->second.ip) : "";
    if (!t.ok)
    {
        std::cout << "WARNING: Name resolution of " << target << " failed\n\n"
                  << "ComputerName   : " << target << "\nRemoteAddress  :\nInterfaceAlias :\nSourceAddress  :\n"
                  << "PingSucceeded  : False\n\n";
        return;
    }
    const bool up = src != net.hosts.end() && net.port_up(host, HOST_PORT);
    auto round_trip = [&](const std::string &proto, int dport, bool need_listen) {
        if (!up)
            return false;
        Network::Packet p;
        p.src = src->second.ip;
        p.dst = t.ip;
        p.proto = proto;
        p.dport = dport;
        p.sport = proto == "tcp" ? ephemeral_port(host) : 0;
        const auto r = net.send(host, p, 1);
        if (!r.delivered || (need_listen && !listening(net, r.dst_node, dport)))
            return false;
        Network::Packet b;
        b.src = t.ip;
        b.dst = p.src;
        b.proto = proto;
        b.sport = dport;
        b.dport = p.sport;
        b.icmp_type = 0;
        b.reply = true;
        return net.send(r.dst_node, b, 1).delivered;
    };
    const std::string remote = ip_str(t.ip);
    const std::string name = target;
    if (!port)
    {
        const bool ok = round_trip("icmp", 0, false);
        if (!ok)
            std::cout << "WARNING: Ping to " << remote << " failed with status: TimedOut\n";
        std::cout << "\nComputerName           : " << name << "\nRemoteAddress          : " << remote
                  << "\nInterfaceAlias         : Ethernet\nSourceAddress          : " << src_ip
                  << "\nPingSucceeded          : " << (ok ? "True" : "False") << "\nPingReplyDetails (RTT) : "
                  << (ok ? "1 ms" : "0 ms") << "\n\n";
        return;
    }
    const bool ok = round_trip("tcp", port, true);
    if (ok)
    {
        std::cout << "\nComputerName     : " << name << "\nRemoteAddress    : " << remote << "\nRemotePort       : " << port
                  << "\nInterfaceAlias   : Ethernet\nSourceAddress    : " << src_ip << "\nTcpTestSucceeded : True\n\n";
        return;
    }
    const bool ping_ok = round_trip("icmp", 0, false);
    std::cout << "WARNING: TCP connect to (" << remote << " : " << port << ") failed\n";
    if (!ping_ok)
        std::cout << "WARNING: Ping to " << remote << " failed with status: TimedOut\n";
    std::cout << "\nComputerName           : " << name << "\nRemoteAddress          : " << remote
              << "\nRemotePort             : " << port << "\nInterfaceAlias         : Ethernet\nSourceAddress          : "
              << src_ip << "\nPingSucceeded          : " << (ping_ok ? "True" : "False")
              << "\nPingReplyDetails (RTT) : " << (ping_ok ? "1 ms" : "0 ms") << "\nTcpTestSucceeded       : False\n\n";
}

void host_route_print(Network &net, const std::string &host)
{
    const std::string mac = win_mac(net.host_mac(host));
    std::string spaced;
    for (char c : mac)
        spaced += c == '-' ? ' ' : c;
    std::cout << "===========================================================================\nInterface List\n"
              << "  5..." << spaced << " ......WinSim Virtual Ethernet Adapter\n"
              << "  1...........................Software Loopback Interface 1\n"
              << "===========================================================================\n\n"
              << "IPv4 Route Table\n===========================================================================\n"
              << "Active Routes:\nNetwork Destination        Netmask          Gateway       Interface  Metric\n";
    auto row = [](const std::string &d, const std::string &m, const std::string &g, const std::string &i, int metric) {
        std::cout << std::right << std::setw(17) << d << std::setw(17) << m << std::setw(15) << g << std::setw(15) << i
                  << std::setw(7) << metric << "\n";
    };
    auto it = net.hosts.find(host);
    const bool up = it != net.hosts.end() && net.port_up(host, HOST_PORT);
    if (up)
    {
        const HostAddr &a = it->second;
        const std::string me = ip_str(a.ip);
        if (a.gw)
            row("0.0.0.0", "0.0.0.0", ip_str(a.gw), me, 25);
        row(ip_str(a.ip & a.mask), ip_str(a.mask), "On-link", me, 281);
        row(me, "255.255.255.255", "On-link", me, 281);
        row(ip_str((a.ip & a.mask) | ~a.mask), "255.255.255.255", "On-link", me, 281);
    }
    row("127.0.0.0", "255.0.0.0", "On-link", "127.0.0.1", 331);
    row("127.0.0.1", "255.255.255.255", "On-link", "127.0.0.1", 331);
    row("127.255.255.255", "255.255.255.255", "On-link", "127.0.0.1", 331);
    row("224.0.0.0", "240.0.0.0", "On-link", "127.0.0.1", 331);
    if (up)
        row("224.0.0.0", "240.0.0.0", "On-link", ip_str(it->second.ip), 281);
    row("255.255.255.255", "255.255.255.255", "On-link", "127.0.0.1", 331);
    std::cout << "===========================================================================\nPersistent Routes:\n  None\n\n";
}

void host_arp(Network &net, const std::string &host)
{
    const HostAddr &a = net.hosts.at(host);
    std::cout << "\nInterface: " << ip_str(a.ip) << " --- 0x5\n  Internet Address      Physical Address      Type\n";
    std::set<uint32_t> want;
    if (a.gw)
        want.insert(a.gw);
    {
        std::ifstream f(NET_DIR + "/" + host + ".arp");
        std::string l;
        uint32_t ip;
        while (std::getline(f, l))
            if (parse_ip(l, ip))
                want.insert(ip);
    }
    const std::string dc = machine_role(host) == "member" ? find_dc_for_domain(machine_domain(host)) : "";
    if (!dc.empty() && net.hosts.count(dc))
        want.insert(net.hosts.at(dc).ip);
    if (net.port_up(host, HOST_PORT))
        for (const auto &e : net.segment(host, HOST_PORT))
            if (e.node != host && want.count(e.ip))
                std::cout << "  " << std::left << std::setw(22) << ip_str(e.ip) << std::setw(22) << win_mac(e.mac)
                          << "dynamic\n";
    const std::string bcast = ip_str((a.ip & a.mask) | ~a.mask);
    std::cout << "  " << std::left << std::setw(22) << bcast << std::setw(22) << "ff-ff-ff-ff-ff-ff" << "static\n"
              << "  224.0.0.22            01-00-5e-00-00-16     static\n"
              << "  224.0.0.251           01-00-5e-00-00-fb     static\n"
              << "  224.0.0.252           01-00-5e-00-00-fc     static\n"
              << "  239.255.255.250       01-00-5e-7f-ff-fa     static\n"
              << "  255.255.255.255       ff-ff-ff-ff-ff-ff     static\n\n";
}

} // namespace

bool handle_host_command(const std::string &machine, const std::string &input)
{
    const auto w = split_words(input);
    if (w.empty())
        return false;
    const std::string c0 = lower(w[0]);
    const bool ours = c0 == "ping" || c0 == "ping.exe" || c0 == "tracert" || c0 == "tracert.exe" ||
                      c0 == "test-netconnection" || c0 == "tnc" || (c0 == "route" && w.size() > 1 && lower(w[1]) == "print") ||
                      (c0 == "ipconfig" && w.size() > 1 && lower(w[1]) == "/renew") ||
                      (c0 == "arp" && w.size() > 1 && lower(w[1]) == "-a" && !host_ip(machine).empty());
    Network &net = shared();
    if (!ours && c0 == "ipconfig" && (w.size() == 1 || lower(w[1]) == "/all"))
    {
        // A switch port that is shut down (or a removed switch) unplugs the host too.
        if (!net.hosts.count(machine) || net.port_up(machine, HOST_PORT))
            return false;
        std::cout << "\nWindows IP Configuration\n\nEthernet adapter Ethernet:\n\n"
                     "   Media State . . . . . . . . . . . : Media disconnected\n"
                     "   Connection-specific DNS Suffix  . : \n";
        log_command_security_event(machine, "ipconfig.exe", input);
        return true;
    }
    if (!ours)
        return false;
    if (c0 == "ping" || c0 == "ping.exe")
    {
        host_ping(net, machine, w);
        log_command_security_event(machine, "PING.EXE", input);
    }
    else if (c0 == "tracert" || c0 == "tracert.exe")
    {
        host_tracert(net, machine, w);
        log_command_security_event(machine, "TRACERT.EXE", input);
    }
    else if (c0 == "test-netconnection" || c0 == "tnc")
    {
        host_tnc(net, machine, w);
        log_command_security_event(machine, "powershell.exe", input);
    }
    else if (c0 == "route")
    {
        host_route_print(net, machine);
        log_command_security_event(machine, "ROUTE.EXE", input);
    }
    else if (c0 == "arp")
    {
        host_arp(net, machine);
        log_command_security_event(machine, "ARP.EXE", input);
    }
    else
    {
        log_command_security_event(machine, "ipconfig.exe", input);
        auto it = net.hosts.find(machine);
        if (!net.port_up(machine, HOST_PORT))
        {
            std::cout << "\nWindows IP Configuration\n\nNo operation can be performed on Ethernet while it has its media "
                         "disconnected.\n";
            return true;
        }
        if (it != net.hosts.end() && it->second.method == "static")
        {
            std::cout << "\nWindows IP Configuration\n\nAn error occurred while " << "renewing"
                      << " interface Ethernet : DHCP is not enabled on this adapter.\n";
            return true;
        }
        dhcp(net, machine);
        std::cout << "\n";
        for (const auto &l : file_lines("devices/" + machine + "/ipconfig.txt"))
            std::cout << l << "\n";
    }
    return true;
}

} // namespace netsim
