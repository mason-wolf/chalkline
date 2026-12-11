// import: replay a command script. apply: build a network from topology.yml by
// turning it into the same commands you would type, then running them.

#include "topology.h"
#include "yaml.h"
#include "../cli/line_editor.h"
#include "../domain/domain_commands.h"
#include "../fs/vfs.h"
#include "../netsim/model.h"

#include <algorithm>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <map>
#include <regex>
#include <set>
#include <sstream>
#include <stdexcept>

namespace fs = std::filesystem;

namespace netsim {
Network &shared();
}

namespace topo {

using netsim::canonical_if;
using netsim::ip_str;
using netsim::parse_ip;
using netsim::prefix_to_mask;

namespace {

const std::string DONE_MARK = "\x1f" "apply-done";
const std::string LOG_FILE = netsim::NET_DIR + "/apply.log";
const std::string TITLE_FILE = netsim::NET_DIR + "/title.txt";

std::runtime_error at(int line, const std::string &what)
{
    return std::runtime_error("line " + std::to_string(line) + ": " + what);
}

// ---- reading values -----------------------------------------------------------

void allow_keys(const yaml::Node &n, const std::set<std::string> &keys, const std::string &what)
{
    if (n.kind == yaml::Node::Null)
        return;
    if (n.kind != yaml::Node::Map)
        throw at(n.line, what + " should be a set of 'key: value' lines");
    for (const auto &[k, v] : n.items)
        if (!keys.count(k))
        {
            std::string list;
            for (const auto &x : keys)
                list += (list.empty() ? "" : ", ") + x;
            throw at(v.line, "unknown key '" + k + "' in " + what + " (allowed: " + list + ")");
        }
}

std::string scalar(const yaml::Node &n, const std::string &key, const std::string &def = "")
{
    const yaml::Node *v = n.get(key);
    if (!v || v->kind == yaml::Node::Null)
        return def;
    if (v->kind != yaml::Node::Scalar)
        throw at(v->line, "'" + key + "' should be a single value");
    return v->text;
}

bool flag(const yaml::Node &n, const std::string &key, bool def)
{
    const std::string s = netsim::lower(scalar(n, key));
    if (s.empty())
        return def;
    if (s == "true" || s == "yes" || s == "on")
        return true;
    if (s == "false" || s == "no" || s == "off")
        return false;
    throw at(n.get(key)->line, "'" + key + "' should be true or false");
}

std::vector<std::string> strings(const yaml::Node *n)
{
    std::vector<std::string> out;
    if (!n || n->kind == yaml::Node::Null)
        return out;
    if (n->kind == yaml::Node::Scalar)
        return {n->text};
    if (n->kind != yaml::Node::List)
        throw at(n->line, "expected a list");
    for (const auto &x : n->list)
    {
        if (x.kind != yaml::Node::Scalar)
            throw at(x.line, "expected a plain value");
        out.push_back(x.text);
    }
    return out;
}

bool parse_cidr(const std::string &s, uint32_t &ip, uint32_t &mask)
{
    const size_t slash = s.find('/');
    if (slash == std::string::npos || !parse_ip(s.substr(0, slash), ip))
        return false;
    try
    {
        const int p = std::stoi(s.substr(slash + 1));
        if (p < 0 || p > 32)
            return false;
        mask = prefix_to_mask(p);
    }
    catch (...)
    {
        return false;
    }
    return true;
}

std::string cidr(uint32_t ip, uint32_t mask)
{
    return ip_str(ip) + "/" + std::to_string(netsim::mask_to_prefix(mask));
}

// "ws{01..12}" -> ws01 ... ws12 (the width of the first number is kept).
std::vector<std::string> expand(const std::string &name, int line)
{
    static const std::regex re(R"(^(.*)\{(\d+)\.\.(\d+)\}(.*)$)");
    std::smatch m;
    if (!std::regex_match(name, m, re))
        return {name};
    const int a = std::stoi(m[2]), b = std::stoi(m[3]);
    if (b < a || b - a > 10000)
        throw at(line, "bad range in '" + name + "'");
    const size_t width = m[2].str().size();
    std::vector<std::string> out;
    for (int i = a; i <= b; ++i)
    {
        std::string num = std::to_string(i);
        if (num.size() < width)
            num = std::string(width - num.size(), '0') + num;
        out.push_back(m[1].str() + num + m[4].str());
    }
    return out;
}

std::string port_arg(const std::string &canonical)
{
    return netsim::lower(netsim::short_if(canonical));
}

// ---- the topology -------------------------------------------------------------

struct Vlan
{
    int id = 0;
    std::string name;
    uint32_t net = 0, mask = 0, gw = 0;
    std::string gw_dev;
    int line = 0;
};

struct Iface
{
    std::string port; // canonical
    uint32_t ip = 0, mask = 0;
    std::string description;
    int vlan = 0; // access VLAN on a switch port, dot1Q tag on a subinterface
    bool trunk = false;
    std::string allowed;
    bool shutdown = false;
};

struct Dev
{
    std::string name, type, model;
    bool routing = false;
    std::string uplink, uplink_port, upstream_port; // to the switch above it
    std::vector<Iface> ifs;
    std::vector<std::string> routes;
    std::string raw;
    std::vector<std::string> ports; // physical, in order
    std::set<std::string> used;
    std::set<int> vlans;
    std::vector<std::string> host_ports; // lines for host access ports
    int line = 0;
};

struct Host
{
    std::string name, sw, port, role = "workstation", domain;
    int vlan = 1;
    bool join = true;
    netsim::HostAddr addr; // ip == 0: DHCP
    int line = 0;
};

class Topology
{
public:
    std::string title;
    std::string domain;
    std::map<int, Vlan> vlans;
    std::map<std::string, Dev> devs;
    std::vector<std::string> dev_order;
    std::vector<Host> hosts;
    struct Link { std::string a, ap, b, bp; };
    std::vector<Link> links;

    void load(const yaml::Node &doc);
    std::vector<std::string> commands(); // with "# ..." section comments

private:
    netsim::Network &net = netsim::shared();

    void read_vlans(const yaml::Node *n);
    void read_devices(const yaml::Node *n, const std::string &type);
    void read_links(const yaml::Node *n);
    void read_hosts(const yaml::Node *n);
    std::string port_of(Dev &d, const std::string &text, int line);
    std::string take_port(Dev &d, bool ten_gig_first);
    std::string existing_peer_port(const std::string &node, const std::string &port_of_node, const std::string &peer);
    void allocate();
    std::vector<std::string> device_config(Dev &d);
};

void Topology::read_vlans(const yaml::Node *n)
{
    if (!n || n->kind == yaml::Node::Null)
        return;
    if (n->kind != yaml::Node::Map)
        throw at(n->line, "vlans: should map a VLAN number to its settings");
    for (const auto &[k, v] : n->items)
    {
        Vlan vl;
        vl.line = v.line;
        try
        {
            vl.id = std::stoi(k);
        }
        catch (...)
        {
            throw at(v.line, "VLAN '" + k + "' is not a number");
        }
        if (vl.id < 1 || vl.id > 4094)
            throw at(v.line, "VLAN " + k + " is out of range (1-4094)");
        if (v.kind == yaml::Node::Scalar)
            vl.name = v.text;
        else
        {
            allow_keys(v, {"name", "subnet", "gateway", "gateway_ip"}, "VLAN " + k);
            vl.name = scalar(v, "name");
            const std::string subnet = scalar(v, "subnet");
            if (!subnet.empty())
            {
                if (!parse_cidr(subnet, vl.net, vl.mask))
                    throw at(v.line, "subnet '" + subnet + "' should look like 10.20.10.0/24");
                vl.net &= vl.mask;
                vl.gw = vl.net + 1;
            }
            vl.gw_dev = scalar(v, "gateway");
            const std::string gwip = scalar(v, "gateway_ip");
            if (!gwip.empty() && !parse_ip(gwip, vl.gw))
                throw at(v.line, "gateway_ip '" + gwip + "' is not an IP address");
        }
        std::replace(vl.name.begin(), vl.name.end(), ' ', '-');
        vlans[vl.id] = vl;
    }
}

std::string Topology::port_of(Dev &d, const std::string &text, int line)
{
    const std::string c = canonical_if(text);
    const std::string base = c.substr(0, c.find('.'));
    if (c.empty() || std::find(d.ports.begin(), d.ports.end(), base) == d.ports.end())
        throw at(line, d.name + " (" + d.model + ") has no port '" + text + "'");
    if (c != base && d.type != "router")
        throw at(line, "subinterfaces like '" + text + "' are for routers");
    return c;
}

void Topology::read_devices(const yaml::Node *n, const std::string &type)
{
    if (!n || n->kind == yaml::Node::Null)
        return;
    if (n->kind != yaml::Node::Map)
        throw at(n->line, type + "es: should map each name to its settings");
    for (const auto &[key, v] : n->items)
        for (const auto &name : expand(key, v.line))
        {
            allow_keys(v, {"model", "routing", "uplink", "interfaces", "routes", "config"}, name);
            Dev d;
            d.name = name;
            d.type = type;
            d.line = v.line;
            d.model = scalar(v, "model", type == "switch" ? "C9300-24T" : "C8300-1N1S-6T");
            const netsim::Model *m = netsim::find_model(d.model);
            if (!m || m->type != type)
                throw at(v.line, "unknown " + type + " model '" + d.model + "' (see: show models)");
            d.ports = m->ports;
            d.routing = flag(v, "routing", false);
            if (type == "router" && v.get("routing"))
                throw at(v.line, "routing: is for switches (routers always route)");
            const auto up = netsim::split_words(scalar(v, "uplink"));
            if (!up.empty())
            {
                d.uplink = up[0];
                for (size_t i = 1; i < up.size(); ++i)
                    d.upstream_port += up[i];
            }
            if (const yaml::Node *ifs = v.get("interfaces"))
            {
                if (ifs->kind != yaml::Node::Map)
                    throw at(ifs->line, "interfaces: should map a port to its settings");
                for (const auto &[p, s] : ifs->items)
                {
                    Iface i;
                    i.port = port_of(d, p, s.line);
                    if (s.kind == yaml::Node::Scalar)
                    {
                        if (!parse_cidr(s.text, i.ip, i.mask))
                            throw at(s.line, "'" + s.text + "' should be an address like 10.0.0.1/30");
                    }
                    else
                    {
                        allow_keys(s, {"ip", "description", "vlan", "trunk", "shutdown"}, p);
                        const std::string ip = scalar(s, "ip");
                        if (!ip.empty() && !parse_cidr(ip, i.ip, i.mask))
                            throw at(s.line, "ip '" + ip + "' should look like 10.0.0.1/30");
                        i.description = scalar(s, "description");
                        const std::string vl = scalar(s, "vlan");
                        if (!vl.empty())
                            i.vlan = std::atoi(vl.c_str());
                        const yaml::Node *t = s.get("trunk");
                        if (t && t->kind == yaml::Node::List)
                        {
                            i.trunk = true;
                            for (const auto &x : strings(t))
                                i.allowed += (i.allowed.empty() ? "" : ",") + x;
                        }
                        else
                            i.trunk = flag(s, "trunk", false);
                        i.shutdown = flag(s, "shutdown", false);
                    }
                    const bool subif = i.port.find('.') != std::string::npos;
                    if (subif && !i.vlan)
                        throw at(s.line, p + ": a subinterface needs vlan: <tag>");
                    if (type == "router" && (i.trunk || (i.vlan && !subif)))
                        throw at(s.line, p + ": router ports take ip:, or use a subinterface (" + p + ".10) for a VLAN");
                    d.ifs.push_back(i);
                    d.used.insert(i.port.substr(0, i.port.find('.')));
                }
            }
            d.routes = strings(v.get("routes"));
            for (const auto &r : d.routes)
            {
                const auto w = netsim::split_words(r);
                uint32_t a, b, c;
                if (w.size() != 2 || !parse_cidr(w[0], a, b) || !parse_ip(w[1], c))
                    throw at(v.line, "route '" + r + "' should look like: 0.0.0.0/0 10.255.0.1");
            }
            d.raw = scalar(v, "config");
            if (devs.count(name))
                throw at(v.line, "'" + name + "' is defined twice");
            devs[name] = d;
            dev_order.push_back(name);
        }
}

void Topology::read_links(const yaml::Node *n)
{
    for (const auto &s : strings(n))
    {
        const auto w = netsim::split_words(s);
        if (w.size() != 4)
            throw at(n->line, "link '" + s + "' should look like: rtr01 gi0/0/0 core01 gi1/0/48");
        Link l{w[0], w[1], w[2], w[3]};
        for (auto [node, port] : {std::pair<std::string *, std::string *>{&l.a, &l.ap}, {&l.b, &l.bp}})
        {
            auto it = devs.find(*node);
            if (it == devs.end())
                throw at(n->line, "link '" + s + "': '" + *node + "' is not a switch or router in this file");
            *port = port_of(it->second, *port, n->line);
            it->second.used.insert(*port);
        }
        links.push_back(l);
    }
}

void Topology::read_hosts(const yaml::Node *n)
{
    if (!n || n->kind == yaml::Node::Null)
        return;
    if (n->kind != yaml::Node::Map)
        throw at(n->line, "hosts: should map each machine name to its settings");
    std::set<std::string> seen;
    for (const auto &[key, v] : n->items)
    {
        allow_keys(v, {"switch", "port", "vlan", "role", "ip", "gateway", "domain", "join"}, key);
        const auto names = expand(key, v.line);
        std::string ip_text = scalar(v, "ip", "dhcp");
        const bool step = !ip_text.empty() && ip_text.back() == '+';
        if (step)
            ip_text.pop_back();
        if (names.size() > 1 && !step && netsim::lower(ip_text) != "dhcp")
            throw at(v.line, key + ": several machines can't share one IP (end it with + to count up: 10.20.10.50+)");
        uint32_t next_ip = 0;
        for (const auto &name : names)
        {
            Host h;
            h.name = name;
            h.line = v.line;
            h.sw = scalar(v, "switch");
            if (seen.count(name) || devs.count(name))
                throw at(v.line, "'" + name + "' is defined twice");
            seen.insert(name);
            if (h.sw.empty() || !devs.count(h.sw))
                throw at(v.line, name + ": switch: should name a switch or router in this file");
            if (!scalar(v, "port").empty())
            {
                if (names.size() > 1)
                    throw at(v.line, key + ": port: only works for a single machine");
                h.port = port_of(devs[h.sw], scalar(v, "port"), v.line);
                devs[h.sw].used.insert(h.port);
            }
            h.vlan = std::atoi(scalar(v, "vlan", "1").c_str());
            if (h.vlan != 1 && !vlans.count(h.vlan))
                throw at(v.line, name + ": VLAN " + std::to_string(h.vlan) + " is not listed under vlans:");
            h.role = netsim::lower(scalar(v, "role", "workstation"));
            if (h.role != "workstation" && h.role != "server" && h.role != "dc")
                throw at(v.line, name + ": role should be workstation, server or dc");
            h.domain = scalar(v, "domain", domain);
            if (h.role == "dc" && h.domain.empty())
                throw at(v.line, name + ": a dc needs a domain (domain: at the top, or on the host)");
            h.join = flag(v, "join", true);
            if (netsim::lower(ip_text) != "dhcp")
            {
                uint32_t mask = 0;
                if (ip_text.find('/') != std::string::npos)
                {
                    if (!parse_cidr(ip_text, h.addr.ip, mask))
                        throw at(v.line, name + ": bad ip '" + ip_text + "'");
                }
                else if (!parse_ip(ip_text, h.addr.ip))
                    throw at(v.line, name + ": bad ip '" + ip_text + "'");
                const Vlan *vl = vlans.count(h.vlan) ? &vlans[h.vlan] : nullptr;
                h.addr.mask = mask ? mask : (vl ? vl->mask : 0);
                if (!h.addr.mask)
                    throw at(v.line, name + ": give the ip a prefix (10.20.10.5/24) or the VLAN a subnet");
                h.addr.gw = vl ? vl->gw : 0;
                const std::string gw = scalar(v, "gateway");
                if (!gw.empty() && !parse_ip(gw, h.addr.gw))
                    throw at(v.line, name + ": bad gateway '" + gw + "'");
                if (step)
                {
                    if (next_ip)
                        h.addr.ip = next_ip;
                    next_ip = h.addr.ip + 1;
                }
                h.addr.method = "static";
            }
            hosts.push_back(h);
        }
    }
}

void Topology::load(const yaml::Node &doc)
{
    if (doc.kind != yaml::Node::Map)
        throw std::runtime_error("the file should start with keys like name:, vlans:, switches:, hosts:");
    allow_keys(doc, {"name", "domain", "vlans", "routers", "switches", "links", "hosts"}, "the top level");
    title = scalar(doc, "name");
    domain = scalar(doc, "domain");
    read_vlans(doc.get("vlans"));
    read_devices(doc.get("routers"), "router");
    read_devices(doc.get("switches"), "switch");
    read_links(doc.get("links"));
    read_hosts(doc.get("hosts"));

    std::vector<std::string> l3;
    for (const auto &[n, d] : devs)
        if (d.routing)
            l3.push_back(n);
    for (auto &[id, vl] : vlans)
    {
        if (vl.gw_dev.empty() && vl.net && l3.size() == 1)
            vl.gw_dev = l3[0];
        if (vl.gw_dev.empty())
            continue;
        auto it = devs.find(vl.gw_dev);
        if (it == devs.end() || !it->second.routing)
            throw at(vl.line, "VLAN " + std::to_string(id) + ": gateway '" + vl.gw_dev +
                                  "' should be a switch with routing: true");
        if (!vl.net)
            throw at(vl.line, "VLAN " + std::to_string(id) + " has a gateway but no subnet");
        it->second.vlans.insert(id);
    }
    for (auto &[n, d] : devs)
    {
        if (d.uplink.empty())
            continue;
        auto it = devs.find(d.uplink);
        if (d.type != "switch" || it == devs.end() || it->second.type != "switch" || d.uplink == n)
            throw at(d.line, n + ": uplink: should name another switch (it becomes a trunk on both ends)");
        if (!d.upstream_port.empty())
        {
            d.upstream_port = port_of(it->second, d.upstream_port, d.line);
            it->second.used.insert(d.upstream_port);
        }
    }
}

// ---- ports --------------------------------------------------------------------

std::string Topology::take_port(Dev &d, bool ten_gig_first)
{
    for (int pass = 0; pass < 2; ++pass)
        for (const auto &p : d.ports)
        {
            const bool ten = p.rfind("TenGigabitEthernet", 0) == 0;
            if ((pass == 0 && ten != ten_gig_first) || d.used.count(p) || net.linked(d.name, p))
                continue;
            d.used.insert(p);
            return p;
        }
    throw at(d.line, d.name + " (" + d.model + ") is out of free ports");
}

// If `node` (port `port_of_node`) is already cabled to `peer`, the peer's port.
std::string Topology::existing_peer_port(const std::string &node, const std::string &port_of_node,
                                         const std::string &peer)
{
    const auto p = net.peer(node, port_of_node);
    return p.first == peer ? p.second : "";
}

void Topology::allocate()
{
    // Things that are already cabled keep their ports, so apply can be run again.
    for (auto &h : hosts)
        if (h.port.empty())
        {
            h.port = existing_peer_port(h.name, netsim::HOST_PORT, h.sw);
            if (!h.port.empty())
                devs[h.sw].used.insert(h.port);
        }
    for (auto &name : dev_order)
    {
        Dev &d = devs[name];
        if (d.uplink.empty())
            continue;
        Dev &up = devs[d.uplink];
        for (const auto &p : d.ports)
        {
            const std::string theirs = existing_peer_port(d.name, p, up.name);
            if (!theirs.empty() && (d.upstream_port.empty() || d.upstream_port == theirs))
            {
                d.uplink_port = p;
                d.upstream_port = theirs;
                d.used.insert(p);
                up.used.insert(theirs);
                break;
            }
        }
    }
    for (auto &name : dev_order)
    {
        Dev &d = devs[name];
        if (d.uplink.empty())
            continue;
        if (d.uplink_port.empty())
            d.uplink_port = take_port(d, true);
        if (d.upstream_port.empty())
            d.upstream_port = take_port(devs[d.uplink], false);
    }
    for (auto &h : hosts)
        if (h.port.empty())
            h.port = take_port(devs[h.sw], false);
}

// ---- commands -----------------------------------------------------------------

std::string vlan_list(const std::set<int> &v)
{
    std::string s;
    for (int x : v)
        s += (s.empty() ? "" : ",") + std::to_string(x);
    return s;
}

std::vector<std::string> Topology::device_config(Dev &d)
{
    std::vector<std::string> c;
    const bool sw = d.type == "switch";
    if (sw)
        for (int id : d.vlans)
            if (id != 1)
            {
                c.push_back("vlan " + std::to_string(id));
                if (vlans.count(id) && !vlans[id].name.empty())
                    c.push_back(" name " + vlans[id].name);
            }
    if (d.routing)
        c.push_back("ip routing");
    for (const auto &[id, vl] : vlans)
        if (vl.gw_dev == d.name)
        {
            c.push_back("interface vlan " + std::to_string(id));
            if (!vl.name.empty())
                c.push_back(" description " + vl.name + " gateway");
            c.push_back(" ip address " + ip_str(vl.gw) + " " + ip_str(vl.mask));
            c.push_back(" no shutdown");
        }
    // Router ports start shut down: open every port this file uses.
    std::set<std::string> opened;
    for (const auto &i : d.ifs)
    {
        const std::string parent = i.port.substr(0, i.port.find('.'));
        if (!sw && parent != i.port && !opened.count(parent))
        {
            bool explicit_parent = false;
            for (const auto &j : d.ifs)
                explicit_parent |= j.port == parent;
            if (!explicit_parent)
            {
                c.push_back("interface " + port_arg(parent));
                c.push_back(" no shutdown");
            }
            opened.insert(parent);
        }
        c.push_back("interface " + port_arg(i.port));
        if (!i.description.empty())
            c.push_back(" description " + i.description);
        if (!sw && parent != i.port)
            c.push_back(" encapsulation dot1Q " + std::to_string(i.vlan));
        if (sw && i.ip)
            c.push_back(" no switchport");
        if (sw && i.trunk)
        {
            c.push_back(" switchport mode trunk");
            if (!i.allowed.empty())
                c.push_back(" switchport trunk allowed vlan " + i.allowed);
        }
        else if (sw && i.vlan)
        {
            c.push_back(" switchport mode access");
            c.push_back(" switchport access vlan " + std::to_string(i.vlan));
        }
        if (i.ip)
            c.push_back(" ip address " + ip_str(i.ip) + " " + ip_str(i.mask));
        c.push_back(i.shutdown ? " shutdown" : " no shutdown");
        opened.insert(i.port);
    }
    if (!sw)
        for (const auto &l : links)
            for (const auto &[n, p] : {std::pair{l.a, l.ap}, std::pair{l.b, l.bp}})
                if (n == d.name && !opened.count(p))
                {
                    c.push_back("interface " + port_arg(p));
                    c.push_back(" no shutdown");
                    opened.insert(p);
                }
    // Trunks: up to the uplink switch, and down to every switch below this one.
    auto trunk = [&](const std::string &port, const std::string &desc, const std::set<int> &allowed) {
        c.push_back("interface " + port_arg(port));
        c.push_back(" description " + desc);
        c.push_back(" switchport mode trunk");
        if (!allowed.empty())
            c.push_back(" switchport trunk allowed vlan " + vlan_list(allowed));
    };
    if (!d.uplink.empty())
        trunk(d.uplink_port, "uplink to " + d.uplink, d.vlans);
    for (const auto &name : dev_order)
        if (devs[name].uplink == d.name)
            trunk(devs[name].upstream_port, "downlink to " + name, devs[name].vlans);
    for (const auto &line : d.host_ports)
        c.push_back(line);
    for (const auto &r : d.routes)
    {
        const auto w = netsim::split_words(r);
        uint32_t a, m;
        parse_cidr(w[0], a, m);
        c.push_back("ip route " + ip_str(a & m) + " " + ip_str(m) + " " + w[1]);
    }
    // ACLs in config: are rebuilt from scratch, so applying the file again
    // doesn't add their entries twice.
    std::istringstream raw(d.raw);
    std::set<std::string> cleared;
    for (std::string line; std::getline(raw, line);)
    {
        if (line.empty() || line.find_first_not_of(" !") == std::string::npos)
            continue;
        const auto w = netsim::split_words(netsim::lower(line));
        std::string acl;
        if (w.size() >= 4 && w[0] == "ip" && w[1] == "access-list" && (w[2] == "extended" || w[2] == "standard"))
            acl = "ip access-list " + w[2] + " " + netsim::split_words(line)[3];
        else if (w.size() >= 2 && w[0] == "access-list")
            acl = "access-list " + w[1];
        if (!acl.empty() && cleared.insert(acl).second)
            c.push_back("no " + acl);
        c.push_back(line);
    }
    return c;
}

std::vector<std::string> Topology::commands()
{
    allocate();
    // VLANs each switch needs: its hosts' VLANs, the VLANs it routes, and
    // everything the switches below it carry.
    for (const auto &h : hosts)
        if (devs[h.sw].type == "switch")
            devs[h.sw].vlans.insert(h.vlan);
    for (bool grew = true; grew;)
    {
        grew = false;
        for (auto &name : dev_order)
        {
            Dev &d = devs[name];
            if (d.uplink.empty())
                continue;
            for (int v : d.vlans)
                grew |= devs[d.uplink].vlans.insert(v).second;
        }
    }
    for (auto &h : hosts)
    {
        Dev &d = devs[h.sw];
        d.host_ports.push_back("interface " + port_arg(h.port));
        d.host_ports.push_back(" description " + h.name);
        if (d.type == "switch")
        {
            d.host_ports.push_back(" switchport mode access");
            d.host_ports.push_back(" switchport access vlan " + std::to_string(h.vlan));
        }
        else
            d.host_ports.push_back(" no shutdown");
    }

    std::vector<std::string> out;
    out.push_back("# Switches and routers");
    for (const auto &name : dev_order)
    {
        const Dev &d = devs[name];
        if (const netsim::Device *have = net.device(name))
        {
            if (have->type != d.type || have->model != d.model)
                throw at(d.line, name + " already exists as a " + have->type + " " + have->model +
                                     " (remove it first, or delete devices/ to start over)");
            continue;
        }
        if (vfs::exists("devices/" + name))
            throw at(d.line, "'" + name + "' already exists as a machine");
        out.push_back("add " + d.type + " " + name + " " + d.model);
    }
    out.push_back("# Machines (domain controllers first)");
    for (int dc = 1; dc >= 0; --dc)
        for (const auto &h : hosts)
        {
            if ((h.role == "dc") != (dc == 1))
                continue;
            if (net.device(h.name))
                throw at(h.line, "'" + h.name + "' already exists as a switch or router");
            if (vfs::exists("devices/" + h.name))
            {
                if (h.role == "dc" && machine_role(h.name) != "dc")
                    throw at(h.line, h.name + " already exists but is not a DC (remove machine " + h.name + " first)");
                continue;
            }
            out.push_back(h.role == "dc" ? "add dc " + h.name + " " + h.domain : "add machine " + h.name);
        }
    out.push_back("# Device configs");
    for (const auto &name : dev_order)
    {
        const auto c = device_config(devs[name]);
        if (c.empty())
            continue;
        out.push_back("console " + name);
        out.push_back("enable");
        out.push_back("configure terminal");
        out.insert(out.end(), c.begin(), c.end());
        out.push_back("end");
        out.push_back("exit");
    }
    out.push_back("# Cables between switches and routers");
    auto connect = [&](const std::string &a, const std::string &ap, const std::string &b, const std::string &bp) {
        if (net.peer(a, ap) == std::pair{b, bp})
            return;
        out.push_back("connect " + a + " " + port_arg(ap) + " " + b + " " + port_arg(bp));
    };
    for (const auto &l : links)
        connect(l.a, l.ap, l.b, l.bp);
    for (const auto &name : dev_order)
        if (!devs[name].uplink.empty())
            connect(name, devs[name].uplink_port, devs[name].uplink, devs[name].upstream_port);
    out.push_back("# Static addresses, then cable the machines (the rest get DHCP)");
    for (const auto &h : hosts)
        if (h.addr.ip)
        {
            const auto have = net.hosts.find(h.name);
            if (have != net.hosts.end() && have->second.ip == h.addr.ip && have->second.method == "static")
                continue;
            out.push_back("set ip " + h.name + " " + cidr(h.addr.ip, h.addr.mask) +
                          (h.addr.gw ? " " + ip_str(h.addr.gw) : ""));
        }
    for (const auto &h : hosts)
        if (net.peer(h.name, netsim::HOST_PORT) != std::pair{h.sw, h.port})
            out.push_back("connect " + h.name + " " + h.sw + " " + port_arg(h.port));
    out.push_back("# Domain joins");
    for (const auto &h : hosts)
        if (h.role != "dc" && h.join && !h.domain.empty() &&
            !(vfs::exists("devices/" + h.name) && machine_domain(h.name) == h.domain))
            out.push_back("join " + h.name + " " + h.domain);
    return out;
}

// ---- running scripts ----------------------------------------------------------

std::streambuf *saved_cout = nullptr;
std::ofstream apply_log;
std::string apply_file;
size_t apply_count = 0;
std::vector<std::string> apply_cmds;

bool read_file(const std::string &path, std::string &out)
{
    std::ifstream f(path);
    if (!f)
        return false;
    std::ostringstream ss;
    ss << f.rdbuf();
    out = ss.str();
    return true;
}

std::vector<std::string> script_lines(const std::string &text)
{
    std::vector<std::string> out;
    std::istringstream in(text);
    for (std::string line; std::getline(in, line);)
    {
        if (!line.empty() && line.back() == '\r')
            line.pop_back();
        const size_t a = line.find_first_not_of(" \t");
        if (a == std::string::npos || line[a] == '#')
            continue;
        out.push_back(line.substr(a));
    }
    return out;
}

void cmd_import(const std::vector<std::string> &w)
{
    if (w.size() != 2)
    {
        std::cout << "usage: import <script>   (a file of CHALKLINE commands, one per line; # starts a comment)\n";
        return;
    }
    const std::string ext = netsim::lower(fs::path(w[1]).extension().string());
    if (ext == ".yml" || ext == ".yaml")
    {
        std::cout << w[1] << " is a topology file: use  apply " << w[1] << "\n";
        return;
    }
    std::string text;
    if (!read_file(w[1], text))
    {
        std::cout << "can't read '" << w[1] << "'\n";
        return;
    }
    const auto lines = script_lines(text);
    std::cout << "importing " << lines.size() << " commands from " << w[1] << "\n";
    queue_script_lines(lines);
}

// Lines in the apply log that look like a command went wrong.
bool looks_like_error(const std::string &l)
{
    static const char *marks[] = {"usage:", "does not exist", "% Invalid", "% Incomplete", "% Ambiguous",
                                  "unknown ", "invalid ", "is not ", "already ", "can't ", "failed",
                                  "no free", "out of ", "Permission denied", "not connected"};
    for (const char *m : marks)
        if (l.find(m) != std::string::npos)
            return true;
    return false;
}

void finish_apply()
{
    if (!saved_cout)
        return;
    std::cout.flush();
    std::cout.rdbuf(saved_cout);
    saved_cout = nullptr;
    apply_log.close();
    // Each command is echoed after its prompt; anything that looks like an error
    // is reported with the command before it.
    std::vector<std::string> problems;
    std::ifstream in(LOG_FILE);
    std::string last_cmd;
    size_t next = 0;
    for (std::string l; std::getline(in, l);)
    {
        const std::string &cmd = next < apply_cmds.size() ? apply_cmds[next] : std::string();
        if (!cmd.empty() && l.size() >= cmd.size() && l.compare(l.size() - cmd.size(), cmd.size(), cmd) == 0)
        {
            last_cmd = l;
            ++next;
        }
        else if (looks_like_error(l))
            problems.push_back("  " + last_cmd + "\n      " + l);
    }
    std::cout << "applied " << apply_file << ": " << apply_count << " commands, "
              << (problems.empty() ? "no problems" : std::to_string(problems.size()) + " problem(s):") << "\n";
    for (const auto &p : problems)
        std::cout << p << "\n";
    std::cout << "full output: " << LOG_FILE << "    view it: webview\n";
}

void cmd_apply(const std::vector<std::string> &w)
{
    const bool dry = w.size() == 3 && (w[2] == "--dry-run" || w[2] == "-n");
    const bool exp = w.size() == 4 && w[2] == "--export";
    if (w.size() < 2 || (w.size() > 2 && !dry && !exp))
    {
        std::cout << "usage: apply <topology.yml> [--dry-run | --export <script>]\n";
        return;
    }
    std::string text;
    if (!read_file(w[1], text))
    {
        std::cout << "can't read '" << w[1] << "'\n";
        return;
    }
    Topology t;
    std::vector<std::string> cmds;
    try
    {
        t.load(yaml::parse(text));
        cmds = t.commands();
    }
    catch (const std::exception &e)
    {
        std::cout << w[1] << ": " << e.what() << "\nnothing was changed\n";
        return;
    }
    const auto run = script_lines([&] {
        std::string s;
        for (const auto &c : cmds)
            s += c + "\n";
        return s;
    }());
    if (dry || exp)
    {
        std::ostringstream o;
        o << "# CHALKLINE script made by: apply " << w[1] << " --export\n";
        if (!t.title.empty())
            o << "# " << t.title << "\n";
        o << "# Run it with: import <this file>\n";
        for (const auto &c : cmds)
            o << (c[0] == '#' ? "\n" : "") << c << "\n";
        if (dry)
            std::cout << o.str() << "\n(" << run.size() << " commands; nothing was changed)\n";
        else
        {
            std::ofstream f(w[3]);
            if (!(f << o.str()))
                std::cout << "can't write '" << w[3] << "'\n";
            else
                std::cout << "wrote " << run.size() << " commands to " << w[3] << " (run them with: import " << w[3]
                          << ")\n";
        }
        return;
    }
    if (run.empty())
    {
        std::cout << w[1] << ": nothing to do, the network already matches\n";
        return;
    }
    fs::create_directories(netsim::NET_DIR);
    if (!t.title.empty())
        std::ofstream(TITLE_FILE) << t.title << "\n";
    std::cout << "applying " << w[1] << (t.title.empty() ? "" : " (" + t.title + ")") << ": " << t.devs.size()
              << " switches/routers, " << t.hosts.size() << " machines, " << run.size() << " commands...\n"
              << std::flush;
    apply_log.open(LOG_FILE);
    apply_file = w[1];
    apply_count = run.size();
    apply_cmds = run;
    saved_cout = std::cout.rdbuf(apply_log.rdbuf());
    auto queued = run;
    queued.push_back(DONE_MARK);
    queue_script_lines(queued);
}

} // namespace

std::string title()
{
    std::ifstream f(TITLE_FILE);
    std::string t;
    std::getline(f, t);
    return t;
}

bool handle_top_level(const std::string &input)
{
    if (input == DONE_MARK)
    {
        finish_apply();
        return true;
    }
    const auto w = netsim::split_words(input);
    if (w.empty())
        return false;
    const std::string c0 = netsim::lower(w[0]);
    if (c0 == "import")
        cmd_import(w);
    else if (c0 == "apply")
        cmd_apply(w);
    else
        return false;
    return true;
}

} // namespace topo
