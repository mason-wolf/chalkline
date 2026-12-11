// Forwarding engine: link state, broadcast domains (VLANs/trunks), routing
// tables and a hop-by-hop packet walk that applies ACLs. Good enough to answer
// "would this packet get there, which way, and what would the devices log",
// not a real protocol stack.

#include "model.h"
#include "../fs/vfs.h"

#include <algorithm>
#include <fstream>

namespace netsim {

std::string Network::host_mac(const std::string &host) const
{
    auto cached = mac_cache.find(host);
    if (cached != mac_cache.end())
        return cached->second;
    std::ifstream f(vfs::read_path("devices/" + host + "/mac.txt"));
    std::string m;
    std::getline(f, m);
    std::string hex;
    for (char c : m)
        if (std::isxdigit(static_cast<unsigned char>(c)))
            hex += static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    if (hex.size() != 12)
        return "0000.0000.0000";
    return mac_cache[host] = hex.substr(0, 4) + "." + hex.substr(4, 4) + "." + hex.substr(8, 4);
}

bool Network::port_up(const std::string &node, const std::string &port) const
{
    auto end_ok = [&](const std::string &n, const std::string &p) {
        auto it = devices.find(n);
        if (it == devices.end())
            return p == HOST_PORT; // a Windows host's NIC is always enabled
        const Interface *i = it->second.find_if(p);
        return i && !i->shutdown;
    };
    if (!end_ok(node, port))
        return false;
    const auto p = peer(node, port);
    return !p.first.empty() && end_ok(p.first, p.second);
}

bool Network::if_admin_up(const Device &d, const Interface &i) const
{
    if (i.shutdown)
        return false;
    if (!i.parent.empty())
    {
        const Interface *p = d.find_if(i.parent);
        return p && !p->shutdown;
    }
    return true;
}

bool Network::if_up(const Device &d, const Interface &i) const
{
    if (!if_admin_up(d, i))
        return false;
    if (!i.parent.empty())
        return port_up(d.name, i.parent);
    if (i.svi_vlan)
    {
        if (!d.vlans.count(i.svi_vlan))
            return false;
        for (const auto &p : d.ifs)
            if (p.switchport && p.carries(i.svi_vlan) && port_up(d.name, p.name))
                return true;
        return false;
    }
    return port_up(d.name, i.name);
}

std::vector<Endpoint> Network::l3_interfaces(const std::string &node) const
{
    std::vector<Endpoint> out;
    auto dit = devices.find(node);
    if (dit == devices.end())
    {
        auto h = hosts.find(node);
        if (h != hosts.end() && h->second.ip && port_up(node, HOST_PORT))
            out.push_back({node, HOST_PORT, h->second.ip, h->second.mask, host_mac(node), true});
        return out;
    }
    const Device &d = dit->second;
    for (const auto &i : d.ifs)
        if (!i.switchport && i.ip && if_up(d, i))
            out.push_back({node, i.name, i.ip, i.mask, d.mac_for(i.name), false});
    return out;
}

// Each (node, interface) once; `seen` doubles as the dedupe set so big VLANs stay linear.
static void add_endpoint(std::vector<Endpoint> &out, std::set<std::string> &seen, const Endpoint &e)
{
    if (seen.insert("ep|" + e.node + "|" + e.ifname).second)
        out.push_back(e);
}

void Network::flood_vlan(const std::string &sw, int vlan, const std::string &from_port, std::set<std::string> &seen,
                         std::vector<Endpoint> &out) const
{
    const std::string key = sw + "|vlan" + std::to_string(vlan);
    if (seen.count(key))
        return;
    seen.insert(key);
    const Device &d = devices.at(sw);
    if (!d.vlans.count(vlan))
        return;
    for (const auto &i : d.ifs)
    {
        if (i.svi_vlan == vlan && i.ip && if_up(d, i))
            add_endpoint(out, seen, {sw, i.name, i.ip, i.mask, d.mac_for(i.name), false});
        if (!i.switchport || i.name == from_port || !i.carries(vlan) || !port_up(sw, i.name))
            continue;
        const int tag = i.trunk && vlan != i.native_vlan ? vlan : 0;
        const auto p = peer(sw, i.name);
        flood(p.first, p.second, tag, seen, out);
    }
}

void Network::flood(const std::string &node, const std::string &port, int tag, std::set<std::string> &seen,
                    std::vector<Endpoint> &out) const
{
    if (!port_up(node, port))
        return;
    auto dit = devices.find(node);
    if (dit == devices.end())
    {
        auto h = hosts.find(node);
        if (tag == 0 && !skip_hosts && h != hosts.end() && h->second.ip)
            add_endpoint(out, seen, {node, HOST_PORT, h->second.ip, h->second.mask, host_mac(node), true});
        return;
    }
    const Device &d = dit->second;
    const Interface *i = d.find_if(port);
    if (!i)
        return;
    if (i->switchport)
    {
        int vlan;
        if (!i->trunk)
        {
            if (tag != 0)
                return;
            vlan = i->access_vlan;
        }
        else
            vlan = tag == 0 ? i->native_vlan : tag;
        if (!i->carries(vlan))
            return;
        flood_vlan(node, vlan, port, seen, out);
        return;
    }
    if (tag == 0)
    {
        if (i->ip)
            add_endpoint(out, seen, {node, i->name, i->ip, i->mask, d.mac_for(i->name), false});
        return;
    }
    for (const auto &s : d.ifs)
        if (s.parent == port && s.dot1q == tag && s.ip && !s.shutdown)
            add_endpoint(out, seen, {node, s.name, s.ip, s.mask, d.mac_for(s.name), false});
}

std::vector<Endpoint> Network::segment(const std::string &node, const std::string &ifname, bool hosts_too) const
{
    struct Reset { const Network *n; ~Reset() { n->skip_hosts = false; } } reset{this};
    skip_hosts = !hosts_too;
    std::vector<Endpoint> out;
    std::set<std::string> seen;
    auto dit = devices.find(node);
    if (dit == devices.end())
    {
        for (const auto &e : l3_interfaces(node))
            add_endpoint(out, seen, e);
        if (!port_up(node, HOST_PORT))
            return out;
        const auto p = peer(node, HOST_PORT);
        seen.insert("host|" + node);
        flood(p.first, p.second, 0, seen, out);
        return out;
    }
    const Device &d = dit->second;
    const Interface *i = d.find_if(ifname);
    if (!i || !if_up(d, *i))
        return out;
    if (i->ip)
        add_endpoint(out, seen, {node, i->name, i->ip, i->mask, d.mac_for(i->name), false});
    if (i->svi_vlan)
    {
        flood_vlan(node, i->svi_vlan, "", seen, out);
        return out;
    }
    if (!i->parent.empty())
    {
        const auto p = peer(node, i->parent);
        flood(p.first, p.second, i->dot1q, seen, out);
        return out;
    }
    const auto p = peer(node, i->name);
    flood(p.first, p.second, 0, seen, out);
    return out;
}

std::vector<Network::MacEntry> Network::mac_table(const std::string &sw) const
{
    std::vector<MacEntry> out;
    auto dit = devices.find(sw);
    if (dit == devices.end())
        return out;
    const Device &d = dit->second;
    for (const auto &i : d.ifs)
    {
        if (!i.switchport || !port_up(sw, i.name))
            continue;
        for (const auto &[vlan, name] : d.vlans)
        {
            if (!i.carries(vlan))
                continue;
            std::set<std::string> seen = {sw + "|vlan" + std::to_string(vlan)};
            std::vector<Endpoint> eps;
            const int tag = i.trunk && vlan != i.native_vlan ? vlan : 0;
            const auto p = peer(sw, i.name);
            flood(p.first, p.second, tag, seen, eps);
            // Other switches along the way show up by the MAC of the port facing us.
            if (devices.count(p.first) && devices.at(p.first).type == "switch")
                out.push_back({vlan, devices.at(p.first).mac_for(p.second), short_if(i.name)});
            for (const auto &e : eps)
                out.push_back({vlan, e.mac, short_if(i.name)});
        }
    }
    std::sort(out.begin(), out.end(), [](const MacEntry &a, const MacEntry &b) {
        return a.vlan != b.vlan ? a.vlan < b.vlan : a.mac < b.mac;
    });
    out.erase(std::unique(out.begin(), out.end(),
                          [](const MacEntry &a, const MacEntry &b) { return a.vlan == b.vlan && a.mac == b.mac; }),
              out.end());
    return out;
}

std::vector<Network::Route> Network::routing_table(const std::string &node) const
{
    std::vector<Route> rt;
    auto dit = devices.find(node);
    if (dit == devices.end())
    {
        auto h = hosts.find(node);
        if (h == hosts.end() || !h->second.ip || !port_up(node, HOST_PORT))
            return rt;
        rt.push_back({'C', h->second.ip & h->second.mask, h->second.mask, 0, HOST_PORT, 0});
        if (h->second.gw)
            rt.push_back({'S', 0, 0, h->second.gw, HOST_PORT, 1});
        return rt;
    }
    const Device &d = dit->second;
    const auto l3 = l3_interfaces(node);
    for (const auto &e : l3)
    {
        rt.push_back({'C', e.ip & e.mask, e.mask, 0, e.ifname, 0});
        rt.push_back({'L', e.ip, 0xFFFFFFFFu, 0, e.ifname, 0});
    }
    if (!d.routes_packets())
    {
        if (d.default_gateway)
            for (const auto &e : l3)
                if ((d.default_gateway & e.mask) == (e.ip & e.mask))
                    rt.push_back({'S', 0, 0, d.default_gateway, e.ifname, 1});
        return rt;
    }
    for (const auto &r : d.routes)
    {
        std::string out_if = r.out_if;
        if (!out_if.empty())
        {
            const Interface *i = d.find_if(out_if);
            if (!i || !if_up(d, *i))
                continue;
        }
        else
        {
            // recursive lookup of the next hop through connected networks
            for (const auto &e : l3)
                if ((r.next_hop & e.mask) == (e.ip & e.mask))
                    out_if = e.ifname;
            if (out_if.empty())
                continue;
        }
        rt.push_back({'S', r.net, r.mask, r.next_hop, out_if, r.distance});
    }
    return rt;
}

static const Network::Route *best_route(const std::vector<Network::Route> &rt, uint32_t dst)
{
    const Network::Route *best = nullptr;
    for (const auto &r : rt)
    {
        if ((dst & r.mask) != r.net)
            continue;
        if (!best || r.mask > best->mask || (r.mask == best->mask && r.distance < best->distance))
            best = &r;
    }
    return best;
}

std::string Network::owner_of(uint32_t ip) const
{
    for (const auto &[name, h] : hosts)
        if (h.ip == ip)
            return name;
    for (const auto &[name, d] : devices)
        for (const auto &i : d.ifs)
            if (i.ip == ip && !i.switchport)
                return name;
    return "";
}

static bool owns(const Network &net, const std::string &node, uint32_t ip)
{
    for (const auto &e : net.l3_interfaces(node))
        if (e.ip == ip)
            return true;
    return false;
}

static std::string log_line(const std::string &acl, bool permit, const Network::Packet &p, int count, bool standard)
{
    const std::string verdict = permit ? "permitted" : "denied";
    const std::string pk = std::to_string(count) + (count == 1 ? " packet" : " packets");
    if (standard)
        return "%SEC-6-IPACCESSLOGS: list " + acl + " " + verdict + " " + ip_str(p.src) + " " + pk;
    if (p.proto == "icmp")
        return "%SEC-6-IPACCESSLOGDP: list " + acl + " " + verdict + " icmp " + ip_str(p.src) + " -> " +
               ip_str(p.dst) + " (" + std::to_string(p.icmp_type) + "/0), " + pk;
    return "%SEC-6-IPACCESSLOGP: list " + acl + " " + verdict + " " + p.proto + " " + ip_str(p.src) + "(" +
           std::to_string(p.sport) + ") -> " + ip_str(p.dst) + "(" + std::to_string(p.dport) + "), " + pk;
}

bool Network::acl_check(const std::string &node, const std::string &ifname, bool inbound, const Packet &p, int count)
{
    Device *d = device(node);
    if (!d)
        return true;
    const Interface *i = d->find_if(ifname);
    if (!i)
        return true;
    const std::string name = inbound ? i->acl_in : i->acl_out;
    if (name.empty())
        return true;
    auto it = d->acls.find(name);
    if (it == d->acls.end())
        return true; // applying an ACL that doesn't exist permits everything (as on IOS)
    const Acl &acl = it->second;
    bool any_rule = false;
    for (const auto &e : acl.entries)
    {
        if (e.remark)
            continue;
        any_rule = true;
        bool m = ((p.src & ~e.src_wc) == e.src);
        if (acl.extended)
        {
            m = m && ((p.dst & ~e.dst_wc) == e.dst);
            if (e.proto == "icmp")
                m = m && p.proto == "icmp" && (e.icmp_type < 0 || e.icmp_type == p.icmp_type);
            else if (e.proto == "tcp" || e.proto == "udp")
                m = m && p.proto == e.proto && e.sport.matches(p.sport) && e.dport.matches(p.dport) &&
                    (!e.established || p.reply);
        }
        if (!m)
            continue;
        if (count > 0)
        {
            d->hits[name][e.seq] += count;
            save_counters(node);
            if (e.log)
                log(node, log_line(name, e.permit, p, count, !acl.extended));
        }
        return e.permit;
    }
    return !any_rule; // implicit deny (an ACL with no rules permits everything)
}

Network::Result Network::send(const std::string &src_node, const Packet &p, int count)
{
    Result r;
    std::string cur = src_node, ingress;
    uint32_t ingress_ip = p.src;
    bool first = true;
    for (int ttl = 0; ttl < 32; ++ttl)
    {
        if (!first && devices.count(cur) && !acl_check(cur, ingress, true, p, count))
        {
            r.fail = "acl";
            r.fail_node = cur;
            r.fail_ip = ingress_ip;
            return r;
        }
        if (owns(*this, cur, p.dst))
        {
            r.delivered = true;
            r.dst_node = cur;
            if (!r.hops.empty())
                r.hops.back().ip = p.dst;
            return r;
        }
        const bool router = devices.count(cur) && devices.at(cur).routes_packets();
        if (!first && !router)
        {
            r.fail = "not-forwarded"; // a host or L2-only switch got a packet that isn't for it
            r.fail_node = cur;
            return r;
        }
        const auto rt = routing_table(cur);
        const Route *route = best_route(rt, p.dst);
        if (!route)
        {
            r.fail = "net-unreachable";
            r.fail_node = cur;
            r.fail_ip = ingress_ip;
            return r;
        }
        if (devices.count(cur) && !acl_check(cur, route->out_if, false, p, count))
        {
            r.fail = "acl";
            r.fail_node = cur;
            r.fail_ip = ingress_ip;
            return r;
        }
        const uint32_t nh = route->next_hop ? route->next_hop : p.dst;
        const Endpoint *next = nullptr;
        const auto seg = segment(cur, route->out_if);
        for (const auto &e : seg)
            if (e.ip == nh && e.node != cur)
                next = &e;
        if (!next)
        {
            r.fail = "host-unreachable"; // ARP got no answer
            r.fail_node = cur;
            r.fail_ip = first ? p.src : ingress_ip;
            return r;
        }
        r.hops.push_back({next->node, next->ip});
        cur = next->node;
        ingress = next->ifname;
        ingress_ip = next->ip;
        first = false;
    }
    r.fail = "ttl";
    r.fail_node = cur;
    r.fail_ip = ingress_ip;
    return r;
}

} // namespace netsim
