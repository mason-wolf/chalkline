#pragma once

// Internal data model for simulated switches and routers (see netsim.h for the
// public API).
//
// Everything lives under devices/.net/:
//   devices.txt      one "name type model" line per switch/router
//   <name>.cfg       the device's running-config (Cisco IOS style). It is loaded
//                    by replaying it through the same config commands you type.
//   <name>.log       the device's logging buffer (show logging)
//   <name>.counters  ACL hit counters ("acl seq hits")
//   links.txt        cables: "nodeA|portA|nodeB|portB" (a Windows host's port is "Ethernet")
//   hosts.txt        host addressing: "host ip mask gateway method" (method = dhcp|static|apipa)

#include <cstdint>
#include <map>
#include <set>
#include <string>
#include <vector>

namespace netsim {

const std::string NET_DIR = "devices/.net";
const std::string HOST_PORT = "Ethernet";

// ---- IPv4 helpers -----------------------------------------------------------
bool parse_ip(const std::string &s, uint32_t &out);
std::string ip_str(uint32_t ip);
int mask_to_prefix(uint32_t mask); // -1 if not contiguous
uint32_t prefix_to_mask(int prefix);
std::string lower(std::string s);
std::vector<std::string> split_words(const std::string &s);

// ---- ACLs -------------------------------------------------------------------
struct PortMatch
{
    std::string op; // "", eq, neq, lt, gt, range
    int a = 0, b = 0;
    bool matches(int port) const;
    std::string str() const; // " eq 445"
};

struct AclEntry
{
    int seq = 0;
    bool remark = false;
    std::string remark_text;
    bool permit = true;
    std::string proto; // "" for standard ACLs, else ip|icmp|tcp|udp
    uint32_t src = 0, src_wc = 0xFFFFFFFF;
    uint32_t dst = 0, dst_wc = 0xFFFFFFFF;
    PortMatch sport, dport;
    int icmp_type = -1;
    bool established = false;
    bool log = false;
    std::string text() const;     // canonical "permit tcp any host 1.2.3.4 eq 445 log"
    std::string show_text() const; // as printed by show access-lists
    std::string wc_text_std() const;
};

struct Acl
{
    std::string name;
    bool extended = true;
    std::vector<AclEntry> entries;
    int next_seq() const;
};

// ---- Interfaces / devices ---------------------------------------------------
struct Interface
{
    std::string name; // canonical, e.g. GigabitEthernet1/0/1, Vlan10, GigabitEthernet0/0/0.10
    std::string description;
    bool shutdown = false;
    bool switchport = false; // L2 switch port
    bool trunk = false;      // switchport mode trunk
    int access_vlan = 1;
    std::set<int> allowed; // empty + allowed_all => all
    bool allowed_all = true;
    int native_vlan = 1;
    uint32_t ip = 0, mask = 0;
    std::string acl_in, acl_out;
    int dot1q = 0;      // subinterface VLAN tag
    std::string parent; // subinterface parent
    int svi_vlan = 0;   // VlanN interface
    bool carries(int vlan) const;
};

struct StaticRoute
{
    uint32_t net = 0, mask = 0;
    uint32_t next_hop = 0;
    std::string out_if;
    int distance = 1;
};

struct Device
{
    std::string name, type, model; // type = switch | router
    std::map<int, std::string> vlans;
    std::vector<Interface> ifs;
    bool ip_routing = false;
    uint32_t default_gateway = 0;
    std::vector<StaticRoute> routes;
    std::map<std::string, Acl> acls;
    std::map<std::string, std::map<int, long long>> hits; // acl -> seq -> matches

    bool is_router() const { return type == "router"; }
    bool routes_packets() const { return is_router() || ip_routing; }
    Interface *find_if(const std::string &canonical);
    const Interface *find_if(const std::string &canonical) const;
    std::string mac_for(const std::string &ifname) const; // xxxx.xxxx.xxxx
};

struct Model
{
    std::string name, type, description;
    std::vector<std::string> ports; // physical ports in order
};
const std::vector<Model> &models();
const Model *find_model(const std::string &name);

// ---- Interface names --------------------------------------------------------
// "gi1/0/1", "g 1/0/1", "GigabitEthernet1/0/1", "vlan 10", "te1/1/1", "gi0/0/0.10"
// Returns "" if it doesn't look like an interface name.
std::string canonical_if(const std::string &text);
std::string short_if(const std::string &canonical);       // Gi1/0/1, Vl10
std::string cdp_if(const std::string &canonical);         // "Gig 1/0/1"

// ---- The whole network --------------------------------------------------------
struct HostAddr
{
    uint32_t ip = 0, mask = 0, gw = 0;
    std::string method; // dhcp | static | apipa
};

struct Endpoint // something with an IP address on a broadcast domain
{
    std::string node, ifname;
    uint32_t ip = 0, mask = 0;
    std::string mac; // xxxx.xxxx.xxxx
    bool host = false;
};

class Network
{
public:
    std::map<std::string, Device> devices;
    std::map<std::string, std::pair<std::string, std::string>> links; // "node|port" -> (node, port)
    std::map<std::string, HostAddr> hosts;
    std::multiset<uint32_t> host_ips; // every host IP, for quick "is this address free"

    void set_host(const std::string &name, const HostAddr &a); // updates hosts + host_ips
    void erase_host(const std::string &name);

    void load();
    void save_device(const std::string &name);
    void save_links();
    void append_link(const std::string &a, const std::string &ap, const std::string &b, const std::string &bp);
    void append_host(const std::string &name);
    void save_hosts();
    void save_counters(const std::string &name);
    void log(const std::string &device, const std::string &message);

    Device *device(const std::string &name);
    bool linked(const std::string &node, const std::string &port) const;
    std::pair<std::string, std::string> peer(const std::string &node, const std::string &port) const;
    void connect(const std::string &a, const std::string &ap, const std::string &b, const std::string &bp);
    void disconnect(const std::string &node, const std::string &port);

    // Link / interface state
    bool port_up(const std::string &node, const std::string &port) const; // physical: admin up + cable + peer admin up
    bool if_up(const Device &d, const Interface &i) const;                // line protocol for any interface
    bool if_admin_up(const Device &d, const Interface &i) const;

    // Everything with an IP in the same broadcast domain as (node, l3 interface).
    std::vector<Endpoint> segment(const std::string &node, const std::string &ifname, bool hosts_too = true) const;
    // Every MAC a switch can see, per (vlan, port).
    struct MacEntry { int vlan; std::string mac, port; };
    std::vector<MacEntry> mac_table(const std::string &sw) const;
    // L3 interfaces (with IP, line protocol up) of a node, hosts included.
    std::vector<Endpoint> l3_interfaces(const std::string &node) const;
    std::string host_mac(const std::string &host) const; // xxxx.xxxx.xxxx (cached)
    void forget_mac(const std::string &host) { mac_cache.erase(host); }

    struct Route { char code; uint32_t net, mask, next_hop; std::string out_if; int distance; };
    std::vector<Route> routing_table(const std::string &node) const;

    // Packet walk -----------------------------------------------------------
    struct Packet
    {
        uint32_t src = 0, dst = 0;
        std::string proto = "icmp"; // icmp|tcp|udp
        int sport = 0, dport = 0;
        int icmp_type = 8;
        bool reply = false; // return traffic (TCP ACK set / echo-reply)
    };
    struct Hop { std::string node; uint32_t ip; };
    struct Result
    {
        bool delivered = false;
        std::string fail;      // "", "net-unreachable", "host-unreachable", "acl", "ttl", "no-route-host"
        std::string fail_node; // where it stopped
        uint32_t fail_ip = 0;  // IP of the device that stopped it (for "Reply from X")
        std::string dst_node;
        std::vector<Hop> hops; // routers passed, then the destination
    };
    // count = number of packets for ACL counters/logging; 0 = dry run.
    Result send(const std::string &src_node, const Packet &p, int count);
    std::string owner_of(uint32_t ip) const; // node that has this IP, "" if none

private:
    mutable std::map<std::string, std::string> mac_cache;
    mutable bool skip_hosts = false; // set while looking only for gateways
    void flood(const std::string &node, const std::string &port, int tag, std::set<std::string> &seen,
               std::vector<Endpoint> &out) const;
    void flood_vlan(const std::string &sw, int vlan, const std::string &from_port, std::set<std::string> &seen,
                    std::vector<Endpoint> &out) const;
public:
    bool acl_check(const std::string &node, const std::string &ifname, bool inbound, const Packet &p, int count);
};

// Config replay: feeds one config line into a device. Used for loading and by the CLI.
struct ConfigContext
{
    std::string mode = "config"; // config, if, vlan, nacl
    std::vector<std::string> ifs; // interfaces being configured (range)
    std::vector<int> vlans;
    std::string acl;
};
// Returns "" on success, else an IOS-style error message.
std::string apply_config(Network &net, Device &d, ConfigContext &ctx, const std::string &line, bool interactive);
std::string running_config(const Network &net, const Device &d);
Device make_device(const std::string &name, const std::string &type, const std::string &model);

std::string syslog_time();
std::string win_mac(const std::string &cisco_mac); // aa-bb-cc-dd-ee-ff

} // namespace netsim
