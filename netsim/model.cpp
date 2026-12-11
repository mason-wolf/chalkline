#include "model.h"

#include <algorithm>
#include <chrono>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iomanip>
#include <iostream>
#include <sstream>

namespace fs = std::filesystem;

namespace netsim {

// ---- helpers ---------------------------------------------------------------

bool parse_ip(const std::string &s, uint32_t &out)
{
    uint32_t v = 0;
    int parts = 0;
    size_t i = 0;
    while (parts < 4)
    {
        if (i >= s.size() || !std::isdigit(static_cast<unsigned char>(s[i])))
            return false;
        int n = 0, digits = 0;
        while (i < s.size() && std::isdigit(static_cast<unsigned char>(s[i])))
        {
            n = n * 10 + (s[i] - '0');
            if (++digits > 3 || n > 255)
                return false;
            ++i;
        }
        v = (v << 8) | static_cast<uint32_t>(n);
        ++parts;
        if (parts < 4)
        {
            if (i >= s.size() || s[i] != '.')
                return false;
            ++i;
        }
    }
    if (i != s.size())
        return false;
    out = v;
    return true;
}

std::string ip_str(uint32_t ip)
{
    return std::to_string(ip >> 24) + "." + std::to_string((ip >> 16) & 255) + "." +
           std::to_string((ip >> 8) & 255) + "." + std::to_string(ip & 255);
}

int mask_to_prefix(uint32_t mask)
{
    int p = 0;
    while (p < 32 && (mask & (0x80000000u >> p)))
        ++p;
    return prefix_to_mask(p) == mask ? p : -1;
}

uint32_t prefix_to_mask(int prefix)
{
    if (prefix <= 0)
        return 0;
    if (prefix >= 32)
        return 0xFFFFFFFFu;
    return 0xFFFFFFFFu << (32 - prefix);
}

std::string lower(std::string s)
{
    for (auto &c : s)
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}

std::vector<std::string> split_words(const std::string &s)
{
    std::vector<std::string> w;
    std::stringstream ss(s);
    std::string x;
    while (ss >> x)
        w.push_back(x);
    return w;
}

std::string syslog_time()
{
    using namespace std::chrono;
    const auto now = system_clock::now();
    const std::time_t t = system_clock::to_time_t(now);
    const int ms = static_cast<int>(duration_cast<milliseconds>(now.time_since_epoch()).count() % 1000);
    std::tm tm{};
    localtime_r(&t, &tm);
    std::ostringstream o;
    o << "*" << std::put_time(&tm, "%b %e %H:%M:%S") << "." << std::setw(3) << std::setfill('0') << ms;
    return o.str();
}

std::string win_mac(const std::string &m)
{
    std::string hex;
    for (char c : m)
        if (c != '.' && c != '-' && c != ':')
            hex += static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    std::string out;
    for (size_t i = 0; i + 1 < hex.size(); i += 2)
    {
        if (!out.empty())
            out += "-";
        out += hex.substr(i, 2);
    }
    return out;
}

// ---- ACL text --------------------------------------------------------------

static const std::vector<std::pair<std::string, int>> PORT_NAMES = {
    {"ftp-data", 20}, {"ftp", 21}, {"telnet", 23}, {"smtp", 25}, {"domain", 53}, {"bootps", 67},
    {"bootpc", 68}, {"tftp", 69}, {"www", 80}, {"pop3", 110}, {"sunrpc", 111}, {"ntp", 123},
    {"netbios-ns", 137}, {"netbios-dgm", 138}, {"netbios-ss", 139}, {"snmp", 161}, {"syslog", 514},
};

static std::string port_name(int port)
{
    for (const auto &p : PORT_NAMES)
        if (p.second == port)
            return p.first;
    return std::to_string(port);
}

static bool parse_port(const std::string &s, int &out)
{
    const std::string l = lower(s);
    for (const auto &p : PORT_NAMES)
        if (p.first == l)
        {
            out = p.second;
            return true;
        }
    if (l == "http")
    {
        out = 80;
        return true;
    }
    if (l.empty() || l.size() > 5 || !std::all_of(l.begin(), l.end(), ::isdigit))
        return false;
    out = std::stoi(l);
    return out <= 65535;
}

bool PortMatch::matches(int port) const
{
    if (op.empty())
        return true;
    if (op == "eq")
        return port == a;
    if (op == "neq")
        return port != a;
    if (op == "lt")
        return port < a;
    if (op == "gt")
        return port > a;
    return port >= a && port <= b;
}

std::string PortMatch::str() const
{
    if (op.empty())
        return "";
    if (op == "range")
        return " range " + port_name(a) + " " + port_name(b);
    return " " + op + " " + port_name(a);
}

static std::string addr_text(uint32_t ip, uint32_t wc)
{
    if (wc == 0xFFFFFFFFu)
        return "any";
    if (wc == 0)
        return "host " + ip_str(ip);
    return ip_str(ip) + " " + ip_str(wc);
}

static const std::vector<std::pair<std::string, int>> ICMP_TYPES = {
    {"echo-reply", 0}, {"unreachable", 3}, {"echo", 8}, {"time-exceeded", 11}};

std::string AclEntry::text() const
{
    if (remark)
        return "remark " + remark_text;
    std::string t = permit ? "permit" : "deny";
    if (proto.empty())
    {
        t += wc_text_std();
    }
    else
    {
        t += " " + proto + " " + addr_text(src, src_wc) + sport.str() + " " + addr_text(dst, dst_wc) + dport.str();
        for (const auto &it : ICMP_TYPES)
            if (it.second == icmp_type)
                t += " " + it.first;
        if (established)
            t += " established";
    }
    if (log)
        t += " log";
    return t;
}

std::string AclEntry::wc_text_std() const
{
    if (src_wc == 0xFFFFFFFFu)
        return " any";
    if (src_wc == 0)
        return " " + ip_str(src);
    return " " + ip_str(src) + " " + ip_str(src_wc);
}

std::string AclEntry::show_text() const
{
    if (remark || !proto.empty())
        return text();
    std::string t = permit ? "permit" : "deny";
    if (src_wc == 0xFFFFFFFFu)
        t += " any";
    else if (src_wc == 0)
        t += " " + ip_str(src);
    else
        t += " " + ip_str(src) + ", wildcard bits " + ip_str(src_wc);
    if (log)
        t += " log";
    return t;
}

int Acl::next_seq() const
{
    int m = 0;
    for (const auto &e : entries)
        m = std::max(m, e.seq);
    return (m / 10 + 1) * 10;
}

bool Interface::carries(int vlan) const
{
    if (!switchport)
        return false;
    if (!trunk)
        return access_vlan == vlan;
    return allowed_all || allowed.count(vlan);
}

// ---- models ----------------------------------------------------------------

const std::vector<Model> &models()
{
    static std::vector<Model> m;
    if (m.empty())
    {
        auto switch_ports = [](int n) {
            std::vector<std::string> p;
            for (int i = 1; i <= n; ++i)
                p.push_back("GigabitEthernet1/0/" + std::to_string(i));
            for (int i = 1; i <= 4; ++i)
                p.push_back("TenGigabitEthernet1/1/" + std::to_string(i));
            return p;
        };
        auto router_ports = [](int n) {
            std::vector<std::string> p;
            for (int i = 0; i < n; ++i)
                p.push_back("GigabitEthernet0/0/" + std::to_string(i));
            return p;
        };
        m.push_back({"C9300-24T", "switch", "Catalyst 9300 24-port access/L3 switch", switch_ports(24)});
        m.push_back({"C9300-48P", "switch", "Catalyst 9300 48-port PoE access/L3 switch", switch_ports(48)});
        m.push_back({"C8300-1N1S-6T", "router", "Catalyst 8300 edge router, 6x 1G", router_ports(6)});
        m.push_back({"ISR4331", "router", "ISR 4331 branch router, 3x 1G", router_ports(3)});
    }
    return m;
}

const Model *find_model(const std::string &name)
{
    for (const auto &m : models())
        if (lower(m.name) == lower(name))
            return &m;
    return nullptr;
}

// ---- interface names -------------------------------------------------------

std::string canonical_if(const std::string &text)
{
    std::string t;
    for (char c : text)
        if (c != ' ')
            t += c;
    const std::string l = lower(t);
    size_t i = 0;
    while (i < l.size() && std::isalpha(static_cast<unsigned char>(l[i])))
        ++i;
    const std::string kind = l.substr(0, i), num = l.substr(i);
    if (kind.empty() || num.empty() || !std::isdigit(static_cast<unsigned char>(num[0])))
        return "";
    for (char c : num)
        if (!std::isdigit(static_cast<unsigned char>(c)) && c != '/' && c != '.')
            return "";
    auto is = [&](const std::string &full, size_t min) { return kind.size() >= min && full.rfind(kind, 0) == 0; };
    if (is("gigabitethernet", 1))
        return "GigabitEthernet" + num;
    if (is("tengigabitethernet", 1))
        return "TenGigabitEthernet" + num;
    if (is("vlan", 1) && num.find('/') == std::string::npos && num.find('.') == std::string::npos)
        return "Vlan" + num;
    return "";
}

std::string short_if(const std::string &c)
{
    if (c.rfind("GigabitEthernet", 0) == 0)
        return "Gi" + c.substr(15);
    if (c.rfind("TenGigabitEthernet", 0) == 0)
        return "Te" + c.substr(18);
    if (c.rfind("Vlan", 0) == 0)
        return "Vl" + c.substr(4);
    return c;
}

std::string cdp_if(const std::string &c)
{
    if (c.rfind("GigabitEthernet", 0) == 0)
        return "Gig " + c.substr(15);
    if (c.rfind("TenGigabitEthernet", 0) == 0)
        return "Ten " + c.substr(18);
    return c;
}

// ---- devices ---------------------------------------------------------------

Interface *Device::find_if(const std::string &c)
{
    for (auto &i : ifs)
        if (i.name == c)
            return &i;
    return nullptr;
}

const Interface *Device::find_if(const std::string &c) const
{
    for (const auto &i : ifs)
        if (i.name == c)
            return &i;
    return nullptr;
}

std::string Device::mac_for(const std::string &ifname) const
{
    // Deterministic, Cisco-looking (OUI 00:1e:bd... style). Base from the name,
    // low byte from the interface position.
    const size_t h = std::hash<std::string>{}(name);
    int index = 0;
    for (size_t k = 0; k < ifs.size(); ++k)
        if (ifs[k].name == ifname)
            index = static_cast<int>(k) + 1;
    if (ifname.rfind("Vlan", 0) == 0)
        index = 0; // SVIs share the base MAC, like a real Catalyst
    const Interface *i = find_if(ifname);
    if (i && !i->parent.empty())
    {
        for (size_t k = 0; k < ifs.size(); ++k)
            if (ifs[k].name == i->parent)
                index = static_cast<int>(k) + 1; // subinterfaces use the parent MAC
    }
    std::ostringstream o;
    o << std::hex << std::setfill('0') << "00" << std::setw(2) << ((h >> 8) & 0xff) << "." << std::setw(2)
      << ((h >> 16) & 0xff) << std::setw(2) << ((h >> 24) & 0xff) << "." << std::setw(2) << ((h >> 32) & 0xff)
      << std::setw(2) << (index & 0xff);
    return o.str();
}

Device make_device(const std::string &name, const std::string &type, const std::string &model)
{
    Device d;
    d.name = name;
    d.type = type;
    d.model = model;
    const Model *m = find_model(model);
    if (type == "switch")
    {
        d.vlans[1] = "default";
        for (const auto &p : m->ports)
        {
            Interface i;
            i.name = p;
            i.switchport = true;
            d.ifs.push_back(i);
        }
        Interface v;
        v.name = "Vlan1";
        v.svi_vlan = 1;
        v.shutdown = true;
        d.ifs.push_back(v);
    }
    else
    {
        d.ip_routing = true;
        for (const auto &p : m->ports)
        {
            Interface i;
            i.name = p;
            i.shutdown = true; // router ports start shut down, like the real thing
            d.ifs.push_back(i);
        }
    }
    return d;
}

// ---- persistence -----------------------------------------------------------

static std::vector<std::string> read_lines(const std::string &path)
{
    std::vector<std::string> lines;
    std::ifstream f(path);
    std::string l;
    while (std::getline(f, l))
    {
        if (!l.empty() && l.back() == '\r')
            l.pop_back();
        lines.push_back(l);
    }
    return lines;
}

static std::vector<std::string> split(const std::string &s, char sep)
{
    std::vector<std::string> out;
    std::string cur;
    for (char c : s)
    {
        if (c == sep)
        {
            out.push_back(cur);
            cur.clear();
        }
        else
            cur += c;
    }
    out.push_back(cur);
    return out;
}

void Network::load()
{
    devices.clear();
    links.clear();
    hosts.clear();
    host_ips.clear();
    for (const auto &line : read_lines(NET_DIR + "/devices.txt"))
    {
        const auto w = split_words(line);
        if (w.size() != 3 || !find_model(w[2]))
            continue;
        Device d = make_device(w[0], w[1], w[2]);
        devices[w[0]] = d;
    }
    for (const auto &line : read_lines(NET_DIR + "/links.txt"))
    {
        const auto p = split(line, '|');
        if (p.size() == 4)
        {
            links[p[0] + "|" + p[1]] = {p[2], p[3]};
            links[p[2] + "|" + p[3]] = {p[0], p[1]};
        }
    }
    for (const auto &line : read_lines(NET_DIR + "/hosts.txt"))
    {
        const auto w = split_words(line);
        HostAddr h;
        if (w.size() == 5 && parse_ip(w[1], h.ip) && parse_ip(w[2], h.mask) && parse_ip(w[3], h.gw))
        {
            h.method = w[4];
            set_host(w[0], h);
        }
    }
    for (auto &[name, d] : devices)
    {
        ConfigContext ctx;
        // The saved config lists "shutdown" explicitly, so start every port enabled.
        if (fs::exists(NET_DIR + "/" + name + ".cfg"))
            for (auto &i : d.ifs)
                i.shutdown = false;
        for (const auto &line : read_lines(NET_DIR + "/" + name + ".cfg"))
        {
            if (line.empty() || line[0] == '!' || line == "end" || line.rfind("version", 0) == 0 ||
                line.rfind("service", 0) == 0 || line.rfind("hostname", 0) == 0)
                continue;
            if (line[0] != ' ')
                ctx = ConfigContext{};
            apply_config(*this, d, ctx, line, false);
        }
        for (const auto &line : read_lines(NET_DIR + "/" + name + ".counters"))
        {
            const auto w = split_words(line);
            if (w.size() == 3)
                d.hits[w[0]][std::stoi(w[1])] = std::stoll(w[2]);
        }
    }
}

void Network::save_device(const std::string &name)
{
    fs::create_directories(NET_DIR);
    {
        std::ofstream idx(NET_DIR + "/devices.txt");
        for (const auto &[n, d] : devices)
            idx << n << " " << d.type << " " << d.model << "\n";
    }
    auto it = devices.find(name);
    if (it == devices.end())
    {
        fs::remove(NET_DIR + "/" + name + ".cfg");
        fs::remove(NET_DIR + "/" + name + ".log");
        fs::remove(NET_DIR + "/" + name + ".counters");
        return;
    }
    std::ofstream f(NET_DIR + "/" + name + ".cfg");
    const std::string cfg = running_config(*this, it->second);
    f << cfg.substr(cfg.find("!\n")); // drop the "Building configuration..." banner
}

void Network::save_counters(const std::string &name)
{
    auto it = devices.find(name);
    if (it == devices.end())
        return;
    std::ofstream f(NET_DIR + "/" + name + ".counters");
    for (const auto &[acl, seqs] : it->second.hits)
        for (const auto &[seq, n] : seqs)
            if (n)
                f << acl << " " << seq << " " << n << "\n";
}

void Network::save_links()
{
    fs::create_directories(NET_DIR);
    std::ofstream f(NET_DIR + "/links.txt");
    std::set<std::string> done;
    for (const auto &[key, peer] : links)
    {
        const std::string other = peer.first + "|" + peer.second;
        if (done.count(other))
            continue;
        done.insert(key);
        f << key << "|" << other << "\n";
    }
}

void Network::save_hosts()
{
    fs::create_directories(NET_DIR);
    std::ofstream f(NET_DIR + "/hosts.txt");
    for (const auto &[name, h] : hosts)
        f << name << " " << ip_str(h.ip) << " " << ip_str(h.mask) << " " << ip_str(h.gw) << " " << h.method << "\n";
}

void Network::set_host(const std::string &name, const HostAddr &addr)
{
    const HostAddr a = addr; // copy first: addr may be this host's own entry, which erase_host frees
    erase_host(name);
    hosts[name] = a;
    host_ips.insert(a.ip);
}

void Network::erase_host(const std::string &name)
{
    auto it = hosts.find(name);
    if (it == hosts.end())
        return;
    auto ip = host_ips.find(it->second.ip);
    if (ip != host_ips.end())
        host_ips.erase(ip);
    hosts.erase(it);
}

void Network::append_link(const std::string &a, const std::string &ap, const std::string &b, const std::string &bp)
{
    fs::create_directories(NET_DIR);
    std::ofstream(NET_DIR + "/links.txt", std::ios::app) << a << "|" << ap << "|" << b << "|" << bp << "\n";
}

void Network::append_host(const std::string &name)
{
    const HostAddr &h = hosts.at(name);
    fs::create_directories(NET_DIR);
    std::ofstream(NET_DIR + "/hosts.txt", std::ios::app)
        << name << " " << ip_str(h.ip) << " " << ip_str(h.mask) << " " << ip_str(h.gw) << " " << h.method << "\n";
}

void Network::log(const std::string &device, const std::string &message)
{
    if (!devices.count(device))
        return;
    fs::create_directories(NET_DIR);
    std::ofstream f(NET_DIR + "/" + device + ".log", std::ios::app);
    f << syslog_time() << ": " << message << "\n";
}

Device *Network::device(const std::string &name)
{
    auto it = devices.find(name);
    return it == devices.end() ? nullptr : &it->second;
}

bool Network::linked(const std::string &node, const std::string &port) const
{
    return links.count(node + "|" + port) > 0;
}

std::pair<std::string, std::string> Network::peer(const std::string &node, const std::string &port) const
{
    auto it = links.find(node + "|" + port);
    if (it == links.end())
        return {"", ""};
    return it->second;
}

void Network::connect(const std::string &a, const std::string &ap, const std::string &b, const std::string &bp)
{
    links[a + "|" + ap] = {b, bp};
    links[b + "|" + bp] = {a, ap};
}

void Network::disconnect(const std::string &node, const std::string &port)
{
    const auto p = peer(node, port);
    links.erase(node + "|" + port);
    if (!p.first.empty())
        links.erase(p.first + "|" + p.second);
}

// ---- running-config --------------------------------------------------------

static std::string vlan_list(const std::set<int> &v)
{
    std::string out;
    for (auto it = v.begin(); it != v.end();)
    {
        int start = *it, end = start;
        auto next = std::next(it);
        while (next != v.end() && *next == end + 1)
        {
            end = *next;
            ++next;
        }
        if (!out.empty())
            out += ",";
        out += std::to_string(start);
        if (end > start)
            out += "-" + std::to_string(end);
        it = next;
    }
    return out;
}

std::string running_config(const Network &, const Device &d)
{
    std::ostringstream o;
    o << "Building configuration...\n\nCurrent configuration : " << (2000 + d.ifs.size() * 40) << " bytes\n";
    o << "!\nversion 17.9\nservice timestamps debug datetime msec\nservice timestamps log datetime msec\n!\n";
    o << "hostname " << d.name << "\n!\n";
    if (d.type == "switch" && d.ip_routing)
        o << "ip routing\n!\n";
    if (d.type == "switch")
    {
        for (const auto &[id, name] : d.vlans)
        {
            if (id == 1)
                continue;
            o << "vlan " << id << "\n";
            if (name != "VLAN" + std::string(4 - std::min<size_t>(4, std::to_string(id).size()), '0') + std::to_string(id))
                o << " name " << name << "\n";
            o << "!\n";
        }
    }
    for (const auto &i : d.ifs)
    {
        o << "interface " << i.name << "\n";
        if (!i.description.empty())
            o << " description " << i.description << "\n";
        if (i.dot1q)
            o << " encapsulation dot1Q " << i.dot1q << "\n";
        if (d.type == "switch" && i.svi_vlan == 0 && !i.switchport)
            o << " no switchport\n";
        if (i.switchport)
        {
            if (i.access_vlan != 1)
                o << " switchport access vlan " << i.access_vlan << "\n";
            if (i.native_vlan != 1)
                o << " switchport trunk native vlan " << i.native_vlan << "\n";
            if (!i.allowed_all)
                o << " switchport trunk allowed vlan " << (i.allowed.empty() ? "none" : vlan_list(i.allowed)) << "\n";
            o << " switchport mode " << (i.trunk ? "trunk" : "access") << "\n";
        }
        else
        {
            if (i.ip)
                o << " ip address " << ip_str(i.ip) << " " << ip_str(i.mask) << "\n";
            else
                o << " no ip address\n";
            if (!i.acl_in.empty())
                o << " ip access-group " << i.acl_in << " in\n";
            if (!i.acl_out.empty())
                o << " ip access-group " << i.acl_out << " out\n";
        }
        if (i.shutdown)
            o << " shutdown\n";
        o << "!\n";
    }
    if (d.default_gateway)
        o << "ip default-gateway " << ip_str(d.default_gateway) << "\n";
    for (const auto &r : d.routes)
    {
        o << "ip route " << ip_str(r.net) << " " << ip_str(r.mask);
        if (!r.out_if.empty())
            o << " " << r.out_if;
        if (r.next_hop)
            o << " " << ip_str(r.next_hop);
        if (r.distance != 1)
            o << " " << r.distance;
        o << "\n";
    }
    if (d.default_gateway || !d.routes.empty())
        o << "!\n";
    for (const auto &[name, acl] : d.acls)
    {
        o << "ip access-list " << (acl.extended ? "extended " : "standard ") << name << "\n";
        for (const auto &e : acl.entries)
            o << " " << e.seq << " " << e.text() << "\n";
        o << "!\n";
    }
    o << "line con 0\n stopbits 1\nline vty 0 4\n login local\n transport input ssh\n!\nend\n";
    return o.str();
}

// ---- config commands -------------------------------------------------------

namespace {

bool kw(const std::string &tok, const std::string &word, size_t min = 1)
{
    const std::string l = lower(tok);
    return l.size() >= min && word.rfind(l, 0) == 0;
}

bool is_num(const std::string &s)
{
    return !s.empty() && s.size() < 10 && std::all_of(s.begin(), s.end(), ::isdigit);
}

bool parse_vlan_list(const std::string &s, std::set<int> &out)
{
    for (const auto &part : split(s, ','))
    {
        const auto dash = part.find('-');
        const std::string a = part.substr(0, dash), b = dash == std::string::npos ? a : part.substr(dash + 1);
        if (!is_num(a) || !is_num(b))
            return false;
        int x = std::stoi(a), y = std::stoi(b);
        if (x < 1 || y > 4094 || x > y)
            return false;
        for (int v = x; v <= y; ++v)
            out.insert(v);
    }
    return true;
}

// Parses "any" | "host A" | "A W" (A alone = host, for standard ACLs).
bool parse_addr(const std::vector<std::string> &w, size_t &i, uint32_t &ip, uint32_t &wc, bool allow_bare)
{
    if (i >= w.size())
        return false;
    if (kw(w[i], "any", 2))
    {
        ip = 0;
        wc = 0xFFFFFFFFu;
        ++i;
        return true;
    }
    if (kw(w[i], "host", 2))
    {
        if (i + 1 >= w.size() || !parse_ip(w[i + 1], ip))
            return false;
        wc = 0;
        i += 2;
        return true;
    }
    if (!parse_ip(w[i], ip))
        return false;
    if (i + 1 < w.size() && parse_ip(w[i + 1], wc))
    {
        ip &= ~wc;
        i += 2;
        return true;
    }
    if (!allow_bare)
        return false;
    wc = 0;
    ++i;
    return true;
}

bool parse_port_match(const std::vector<std::string> &w, size_t &i, PortMatch &pm)
{
    if (i >= w.size())
        return true;
    const std::string op = lower(w[i]);
    if (op == "eq" || op == "neq" || op == "lt" || op == "gt")
    {
        if (i + 1 >= w.size() || !parse_port(w[i + 1], pm.a))
            return false;
        pm.op = op;
        i += 2;
    }
    else if (op == "range")
    {
        if (i + 2 >= w.size() || !parse_port(w[i + 1], pm.a) || !parse_port(w[i + 2], pm.b))
            return false;
        pm.op = op;
        i += 3;
    }
    return true;
}

// Parses an ACL entry body starting at "permit|deny|remark".
std::string parse_acl_entry(const std::vector<std::string> &w, size_t i, bool extended, AclEntry &e)
{
    if (i >= w.size())
        return "% Incomplete command.";
    if (kw(w[i], "remark", 3))
    {
        e.remark = true;
        for (size_t k = i + 1; k < w.size(); ++k)
            e.remark_text += (k > i + 1 ? " " : "") + w[k];
        return "";
    }
    if (kw(w[i], "permit", 1))
        e.permit = true;
    else if (kw(w[i], "deny", 1))
        e.permit = false;
    else
        return "% Invalid input detected at '^' marker.";
    ++i;
    if (!extended)
    {
        if (!parse_addr(w, i, e.src, e.src_wc, true))
            return i >= w.size() ? "% Incomplete command." : "% Invalid input detected at '^' marker.";
    }
    else
    {
        if (i >= w.size())
            return "% Incomplete command.";
        const std::string p = lower(w[i]);
        if (p != "ip" && p != "icmp" && p != "tcp" && p != "udp")
            return "% Invalid input detected at '^' marker. (protocols: ip, icmp, tcp, udp)";
        e.proto = p;
        ++i;
        if (!parse_addr(w, i, e.src, e.src_wc, false))
            return "% Incomplete command.";
        if (p == "tcp" || p == "udp")
            if (!parse_port_match(w, i, e.sport))
                return "% Invalid input detected at '^' marker.";
        if (!parse_addr(w, i, e.dst, e.dst_wc, false))
            return "% Incomplete command.";
        if (p == "tcp" || p == "udp")
            if (!parse_port_match(w, i, e.dport))
                return "% Invalid input detected at '^' marker.";
        if (p == "icmp" && i < w.size())
            for (const auto &it : ICMP_TYPES)
                if (lower(w[i]) == it.first)
                {
                    e.icmp_type = it.second;
                    ++i;
                    break;
                }
        if (p == "tcp" && i < w.size() && kw(w[i], "established", 3))
        {
            e.established = true;
            ++i;
        }
    }
    if (i < w.size() && (lower(w[i]) == "log" || lower(w[i]) == "log-input"))
    {
        e.log = true;
        ++i;
    }
    if (i < w.size())
        return "% Invalid input detected at '^' marker.";
    return "";
}

bool std_number(const std::string &n)
{
    if (!is_num(n))
        return false;
    int x = std::stoi(n);
    return (x >= 1 && x <= 99) || (x >= 1300 && x <= 1999);
}

bool ext_number(const std::string &n)
{
    if (!is_num(n))
        return false;
    int x = std::stoi(n);
    return (x >= 100 && x <= 199) || (x >= 2000 && x <= 2699);
}

std::string overlap_check(const Device &d, const std::string &self, uint32_t ip, uint32_t mask)
{
    for (const auto &i : d.ifs)
    {
        if (i.name == self || !i.ip)
            continue;
        const uint32_t shorter = mask_to_prefix(mask) < mask_to_prefix(i.mask) ? mask : i.mask;
        if ((ip & shorter) == (i.ip & shorter))
            return "% " + ip_str(ip & mask) + " overlaps with " + i.name;
    }
    return "";
}

// Expands "gi1/0/1 - 12 , gi1/0/20" into canonical names.
std::vector<std::string> expand_range(const std::string &text)
{
    std::vector<std::string> out;
    for (auto part : split(text, ','))
    {
        part.erase(std::remove(part.begin(), part.end(), ' '), part.end());
        if (part.empty())
            continue;
        const auto dash = part.find('-');
        if (dash == std::string::npos)
        {
            const std::string c = canonical_if(part);
            if (c.empty())
                return {};
            out.push_back(c);
            continue;
        }
        const std::string first = canonical_if(part.substr(0, dash));
        const std::string last = part.substr(dash + 1);
        const auto slash = first.find_last_of('/');
        if (first.empty() || slash == std::string::npos || !is_num(last))
            return {};
        const std::string base = first.substr(0, slash + 1);
        const int a = std::stoi(first.substr(slash + 1)), b = std::stoi(last);
        if (b < a)
            return {};
        for (int k = a; k <= b; ++k)
            out.push_back(base + std::to_string(k));
    }
    return out;
}

void link_change_logs(Network &net, const Device &d, const Interface &i, bool was_up)
{
    const bool now_up = net.if_up(d, i);
    if (i.svi_vlan || !i.parent.empty())
    {
        if (i.shutdown)
            net.log(d.name, "%LINK-5-CHANGED: Interface " + i.name + ", changed state to administratively down");
        if (was_up != now_up)
            net.log(d.name, "%LINEPROTO-5-UPDOWN: Line protocol on Interface " + i.name + ", changed state to " +
                                (now_up ? "up" : "down"));
        return;
    }
    if (i.shutdown)
        net.log(d.name, "%LINK-5-CHANGED: Interface " + i.name + ", changed state to administratively down");
    else
        net.log(d.name, "%LINK-3-UPDOWN: Interface " + i.name + ", changed state to " + (now_up ? "up" : "down"));
    if (was_up != now_up)
        net.log(d.name, "%LINEPROTO-5-UPDOWN: Line protocol on Interface " + i.name + ", changed state to " +
                            (now_up ? "up" : "down"));
    // the far end of the cable sees the change too
    const auto p = net.peer(d.name, i.name);
    if (Device *pd = net.device(p.first))
        if (const Interface *pi = pd->find_if(p.second))
            if (!pi->shutdown)
            {
                net.log(pd->name, "%LINK-3-UPDOWN: Interface " + pi->name + ", changed state to " + (now_up ? "up" : "down"));
                net.log(pd->name, "%LINEPROTO-5-UPDOWN: Line protocol on Interface " + pi->name +
                                      ", changed state to " + (now_up ? "up" : "down"));
            }
}

std::string apply_interface(Network &net, Device &d, Interface &i, const std::vector<std::string> &w, bool interactive)
{
    const bool no = !w.empty() && kw(w[0], "no", 2);
    const std::vector<std::string> a(w.begin() + (no ? 1 : 0), w.end());
    if (a.empty())
        return "% Incomplete command.";
    const bool phys = i.svi_vlan == 0 && i.parent.empty();

    if (kw(a[0], "description", 2))
    {
        i.description.clear();
        if (!no)
            for (size_t k = 1; k < a.size(); ++k)
                i.description += (k > 1 ? " " : "") + a[k];
        return "";
    }
    if (kw(a[0], "shutdown", 2))
    {
        const bool was = net.if_up(d, i);
        if (i.shutdown == !no)
            return "";
        i.shutdown = !no;
        if (interactive)
            link_change_logs(net, d, i, was);
        return "";
    }
    if (kw(a[0], "switchport", 2))
    {
        if (d.type != "switch" || !phys)
            return "% Invalid input detected at '^' marker.";
        if (a.size() == 1)
        {
            if (no)
            {
                i.switchport = false;
                i.trunk = false;
                i.access_vlan = 1;
                i.allowed_all = true;
                i.allowed.clear();
                i.native_vlan = 1;
            }
            else if (!i.switchport)
            {
                i.switchport = true;
                i.ip = i.mask = 0;
                i.acl_in.clear();
                i.acl_out.clear();
            }
            return "";
        }
        if (!i.switchport)
            return "% Command rejected: " + short_if(i.name) + " is not a switching port.";
        if (kw(a[1], "mode", 1))
        {
            if (no)
            {
                i.trunk = false;
                return "";
            }
            if (a.size() < 3)
                return "% Incomplete command.";
            if (kw(a[2], "access", 1))
                i.trunk = false;
            else if (kw(a[2], "trunk", 1))
                i.trunk = true;
            else
                return "% Invalid input detected at '^' marker. (access or trunk)";
            return "";
        }
        if (kw(a[1], "access", 1))
        {
            if (no)
            {
                i.access_vlan = 1;
                return "";
            }
            if (a.size() < 4 || !kw(a[2], "vlan", 1) || !is_num(a[3]))
                return "% Incomplete command.";
            const int v = std::stoi(a[3]);
            if (v < 1 || v > 4094)
                return "% Invalid input detected at '^' marker.";
            if (!d.vlans.count(v))
            {
                d.vlans[v] = "VLAN" + std::string(4 - std::min<size_t>(4, std::to_string(v).size()), '0') + std::to_string(v);
                if (interactive)
                    std::cout << "% Access VLAN does not exist. Creating vlan " << v << "\n";
            }
            i.access_vlan = v;
            return "";
        }
        if (kw(a[1], "trunk", 1))
        {
            if (a.size() < 3)
                return "% Incomplete command.";
            if (kw(a[2], "encapsulation", 1))
                return "";
            if (kw(a[2], "native", 1))
            {
                if (no)
                {
                    i.native_vlan = 1;
                    return "";
                }
                if (a.size() < 5 || !is_num(a[4]))
                    return "% Incomplete command.";
                i.native_vlan = std::stoi(a[4]);
                return "";
            }
            if (kw(a[2], "allowed", 1))
            {
                if (no)
                {
                    i.allowed_all = true;
                    i.allowed.clear();
                    return "";
                }
                if (a.size() < 5 || !kw(a[3], "vlan", 1))
                    return "% Incomplete command.";
                std::string op, list = a[4];
                if (kw(a[4], "add", 2) || kw(a[4], "remove", 2) || kw(a[4], "except", 2))
                {
                    op = lower(a[4]).substr(0, 2);
                    if (a.size() < 6)
                        return "% Incomplete command.";
                    list = a[5];
                }
                if (op.empty() && kw(list, "all", 2))
                {
                    i.allowed_all = true;
                    i.allowed.clear();
                    return "";
                }
                if (op.empty() && kw(list, "none", 2))
                {
                    i.allowed_all = false;
                    i.allowed.clear();
                    return "";
                }
                std::set<int> v;
                if (!parse_vlan_list(list, v))
                    return "% Invalid input detected at '^' marker.";
                std::set<int> cur;
                if (i.allowed_all)
                    for (int k = 1; k <= 4094; ++k)
                        cur.insert(k);
                else
                    cur = i.allowed;
                if (op.empty())
                    cur = v;
                else if (op == "ad")
                    cur.insert(v.begin(), v.end());
                else if (op == "re")
                    for (int k : v)
                        cur.erase(k);
                else
                {
                    cur.clear();
                    for (int k = 1; k <= 4094; ++k)
                        if (!v.count(k))
                            cur.insert(k);
                }
                i.allowed_all = cur.size() == 4094;
                i.allowed = i.allowed_all ? std::set<int>{} : cur;
                return "";
            }
        }
        return "% Invalid input detected at '^' marker.";
    }
    if (kw(a[0], "ip", 2) && a.size() >= 2 && kw(a[1], "address", 2))
    {
        if (i.switchport)
            return "% Invalid input detected at '^' marker. (" + short_if(i.name) +
                   " is a layer 2 port; use 'no switchport' first)";
        if (no)
        {
            i.ip = i.mask = 0;
            return "";
        }
        uint32_t ip, mask;
        if (a.size() < 4)
            return "% Incomplete command.";
        if (!parse_ip(a[2], ip) || !parse_ip(a[3], mask) || mask_to_prefix(mask) < 1 || mask_to_prefix(mask) > 31)
            return "% Invalid input detected at '^' marker.";
        if ((ip & ~mask) == 0 || (ip | mask) == 0xFFFFFFFFu)
            return "% Bad mask /" + std::to_string(mask_to_prefix(mask)) + " for address " + ip_str(ip);
        if (interactive)
        {
            const std::string err = overlap_check(d, i.name, ip, mask);
            if (!err.empty())
                return err;
        }
        i.ip = ip;
        i.mask = mask;
        return "";
    }
    if (kw(a[0], "ip", 2) && a.size() >= 2 && kw(a[1], "access-group", 2))
    {
        if (i.switchport)
            return "% Invalid input detected at '^' marker. (apply ACLs to routed ports, SVIs or router interfaces)";
        std::string name, dir;
        if (a.size() == 4)
        {
            name = a[2];
            dir = lower(a[3]);
        }
        else if (a.size() == 3 && no)
            dir = lower(a[2]);
        else
            return "% Incomplete command.";
        if (dir != "in" && dir != "out")
            return "% Invalid input detected at '^' marker.";
        std::string &slot = dir == "in" ? i.acl_in : i.acl_out;
        slot = no ? "" : name;
        return "";
    }
    if (kw(a[0], "encapsulation", 3))
    {
        if (i.parent.empty())
            return "% Invalid input detected at '^' marker. (encapsulation is for subinterfaces like Gi0/0/0.10)";
        if (no)
        {
            i.dot1q = 0;
            return "";
        }
        if (a.size() < 3 || lower(a[1]) != "dot1q" || !is_num(a[2]))
            return "% Incomplete command.";
        const int v = std::stoi(a[2]);
        for (const auto &o : d.ifs)
            if (o.parent == i.parent && o.name != i.name && o.dot1q == v)
                return "% Configuration of multiple subinterfaces of the same main interface with the same VID (" +
                       std::to_string(v) + ") is not permitted.";
        i.dot1q = v;
        return "";
    }
    if (kw(a[0], "speed", 2) || kw(a[0], "duplex", 2) || kw(a[0], "negotiation", 3) ||
        kw(a[0], "spanning-tree", 3) || kw(a[0], "cdp", 2))
        return ""; // accepted, not simulated
    return "% Invalid input detected at '^' marker.";
}

} // namespace


// ---- global config -----------------------------------------------------------

static std::string default_vlan_name(int v)
{
    std::string n = std::to_string(v);
    return "VLAN" + std::string(n.size() < 4 ? 4 - n.size() : 0, '0') + n;
}

static bool is_global_keyword(const std::vector<std::string> &w)
{
    if (w.empty())
        return false;
    size_t k = kw(w[0], "no", 2) ? 1 : 0;
    if (k >= w.size())
        return false;
    const std::string &x = w[k];
    if (kw(x, "interface", 3) || kw(x, "vlan", 2) || kw(x, "access-list", 3) || kw(x, "hostname", 3))
        return true;
    if (kw(x, "ip", 2) && k + 1 < w.size())
    {
        const std::string &y = w[k + 1];
        return kw(y, "route", 5) || kw(y, "routing", 5) || kw(y, "access-list", 3) || kw(y, "default-gateway", 3);
    }
    return false;
}

std::string apply_config(Network &net, Device &d, ConfigContext &ctx, const std::string &line, bool interactive)
{
    const auto w = split_words(line);
    if (w.empty())
        return "";

    if (ctx.mode != "config" && !is_global_keyword(w))
    {
        if (ctx.mode == "if")
        {
            for (const auto &name : ctx.ifs)
                if (Interface *i = d.find_if(name))
                {
                    const std::string err = apply_interface(net, d, *i, w, interactive);
                    if (!err.empty())
                        return err;
                }
            return "";
        }
        if (ctx.mode == "vlan")
        {
            const bool no = kw(w[0], "no", 2);
            const size_t k = no ? 1 : 0;
            if (k < w.size() && kw(w[k], "name", 2))
            {
                for (int v : ctx.vlans)
                    d.vlans[v] = no || k + 1 >= w.size() ? default_vlan_name(v) : w[k + 1].substr(0, 32);
                return "";
            }
            return "% Invalid input detected at '^' marker.";
        }
        if (ctx.mode == "nacl")
        {
            Acl &acl = d.acls[ctx.acl];
            acl.name = ctx.acl;
            if (kw(w[0], "no", 2))
            {
                if (w.size() == 2 && is_num(w[1]))
                {
                    const int seq = std::stoi(w[1]);
                    acl.entries.erase(std::remove_if(acl.entries.begin(), acl.entries.end(),
                                                     [&](const AclEntry &e) { return e.seq == seq; }),
                                      acl.entries.end());
                    return "";
                }
                AclEntry e;
                const std::string err = parse_acl_entry(w, 1, acl.extended, e);
                if (!err.empty())
                    return err;
                acl.entries.erase(std::remove_if(acl.entries.begin(), acl.entries.end(),
                                                 [&](const AclEntry &x) { return x.text() == e.text(); }),
                                  acl.entries.end());
                return "";
            }
            AclEntry e;
            size_t start = 0;
            if (is_num(w[0]))
            {
                e.seq = std::stoi(w[0]);
                start = 1;
                for (const auto &x : acl.entries)
                    if (x.seq == e.seq)
                        return "% Duplicate sequence number";
            }
            else
                e.seq = acl.next_seq();
            const std::string err = parse_acl_entry(w, start, acl.extended, e);
            if (!err.empty())
                return err;
            acl.entries.push_back(e);
            std::sort(acl.entries.begin(), acl.entries.end(),
                      [](const AclEntry &a, const AclEntry &b) { return a.seq < b.seq; });
            return "";
        }
    }

    // global configuration
    ctx = ConfigContext{};
    const bool no = kw(w[0], "no", 2);
    const std::vector<std::string> a(w.begin() + (no ? 1 : 0), w.end());
    if (a.empty())
        return "% Incomplete command.";

    if (kw(a[0], "hostname", 3))
    {
        if (a.size() == 2 && a[1] == d.name)
            return "";
        return "% chalkline: the hostname is the device name; to rename, remove the device and add it again";
    }

    if (kw(a[0], "interface", 3))
    {
        if (a.size() < 2)
            return "% Incomplete command.";
        if (kw(a[1], "range", 1) && !canonical_if(a[1]).size())
        {
            std::string rest;
            for (size_t k = 2; k < a.size(); ++k)
                rest += a[k] + " ";
            const auto names = expand_range(rest);
            if (names.empty())
                return "% Incomplete command.";
            for (const auto &n : names)
                if (!d.find_if(n))
                    return "% Interface " + n + " does not exist on this " + d.model;
            ctx.mode = "if";
            ctx.ifs = names;
            return "";
        }
        std::string joined;
        for (size_t k = 1; k < a.size(); ++k)
            joined += a[k];
        const std::string c = canonical_if(joined);
        if (c.empty())
            return "% Invalid input detected at '^' marker.";
        Interface *existing = d.find_if(c);
        if (no)
        {
            if (!existing || (existing->svi_vlan == 0 && existing->parent.empty()))
                return "% Physical interfaces can't be removed";
            d.ifs.erase(std::remove_if(d.ifs.begin(), d.ifs.end(), [&](const Interface &i) { return i.name == c; }),
                        d.ifs.end());
            return "";
        }
        if (!existing)
        {
            Interface n;
            n.name = c;
            if (c.rfind("Vlan", 0) == 0)
            {
                if (d.type != "switch")
                    return "% VLAN interfaces are for switches; on a router use a subinterface (e.g. interface gi0/0/0.10)";
                n.svi_vlan = std::stoi(c.substr(4));
                if (n.svi_vlan < 1 || n.svi_vlan > 4094)
                    return "% Invalid input detected at '^' marker.";
            }
            else if (c.find('.') != std::string::npos)
            {
                const std::string parent = c.substr(0, c.find('.'));
                const Interface *p = d.find_if(parent);
                if (!p || !p->parent.empty() || p->svi_vlan)
                    return "% Interface " + parent + " does not exist on this " + d.model;
                if (p->switchport)
                    return "% Subinterfaces need a routed port (no switchport)";
                n.parent = parent;
            }
            else
                return "% Interface " + c + " does not exist on this " + d.model;
            // keep interfaces in a stable order: physical, subinterfaces, SVIs
            d.ifs.push_back(n);
            std::stable_sort(d.ifs.begin(), d.ifs.end(), [](const Interface &x, const Interface &y) {
                auto rank = [](const Interface &i) { return i.svi_vlan ? 2 : 0; };
                if (rank(x) != rank(y))
                    return rank(x) < rank(y);
                if (x.svi_vlan && y.svi_vlan)
                    return x.svi_vlan < y.svi_vlan;
                return false;
            });
        }
        ctx.mode = "if";
        ctx.ifs = {c};
        return "";
    }

    if (kw(a[0], "vlan", 2))
    {
        if (d.type != "switch")
            return "% Invalid input detected at '^' marker.";
        if (a.size() < 2)
            return "% Incomplete command.";
        std::set<int> v;
        if (!parse_vlan_list(a[1], v))
            return "% Invalid input detected at '^' marker.";
        if (no)
        {
            for (int x : v)
            {
                if (x == 1)
                    return "%Default VLAN 1 may not be deleted.";
                d.vlans.erase(x);
            }
            return "";
        }
        for (int x : v)
        {
            if (x >= 1002 && x <= 1005)
                return "%VLAN " + std::to_string(x) + " is reserved";
            if (!d.vlans.count(x))
                d.vlans[x] = default_vlan_name(x);
        }
        ctx.mode = "vlan";
        ctx.vlans.assign(v.begin(), v.end());
        return "";
    }

    if (kw(a[0], "ip", 2) && a.size() >= 2 && kw(a[1], "routing", 5))
    {
        if (d.type == "router")
            return no ? "% chalkline: routers always route" : "";
        d.ip_routing = !no;
        return "";
    }

    if (kw(a[0], "ip", 2) && a.size() >= 2 && kw(a[1], "default-gateway", 3))
    {
        uint32_t gw = 0;
        if (!no && (a.size() < 3 || !parse_ip(a[2], gw)))
            return "% Incomplete command.";
        d.default_gateway = no ? 0 : gw;
        return "";
    }

    if (kw(a[0], "ip", 2) && a.size() >= 2 && kw(a[1], "route", 5))
    {
        StaticRoute r;
        if (a.size() < 4 || !parse_ip(a[2], r.net) || !parse_ip(a[3], r.mask) || mask_to_prefix(r.mask) < 0)
            return no && a.size() >= 4 ? "% Invalid input detected at '^' marker." : "% Incomplete command.";
        if ((r.net & r.mask) != r.net)
            return "%Inconsistent address and mask";
        size_t k = 4;
        if (k < a.size() && !parse_ip(a[k], r.next_hop))
        {
            std::string c = canonical_if(a[k]);
            if (c.empty() || !d.find_if(c))
                return "% Invalid input detected at '^' marker.";
            r.out_if = c;
            ++k;
            if (k < a.size() && parse_ip(a[k], r.next_hop))
                ++k;
        }
        else if (k < a.size())
            ++k;
        if (k < a.size() && is_num(a[k]))
            r.distance = std::stoi(a[k++]);
        if (no)
        {
            const bool any = a.size() == 4;
            d.routes.erase(std::remove_if(d.routes.begin(), d.routes.end(),
                                          [&](const StaticRoute &x) {
                                              return x.net == r.net && x.mask == r.mask &&
                                                     (any || (x.next_hop == r.next_hop && x.out_if == r.out_if));
                                          }),
                           d.routes.end());
            return "";
        }
        if (!r.next_hop && r.out_if.empty())
            return "% Incomplete command.";
        for (const auto &x : d.routes)
            if (x.net == r.net && x.mask == r.mask && x.next_hop == r.next_hop && x.out_if == r.out_if)
                return "";
        d.routes.push_back(r);
        return "";
    }

    if (kw(a[0], "access-list", 3))
    {
        if (a.size() < 2)
            return "% Incomplete command.";
        const std::string n = a[1];
        if (!std_number(n) && !ext_number(n))
            return "% Invalid input detected at '^' marker. (standard: 1-99, extended: 100-199)";
        if (no)
        {
            d.acls.erase(n);
            d.hits.erase(n);
            return "";
        }
        Acl &acl = d.acls[n];
        acl.name = n;
        acl.extended = ext_number(n);
        AclEntry e;
        e.seq = acl.next_seq();
        const std::string err = parse_acl_entry(a, 2, acl.extended, e);
        if (!err.empty())
        {
            if (acl.entries.empty())
                d.acls.erase(n);
            return err;
        }
        acl.entries.push_back(e);
        return "";
    }

    if (kw(a[0], "ip", 2) && a.size() >= 2 && kw(a[1], "access-list", 3))
    {
        if (a.size() < 4)
            return "% Incomplete command.";
        bool ext;
        if (kw(a[2], "extended", 1))
            ext = true;
        else if (kw(a[2], "standard", 1))
            ext = false;
        else
            return "% Invalid input detected at '^' marker.";
        const std::string n = a[3];
        if ((ext && std_number(n)) || (!ext && ext_number(n)))
            return "% Invalid access list name.";
        if (no)
        {
            d.acls.erase(n);
            d.hits.erase(n);
            return "";
        }
        auto it = d.acls.find(n);
        if (it != d.acls.end() && it->second.extended != ext)
            return std::string("% A named ") + (it->second.extended ? "extended" : "standard") +
                   " IP access list with this name already exists";
        Acl &acl = d.acls[n];
        acl.name = n;
        acl.extended = ext;
        ctx.mode = "nacl";
        ctx.acl = n;
        return "";
    }

    return "% Invalid input detected at '^' marker.";
}

} // namespace netsim
