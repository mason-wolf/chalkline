// A tiny HTTP server (one background thread) that draws the network in a browser.
//   GET /topology.json  switches, routers, machines and cables, read fresh from devices/
//   GET /<file>         anything under webview/web/ ("/" is index.html), compiled into the app.
// Set CHALKLINE_WEB=<dir> (e.g. webview/web) to serve those files from disk instead: edit, refresh, no rebuild.

#include "webview.h"
#include "assets.h"
#include "../domain/domain_commands.h"
#include "../netsim/model.h"
#include "../topo/topology.h"

#include <arpa/inet.h>
#include <atomic>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <netinet/in.h>
#include <poll.h>
#include <sstream>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>

namespace fs = std::filesystem;

namespace webview {

namespace {

std::string esc(const std::string &s)
{
    std::string o = "\"";
    for (unsigned char c : s)
    {
        if (c == '"' || c == '\\')
            o += '\\', o += static_cast<char>(c);
        else if (c < 0x20)
        {
            char buf[8];
            snprintf(buf, sizeof buf, "\\u%04x", c);
            o += buf;
        }
        else
            o += static_cast<char>(c);
    }
    return o + "\"";
}

std::string port_label(const std::string &p)
{
    return p == netsim::HOST_PORT ? "" : netsim::short_if(p);
}

} // namespace

std::string topology_json()
{
    using namespace netsim;
    Network net; // a private copy from disk, so the CLI thread is never touched
    net.load();

    std::ostringstream o;
    o << "{\"title\":" << esc(topo::title()) << ",\"nodes\":[";
    bool first = true;
    auto sep = [&] {
        if (!first)
            o << ",";
        first = false;
    };
    std::map<int, std::string> vlan_names, vlan_subnets;
    for (const auto &[name, d] : net.devices)
    {
        sep();
        const std::string kind = d.is_router() ? "router" : (d.ip_routing ? "l3switch" : "switch");
        o << "{\"id\":" << esc(name) << ",\"kind\":\"" << kind << "\",\"model\":" << esc(d.model) << ",\"ips\":[";
        bool f2 = true;
        for (const auto &i : d.ifs)
            if (i.ip)
            {
                o << (f2 ? "" : ",") << esc(short_if(i.name) + " " + ip_str(i.ip) + "/" +
                                            std::to_string(mask_to_prefix(i.mask)));
                f2 = false;
                if (i.svi_vlan && net.if_up(d, i))
                    vlan_subnets[i.svi_vlan] = ip_str(i.ip & i.mask) + "/" + std::to_string(mask_to_prefix(i.mask));
            }
        o << "],\"acls\":" << d.acls.size() << ",\"routes\":" << d.routes.size() << "}";
        for (const auto &[id, n] : d.vlans)
            vlan_names.emplace(id, n);
    }
    std::error_code ec;
    for (const auto &e : fs::directory_iterator("devices", ec))
    {
        const std::string name = e.path().filename().string();
        if (!e.is_directory() || name.empty() || name[0] == '.')
            continue;
        sep();
        const auto peer = net.peer(name, HOST_PORT);
        int vlan = 0;
        if (const Device *sw = net.device(peer.first))
            if (const Interface *i = sw->find_if(peer.second))
                vlan = (i->switchport && !i->trunk) ? i->access_vlan : 0;
        const auto a = net.hosts.find(name);
        const std::string role = machine_role(name);
        o << "{\"id\":" << esc(name) << ",\"kind\":\"" << (role == "dc" ? "dc" : "host") << "\",\"role\":" << esc(role)
          << ",\"domain\":" << esc(machine_domain(name)) << ",\"vlan\":" << vlan << ",\"ip\":"
          << esc(a == net.hosts.end() ? "" : ip_str(a->second.ip) + "/" + std::to_string(mask_to_prefix(a->second.mask)))
          << ",\"method\":" << esc(a == net.hosts.end() ? "" : a->second.method) << "}";
    }
    o << "],\"links\":[";
    first = true;
    std::set<std::string> done;
    for (const auto &[key, peer] : net.links)
    {
        if (done.count(peer.first + "|" + peer.second))
            continue;
        done.insert(key);
        const std::string a = key.substr(0, key.find('|')), ap = key.substr(key.find('|') + 1);
        std::string kind = "access";
        int vlan = 0;
        for (const auto &[n, p] : {std::pair{a, ap}, std::pair{peer.first, peer.second}})
            if (const Device *d = net.device(n))
                if (const Interface *i = d->find_if(p))
                {
                    if (i->trunk)
                        kind = "trunk";
                    else if (!i->switchport)
                        kind = kind == "trunk" ? kind : "routed";
                    else if (!vlan)
                        vlan = i->access_vlan;
                }
        if (net.device(a) && net.device(peer.first) && kind == "access")
            kind = "access-link";
        sep();
        o << "{\"source\":" << esc(a) << ",\"sport\":" << esc(port_label(ap)) << ",\"target\":" << esc(peer.first)
          << ",\"tport\":" << esc(port_label(peer.second)) << ",\"kind\":\"" << kind << "\",\"vlan\":" << vlan
          << ",\"up\":" << (net.port_up(a, ap) ? "true" : "false") << "}";
    }
    o << "],\"vlans\":[";
    first = true;
    for (const auto &[id, n] : vlan_names)
    {
        sep();
        o << "{\"id\":" << id << ",\"name\":" << esc(n) << ",\"subnet\":"
          << esc(vlan_subnets.count(id) ? vlan_subnets[id] : "") << "}";
    }
    o << "]}";
    return o.str();
}

namespace {

std::atomic<bool> running{false};
struct Server
{
    std::thread thread;
    ~Server() // CHALKLINE is exiting: stop serving first
    {
        running = false;
        if (thread.joinable())
            thread.join();
    }
} server;
std::string url;

void reply(int fd, const std::string &status, const std::string &type, const std::string &body)
{
    std::ostringstream h;
    h << "HTTP/1.0 " << status << "\r\nContent-Type: " << type << "\r\nContent-Length: " << body.size()
      << "\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n";
    const std::string all = h.str() + body;
    size_t sent = 0;
    while (sent < all.size())
    {
        const ssize_t n = send(fd, all.data() + sent, all.size() - sent, MSG_NOSIGNAL);
        if (n <= 0)
            break;
        sent += static_cast<size_t>(n);
    }
}

std::string mime(const std::string &path)
{
    const std::string ext = fs::path(path).extension().string();
    if (ext == ".html") return "text/html; charset=utf-8";
    if (ext == ".js") return "text/javascript; charset=utf-8";
    if (ext == ".css") return "text/css; charset=utf-8";
    if (ext == ".svg") return "image/svg+xml";
    if (ext == ".json") return "application/json";
    return "text/plain; charset=utf-8";
}

// A file from CHALKLINE_WEB if set, else the compiled-in copy. False if there is no such file.
bool asset(const std::string &path, std::string &body)
{
    if (const char *dir = std::getenv("CHALKLINE_WEB"); dir && *dir)
    {
        if (path.find("..") != std::string::npos)
            return false;
        std::ifstream f(fs::path(dir) / path.substr(1), std::ios::binary);
        if (!f)
            return false;
        body.assign(std::istreambuf_iterator<char>(f), {});
        return true;
    }
    const auto it = ASSETS.find(path);
    if (it == ASSETS.end())
        return false;
    body = it->second;
    return true;
}

void serve_one(int fd)
{
    char buf[2048];
    pollfd p{fd, POLLIN, 0};
    if (poll(&p, 1, 2000) <= 0)
        return;
    const ssize_t n = recv(fd, buf, sizeof buf - 1, 0);
    if (n <= 0)
        return;
    buf[n] = 0;
    std::istringstream req(buf);
    std::string method, path;
    req >> method >> path;
    path = path.substr(0, path.find('?'));
    if (method != "GET")
        reply(fd, "405 Method Not Allowed", "text/plain", "GET only\n");
    else if (path == "/topology.json")
    {
        std::string body;
        try
        {
            body = topology_json();
        }
        catch (const std::exception &e)
        {
            reply(fd, "500 Internal Server Error", "text/plain", std::string(e.what()) + "\n");
            return;
        }
        reply(fd, "200 OK", "application/json", body);
    }
    else
    {
        if (path == "/")
            path = "/index.html";
        std::string body;
        if (asset(path, body))
            reply(fd, "200 OK", mime(path), body);
        else
            reply(fd, "404 Not Found", "text/plain", "not found\n");
    }
}

void serve_loop(int fd)
{
    while (running)
    {
        pollfd p{fd, POLLIN, 0};
        if (poll(&p, 1, 300) <= 0)
            continue;
        const int c = accept(fd, nullptr, nullptr);
        if (c < 0)
            continue;
        serve_one(c);
        close(c);
    }
    close(fd);
}

// Uncommon on purpose: 8080/8000/3000 are usually taken by something else.
constexpr int default_port = 7351;

// quiet: don't print the failure (used while hunting for a free port)
bool start(int port, bool lan, bool quiet = false)
{
    const int fd = socket(AF_INET, SOCK_STREAM, 0);
    const int yes = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof yes);
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(static_cast<uint16_t>(port));
    addr.sin_addr.s_addr = htonl(lan ? INADDR_ANY : INADDR_LOOPBACK);
    if (fd < 0 || bind(fd, reinterpret_cast<sockaddr *>(&addr), sizeof addr) != 0 || listen(fd, 16) != 0)
    {
        if (!quiet)
            std::cout << "webview: can't listen on port " << port << " (in use? try: webview " << port + 1 << ")\n";
        if (fd >= 0)
            close(fd);
        return false;
    }
    netsim::models(); // build the model table here, not on the server thread
    running = true;
    server.thread = std::thread(serve_loop, fd);
    char host[256] = "localhost";
    if (lan)
        gethostname(host, sizeof host - 1);
    url = "http://" + std::string(host) + ":" + std::to_string(port) + "/";
    std::cout << "webview running: " << url << "  (it updates live; stop it with: webview stop)\n";
    if (!lan)
        std::cout << "only this computer can open it; to view it from another one: webview " << port << " --lan\n";
    return true;
}

} // namespace

bool handle_top_level(const std::string &input)
{
    const auto w = netsim::split_words(input);
    if (w.empty() || netsim::lower(w[0]) != "webview")
        return false;
    if (w.size() == 2 && netsim::lower(w[1]) == "stop")
    {
        if (!running)
            std::cout << "webview is not running\n";
        else
        {
            running = false;
            server.thread.join(); // frees the port before returning
            std::cout << "webview stopped\n";
        }
        return true;
    }
    int port = default_port;
    bool lan = false, port_given = false;
    bool ok = w.size() <= 3;
    for (size_t i = 1; i < w.size() && ok; ++i)
    {
        if (w[i] == "--lan")
            lan = true;
        else
        {
            try
            {
                size_t used = 0;
                port = std::stoi(w[i], &used);
                port_given = true;
                ok = used == w[i].size() && port > 0 && port < 65536;
            }
            catch (...)
            {
                ok = false;
            }
        }
    }
    if (!ok)
    {
        std::cout << "usage: webview [port] [--lan]   (default port " << default_port << ", this computer only)\n       webview stop\n";
        return true;
    }
    if (running)
    {
        std::cout << "webview is already running: " << url << "  (webview stop first to change it)\n";
        return true;
    }
    if (port_given)
        start(port, lan);
    else
    {
        // default port busy? quietly try the next few before giving up
        int p = port;
        while (p < port + 10 && !start(p, lan, true))
            ++p;
        if (p == port + 10)
            std::cout << "webview: ports " << port << "-" << port + 9 << " are all in use; pick one: webview <port>\n";
    }
    return true;
}

} // namespace webview
