#pragma once

// Layer 2/3 network simulation: Cisco-style switches and routers, cables,
// VLANs, subnets, static routing and ACLs, plus host addressing (DHCP-like)
// and ping/tracert/Test-NetConnection on the Windows hosts.

#include <string>
#include <vector>

namespace netsim {

class Network;

// Commands at the > prompt (add switch/router, connect, set ip, show network...).
// Returns true if the input was a network command.
bool handle_top_level(const std::string &input);

// Commands typed inside a Windows host's shell (ping, tracert, Test-NetConnection,
// ipconfig /renew, route print, arp -a). Returns true if handled.
bool handle_host_command(const std::string &machine, const std::string &input);

bool is_network_device(const std::string &name);
void open_console(const std::string &name); // the IOS CLI of a switch/router

// IP of a host that has been connected/addressed by netsim, else "".
std::string host_ip(const std::string &machine);
// Call when a Windows machine is removed: unplugs it and frees its IP.
void forget_host(const std::string &machine);
// "name type model" for every switch/router.
std::vector<std::vector<std::string>> network_devices();

void run_console(Network &net, const std::string &name);

} // namespace netsim
