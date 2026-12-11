# Samples

## afb: notional Air Force base network (100 devices)

| | |
|---|---|
| Boundary | `gw-rtr01` (Catalyst 8300) with a `BOUNDARY-IN` ACL that blocks SMB and RDP from outside |
| Core | `core-sw01` (Catalyst 9300-48P, layer 3): gateway for every VLAN, default route to `gw-rtr01` |
| Server farm | `srv-sw01` + 8 servers with static addresses in VLAN 100, including `dc01` for `afb.local` |
| Buildings | 7 access switches (Wing HQ, Comm Squadron, Security Forces, Medical, Maintenance, Ops, Mission Support), one VLAN and /24 each, 82 workstations on DHCP, all joined to `afb.local` |
| Segmentation | `MED-PROTECT` on the core: only the server farm can open connections into the medical VLAN (blocked tries are logged) |

Names, buildings and addresses are made up.

Two ways to build it, both giving the same network:

```
> apply samples/afb/topology.yml      # the short way: a topology file
> import samples/afb/build.simnet     # the long way: every command, as typed
```

Then `webview` and open http://localhost:8080/.

`build.simnet` was made with `apply samples/afb/topology.yml --export samples/afb/build.simnet`, so if you change the topology, re-run that to refresh it.

Things to try:

```
> ssh Administrator@hq-ws01
hq-ws01 C:\> ping mdg-ws03         # blocked by MED-PROTECT
hq-ws01 C:\> tracert 10.255.0.1
> console core-sw01
core-sw01> show access-lists       # see the hit counters
```
