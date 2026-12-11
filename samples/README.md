# Samples

## corp: notional corporate network (10,000 devices)

A made-up company, Kestrel Logistics, laid out like a typical enterprise: internet edge, HQ core,
a layer-3 distribution switch per building, a data center behind the core, and branch offices
over a hub-and-spoke WAN. Use it to test CHALKLINE at scale.

| | |
|---|---|
| Totals | 7 routers, 221 switches, 9,772 machines (297 data-center servers, 10 branch servers, 9,465 workstations) = 10,000 |
| Internet edge | `edge-rtr01` (Catalyst 8300) with an `INTERNET-IN` ACL that blocks SMB, RDP, SSH and telnet from outside |
| HQ core | `hq-core01` (layer 3): routed /30 links to the edge, the WAN hub, the data center and each building; static routes to every site |
| HQ campus | 4 buildings (`hqa`-`hqd`), 30 floors, 150 access switches; one VLAN and /23 per floor, gateway on the building's `-dist01` switch; workstations on DHCP |
| Data center | `dc-dist01` + 7 top-of-rack switches; VLANs 200-240 (infra, app, database, backup, admin); `dc01` for `kestrel.local`; servers on static addresses |
| Branches | Chicago, Atlanta, Dallas, Seattle, Boston: an ISR 4331 to `wan-rtr01`, a layer-3 core switch, access switches, a file and a print server |
| Segmentation | `DC-ADMIN-ONLY` (RDP/SSH into servers only from the IT floor and the jump boxes), `DB-PROTECT` (databases only from the app tier, backups and admins), `FIN-PROTECT` (finance floors only from finance, IT and the data center); blocked tries are logged |

Addressing (10.0.0.0/8):

| Range | Use |
|---|---|
| 10.0.0.0/24 | point-to-point /30 links between routers and layer-3 switches |
| 10.1.0.0/16 | data center |
| 10.10.0.0/17 | HQ campus: one /19 per building, one /23 per floor |
| 10.32.0.0/16 - 10.36.0.0/16 | branch offices |

Names, places and addresses are made up.

Two ways to build it, both giving the same network:

```
> apply samples/corp/topology.yml      # the short way: a topology file
> import samples/corp/build.chalk     # the long way: all 73,008 commands, as typed
```

`apply` takes a few seconds and creates about 250 MB under `devices/`. Then `webview` and open
http://localhost:7351/ (with 10,000 nodes, untick "machines" to see just the switches and routers).

`build.chalk` was made with `apply samples/corp/topology.yml --export samples/corp/build.chalk`, so if you change the topology, re-run that to refresh it.

Things to try:

```
> ssh Administrator@bos-ws0001
bos-ws0001 C:\> tracert 10.1.4.11        # Boston -> WAN hub -> HQ core -> data center
bos-ws0001 C:\> ping hqd-ws0001          # blocked by FIN-PROTECT
bos-ws0001 C:\> ping srv-sql001          # blocked by DB-PROTECT
> ssh Administrator@srv-app001
srv-app001 C:\> ping srv-sql001          # allowed: app tier to database
> console dc-dist01
dc-dist01> show access-lists             # see the hit counters
```
