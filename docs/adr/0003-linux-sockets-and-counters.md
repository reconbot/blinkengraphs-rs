# Linux's sockets and counters need no root

**Status:** accepted

`probe` and `collect` have a Linux half behind the seams Windows uses: `probe::Transport` (win ADR 0016) and `collect::Collector`. `netdev` holds what both need: interfaces and routes over rtnetlink.

- **No root and no capabilities.** Echo requests use ping sockets, which `net.ipv4.ping_group_range` opens to every user on systemd distributions; where it doesn't, `probe::icmp_blocked` names the setting, and ICMP Probes and Hop Traces are skipped. Routers' answers come from the socket's error queue (`IP_RECVERR`), for ICMP and for TCP Hop Traces ([icmp(7)](https://man7.org/linux/man-pages/man7/icmp.7.html), [ip(7)](https://man7.org/linux/man-pages/man7/ip.7.html)).
- **A Probe leaves from its Link** through `SO_BINDTODEVICE`, which any user may set since Linux 5.7. On an older kernel the default route's Link needs no binding, and others measure nothing.
- **`dns://system` asks the network's own server.** systemd-resolved lists only its stub in `/etc/resolv.conf`; its servers are in `/run/systemd/resolve/resolv.conf`, as win ADR 0039 asks the adapter's. Any other resolver on this machine is asked as it is.
- **A Link's id is a hash of the interface's name.** The index changes with a restart, and there is no NET_LUID.
- **HTTPS is rustls with the distribution's certificates.** It follows no proxy setting, where WinHTTP on Windows follows the system's.

## Counters

| Metric | From | Note |
|---|---|---|
| CPU busy | `/proc/stat` | waiting for a disk is idle |
| `MemCommit` | `/proc/meminfo` | RAM and swap in use over both. Critical Memory Pressure at 90%, as commit charge is on Windows: Linux's own `Committed_AS` passes its limit on healthy machines |
| `MemPageIns` | `/proc/vmstat` | the larger of `pswpin` and `pgmajfault`, in pages. `pgpgin` counts every file read |
| Disks | `/proc/diskstats` | only those with a device behind them; the Section shows the busiest |

Low confidence in two: 90% of RAM and swap may be late on a machine with much swap, and `pgmajfault` misses pages read ahead, so heavy paging of mapped files reads low. The kernel's pressure stall information (`/proc/pressure/memory`) is the candidate if they prove wrong.

## Tested

In network namespaces as an unprivileged user, over two routers: a dead Gateway, 20% loss at the ISP, no way past the ISP, a sign-in page, a dead DNS server, a firewall refusing ICMP, no ping permission and no link. IPv6 beyond loopback, Wi-Fi, VPNs and real hardware are not tested yet.
