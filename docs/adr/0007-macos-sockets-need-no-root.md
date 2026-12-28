# macOS's sockets need no root

**Status:** accepted

The one command line ([spec ADR 0019](https://github.com/reconbot/blinkengraphs/blob/main/docs/adr/0019-the-command-line-stands-alone.md)) runs on macOS, so `probe` and `netdev` have a macOS half beside Linux's (ADR 0003). `collect` has none: no command reads this machine's CPU, memory or disks.

- **Routes and Links come from a routing socket.** `RTM_GET` answers any user, for one interface when asked with `RTF_IFSCOPE` ([rtsock.c](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/net/rtsock.c)). macOS gives its own tunnels IPv6 default routes with no address to send from, so a route counts only where its interface has an address of that version beyond the link.
- **Echoes use datagram ICMP sockets**, open to every user ([ip_icmp.c](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/netinet/ip_icmp.c)). They hear every ICMP message that reaches the Mac, so a batch knows its own by a random identifier.
- **A TCP Hop Trace listens on an ICMP socket too.** A TCP socket is told nothing of a router's answer, but the packet the router quotes names the port it left from.
- **A Probe leaves from its Link** through `IP_BOUND_IF`.
- **`dns://system` asks the first server in `/etc/resolv.conf`**, which macOS writes for the default route's network. Servers for one domain only, as a VPN adds, are not in it.
- **An interface's kind** is its medium (`SIOCGIFMEDIA`), or VPN by its name. An iPhone's USB tether is Ethernet, as it is to macOS.
- **Local Network Privacy** doesn't gate a program run from Terminal or over SSH ([TN3179](https://developer.apple.com/documentation/technotes/tn3179-understanding-local-network-privacy)), so no Probe is `denied` for it.

HTTPS is rustls with the keychain's certificates, and follows no proxy setting.

## Considered options

- **Network.framework**, as the Mac app uses, has no ICMP and needs a Swift or Objective-C bridge.
- **`SCNetworkInterface`** names an adapter's kind in more detail, for one more framework to link.
