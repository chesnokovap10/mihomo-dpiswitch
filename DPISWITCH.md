# mihomo for DPI Switch

A fork of [MetaCubeX/mihomo](https://github.com/MetaCubeX/mihomo), the source of the DPI Switch
core: the cut below and every dependency, so the core builds even if the upstream repository, or any of
its dependencies, goes away.

| | |
|---|---|
| Upstream commit | `af0c8cd6fe314e01cad8bb6bfbe3df717262a1a0` (Alpha and v1.19.35, 11 December 2026 UTC), merged with history |
| Changes | `adapter/parser.go` keeps only the `wireguard` and `direct` outbounds, the latter with `tls-split` (see below); `listener/parse.go` only the `socks` and `tun` inbounds; the WireGuard outbound reads the stack one packet at a time and is up before its first dial; the API keeps only what DPI Switch calls; a SOCKS listener with users takes UDP only through an association (see below) |
| mipstack | upstream's: `9a80a07eaeb9` (18.10.2026), which holds in its history the UDP fix the fork once took ahead (see below) |
| Dependencies | All in `vendor/`, including the local sing-wireguard transport recovery patch and test |
| License | GPL-3.0, as upstream (`LICENSE`) |

## Build

```powershell
$env:CGO_ENABLED = "0"
go build -mod=vendor -trimpath -tags no_tailscale,no_zerotier,no_easytier,no_fake_tcp -ldflags "-s -w" -o mihomo.exe .
```

These are the same flags as DPI Switch's `tools\build-mihomo.ps1`.

## System hosts and tunnel routing

DPI Switch enables `dns.system-hosts-direct-only: true`, keeps
`dns.use-system-hosts: true`, and sets `ignore-system-hosts: true` on both
WireGuard outbounds. These switches are additions of this fork.

System hosts is deferred until the actual direct adapter. The routing stages
retain the domain and a per-flow pin; `Pure`, sniffing, retries and fallback
groups cannot replace that pin with an address resolved inside a tunnel.
DIRECT and direct-split connect only to the pinned address, or fail. A missing
or unreadable hosts file fails closed for named direct connections. Configured
YAML hosts retain their upstream meaning. Tunnel DNS uses a per-request context
to skip system hosts and never falls back to the OS resolver.

Client DNS still answers with system hosts addresses and suppresses protected
names' HTTPS/SVCB hints, including when fake-IP filtering skips a name. Tunnel
answers remain internal. No code edits the system hosts file or relies on the
supervisor staying alive. Existing local-network routing and sniff exclusions
are unchanged. Applications independently bypassing hosts are outside this
name-resolution guarantee.

The DPI Switch prober also refuses direct diagnostic connections for protected
names, including the unnamed TLS control and QUIC. This is required because a
probe may otherwise send an IP literal that the core cannot associate with the
name before connecting.

## Independent WireGuard transport recovery

The authenticated API accepts `POST /proxies/{name}/reconnect` for WireGuard
outbounds. It closes only that outbound's UDP socket; the receive loop opens a
fresh socket. The WireGuard device, its IP stack and other outbounds stay alive.
The lifetime wrapper forwards recovery to the concrete outbound. Unsupported
adapters return HTTP 400. The caller decides when recovery is needed; the core
does not restart itself when a remote peer is unavailable.

`go test -mod=vendor github.com/metacubex/sing-wireguard` verifies that recovery
replaces the selected socket and leaves a second transport untouched.

## UDP through WireGuard and ICMP errors

The WireGuard outbound runs on mihomo's own `mips` IP stack. Up to 26.09.2026 `mipstack` handed an
unconnected UDP socket the ICMP error of any target it sent to recently, as the result of its next
read, and the tunnel took any read error as the end of the UDP session (`tunnel.handleUDPToLocal`): it
closed the socket and dropped the NAT entry, and the next packet opened a new one on another port.

One socket talking to many peers -- BitTorrent's uTP and DHT -- met an unreachable peer every few
seconds, and lost every other flow each time. Measured in DPI Switch (27.09.2026), the same torrent
through the same server: the AmneziaWG client 17.5 MB/s, ~15 of it over uTP; mihomo's WireGuard
outbound 0.5 MB/s, TCP only, nothing received over UDP.

This fork carried a workaround of its own (`tolerateICMP`, reading past such an error) until
`mipstack` fixed it upstream in `3ec3a765` (29.09.2026): an unconnected socket no longer reports
asynchronous ICMP errors, as Linux does not without `IP_RECVERR`. The fork takes that `mipstack` ahead
of mihomo's own `go.mod`, and the workaround is gone. Upstream's own `go.mod` caught up on 30.09.2026
(`60f70cec`, mipstack `961d4b1c`, which has `3ec3a765` in its history), and since the merge of
`9f053c49` the fork takes upstream's. `TestWireGuardUDPSurvivesICMP` stays, and passed on it: after
the error, the next datagram is what both reads return -- an update of `mipstack` that brought the old
behaviour back fails it.

## The first packets through a WireGuard outbound

The first dial after a core start is the groups' health check, and its first packets are DNS queries
through the tunnel (`remote-dns-resolve`), one to each of the tunnel's servers, IPv4 and IPv6, a
few milliseconds before the handshake. On about half the starts neither was ever answered: the
handshake came back in 70 ms, and every name through the tunnel then waited for the resolver's retry
5 s later. The groups marked the tunnel dead meanwhile, and what goes through it went direct.

Traced inside the device (30.09.2026, 12 starts): the slow starts were exactly those where
`RoutineReadFromTUN` took both queries from the stack in one read, and so staged them as one
container; the fast ones, where it took them one by one. The container was encrypted and written to
the socket with no error, and nothing came back for it; the same queries sent one by one on the retry
were answered in 70 ms. Why the server answers neither of the pair is not visible from here.

The device now reads the stack one packet at a time (`ipStackWireguardDevice.BatchSize` is 1): 10
starts of 10 were answered at once. It costs nothing on the wire: the bind writes one datagram per
call anyway (`ClientBind.BatchSize` is 1).

`init0` also calls the device's `Up` itself, after `Start`. Starting the stack's device only queues
`EventUp`, and the event goroutine starts the peers later; a packet the first dial wrote before that
would meet a peer not yet running and be dropped. It was not seen to happen, but nothing ordered the
two.

## The API

DPI Switch runs the core as SYSTEM, and the account the service is installed for -- which need not be
an administrator -- reads the API's secret: its UI lists the connections and closes them. With the
whole API, that secret replaced the running config (`PUT /configs` with a payload), and through it had
SYSTEM download and write files under the home directory and open listeners; `/upgrade` swapped the
binary for an upstream release, outside the service's watch.

The API keeps what DPI Switch calls (`hub/route/dpiswitch.go`):

- `PUT /configs` re-reads the core's own config file only: no payload, no other path;
- `PATCH /configs` only switches TUN off (`{"tun":{"enable":false}}`), as the service does before it
  stops the core;
- `/upgrade`, `/restart` and `/configs/geo` are gone.

Both writes hand their handler a body of their own making, so nothing else a request carried reaches
it. `TestDPISwitchAPI` sends what is refused, `TestDPISwitchAPIPasses` what is taken.

## UDP on a SOCKS listener with users

DPI Switch's prober listeners take one user (the API's secret its password). mihomo kept that for
TCP only: its SOCKS UDP relay took a datagram from whoever sent one to the port, so any program of any
account could still send UDP through the direct listener, past the tunnel.

A SOCKS listener with users of its own now takes UDP only from the source an authenticated UDP
ASSOCIATE named, for as long as that association's TCP connection lasts
(`listener/socks/assoc.go`). The source is the address the TCP connection came from and the port the
association named -- on loopback every program shares the address, so the port is what tells them
apart. An association that names no port is refused on such a listener; DPI Switch's prober names it.
The default listener, and listeners without users, take UDP as mihomo did. `TestUDPAssociation`
covers it.

## A direct outbound that cuts the ClientHello

`type: direct` with `tls-split: true` cuts the first TLS record a client sends, if it is a ClientHello
carrying a server name, in two records in the middle of that name, and writes them as two TCP segments
whose boundary falls inside the first record (`adapter/outbound/tlssplit.go`). A DPI box reading the
name off the hello does not find it. Measured on two Russian networks on 03.10.2026: the boxes
reassemble TCP and read several records within one segment, and let this shape through; the TCP cut
alone, the record cut alone, and records each in a segment of their own were all blocked. A hello
split across writes is gathered first (up to a second); anything else passes as it is.
DPI Switch sends through it only the names its detector found blocked by name and clean this way.
`TestSplit*` cover it, a real TLS handshake through the cut included.

## Using it from DPI Switch

`tools\build-mihomo.ps1` builds from this repository, at the commit it pins. With no network for the
dependencies:

```powershell
$env:GOFLAGS = "-mod=vendor"; $env:GOPROXY = "off"
.\tools\build-mihomo.ps1
```

## Updating to a newer upstream

Merge the upstream commit into the fork to preserve both histories.
Compare the fork changes against the old and new upstream bases, especially
the parsers, DNS and hosts policy, UDP accounting and API restrictions.

Regenerate `vendor/` in a separate directory with `go mod vendor -o` and
compare it with the tracked tree. Regeneration alone drops the local
`ClientBind.ResetTransport` method and `recovery_test.go` from
`github.com/metacubex/sing-wireguard`. Reapply both changes from `559408ce`
to the new dependency, resolving any upstream changes in the binding.
Keep the embedded Wintun DLLs for all four architectures.

Run the sing-wireguard test above, the fork tests and the DPI Switch
routing checks on the new binary before changing the pinned commit.

## Loss of the default route

With TUN auto-detection enabled, the active listener signals route loss to
WireGuard, health checks and dialers. Windows checks IPv6 if IPv4 has no
default route. While offline, the receive loop waits for route recovery or
bind cancellation. Outgoing UDP packets are discarded without buffering.
Peer health is preserved and failed DNS and connection attempts skip their
background retries. Local DNS and LAN destinations can still use local routes.
The monitor wakes waiting binds on recovery and on listener teardown.

The changes include vendored sing-tun and sing-wireguard code. When updating
vendor, keep the monitor and bind patches and run the offline tests in
component/dialer, dns, tunnel and github.com/metacubex/sing-wireguard.
