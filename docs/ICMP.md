# ICMP Echo relay

Chitanda relays ICMP Echo Request and Echo Reply (IPv4 and IPv6). It does not
relay arbitrary ICMP control messages. The server requires permission to open
raw ICMP sockets (for example, root or `CAP_NET_RAW` on Linux).

Targets are limited to public unicast addresses by default, matching the
existing TCP/UDP target policy. `-allow-private-targets` on the standalone
server additionally permits loopback/private targets for isolated testing;
do not use it for an Internet-facing deployment without assessing the access
it grants. Malformed requests, replies from a different source, and replies
for another association are discarded.

The standalone `chitanda-ping` tool requires `-server`, `-path`, and a PSK.
Use `-psk-file` with the same hex/base64url encoding accepted by the server.
TLS verification remains enabled unless `-insecure` is explicitly supplied.
The tool exits unsuccessfully if any requested Echo round fails.

Embedding cores use UDP destination port zero as the ICMP Echo convention:
the datagram payload must be a valid Echo Request and the destination must be
an IP address. Xray's Chitanda outbound and Mihomo's Chitanda packet adapter
translate this convention to the protocol's ICMP address. In Mihomo TUN mode,
ICMP follows the selected routing rule when it resolves to a Chitanda node;
unsupported proxy selections fail closed rather than silently using DIRECT.
If a rule selects a Chitanda node with `udp: false`, ICMP is dropped rather
than falling through to Mihomo's default DIRECT route or producing a local
fake Echo Reply.
If ICMP forwarding is disabled in Mihomo, its existing fake-ping behavior
still takes precedence.

For H2/auto clients, the ICMP datagram path uses the H3 UDP listener. The H3
listener must be reachable at the configured node address/port even when TCP
traffic uses H2. Stream and H1 use the plain-UDP listener.

For intermediate L4 forwarders (such as IEPL port-forwarding with realm),
ensure UDP forwarding is enabled alongside TCP for the node port so that
Chitanda datagrams (UDP and ICMP) are seamlessly relayed to the landing server.

## Periodic probes on Mihomo

For probes sent once per minute, merge the following field into the existing
TUN configuration to keep the local ICMP association between probes.

```yaml
tun:
  icmp-timeout: 90
```

The value is in seconds. Mihomo applies it to all TUN ICMP destinations.
Longer timeouts retain idle sockets and route selections longer. Keep shorter
timeouts on systems with many one-off targets or frequent route changes.
The TUN mapping and the reply reader share the timeout. Recreate the TUN
through its service manager, then verify policy routes and the UDP source port
across two probe intervals. NAT and intermediate forwarders have independent
idle timers and may still assign a different port.

The plain UDP receiver records the first authenticated packet of each session
in each ten-second timestamp bucket before forwarding it. Reusing the socket
does not remove that durability requirement. The first writer starts a sync
on demand. Writes arriving during a sync wait for a subsequent durable batch.
Measure first packets separately from subsequent ones when comparing latency.

### Default tmpfs state directory on Linux

When `CHITANDA_STATE_DIR` and `replay_file` are unset on Linux, Xray
automatically stores the replay cache on `tmpfs` (`/run/chitanda-replay` for
root, or `$XDG_RUNTIME_DIR/chitanda-replay` for non-root users) if the runtime
mount is `tmpfs` and writable. This keeps `file.Sync()` and process-restart /
upgrade continuity intact while eliminating 1–6 ms virtual-disk `fsync` stalls
on the first packet in each ten-second bucket. On non-Linux hosts or when no
`tmpfs` runtime directory is available, Chitanda falls back to the persistent
account configuration directory.

- For `systemd` services, also set `RuntimeDirectoryPreserve=yes` so restarts
  retain the directory cleanly:

```ini
# /etc/systemd/system/<service>.service.d/replay-tmpfs.conf
[Service]
RuntimeDirectory=chitanda-replay
RuntimeDirectoryMode=0700
RuntimeDirectoryPreserve=yes
Environment=CHITANDA_STATE_DIR=/run/chitanda-replay
```

- Using `tmpfs` trades away only full host-reboot / power-loss durability for
  the `±90s` replay window. To require disk persistence across host reboots, set
  `CHITANDA_STATE_DIR=/var/lib/chitanda/replay` (or an explicit `replay_file`).
- For 3x-ui / Xray inbound configs that want the fast default, omit
  `replay_file` so `DefaultReplayPath` is used automatically.
- Ensure `/run` has enough free space (a compacted replay cache is typically a
  few megabytes).
