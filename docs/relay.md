# Connecting through NAT with a relay

**English** · [日本語](relay.ja.md)

When the owner signs a v3 configuration that specifies a relay, nodes open outbound connections for key exchange. Pairs that can establish a direct path send data directly. You do not need to configure UDP port forwarding. Each network uses one relay. All nodes must be able to reach it over both TCP and UDP at the same IPv4 address and port. Networks that block all UDP, provide only IPv6 or require an HTTP proxy for all traffic are unsupported.

The steps below use the original direct-first behavior. On upgraded auto networks, add `--path-policy relay-allowed`, `--path-policy relay-only` or `--path-policy adaptive` to the owner’s `sign` command to make the [path policy explicit](paths.md#signed-path-policy). Adaptive mode measures both paths and can send over the relay even with a working direct path. Relay-only suppresses direct traffic. Direct-only requires fixed endpoints and omits the relay entirely.

To authorize one additional node to forward traffic, see [Peer Relay setup and consent](paths.md#peer-relay). Logs distinguish `mode=peer-relay` from the operator path `mode=relay`.

## Run the isolated Linux tests

In addition to the [Linux test prerequisites](../README.md), you need iptables and kernel SNAT support. The tests set up independent source address translation for three nodes and start a relay in a separate network namespace. The test addresses and private keys last only for the duration of the test.

```sh
unshare --user --map-current-user --keep-caps --net -- \
  python3 -B tests/nat.py bin/nagiori
unshare --user --map-current-user --keep-caps --net -- \
  python3 -B tests/nat.py bin/nagiori --relay-only
```

The first test starts with a direct connection, blocks the direct path to force a switch to the relay, then restores the direct path. It checks the same TCP connection and the outer UDP counters at each step. The second test disables direct discovery and checks that all traffic uses the relay both before and after rekeying.

## Configure each role

This example uses an isolated test network. Replace the documentation address `192.0.2.1` with the address of the relay host on your test network. The example assumes the relay stays private.

1. Follow the [v3 enrollment guide](auto.md) to register each node's keys. The owner reviews `network.json`. Use 2–16 nodes and an MTU of 576–1,280 bytes. Each node's `endpoint` is a logical destination that must be unique within the network. Its IP address need not be reachable from outside the NAT. Choose a port the node can bind for UDP. To calculate the minimum required outer path MTU, round the inner MTU up to a multiple of 16 bytes and add 153 bytes.
2. The administrator generates relay tickets in a trusted location. Use a separate authenticated and encrypted channel to send only `tickets/relay.json` to the relay and only the corresponding `tickets/<id>.ticket` to each node. Never paste key files into chats or logs. On Linux and macOS, use directories owned by the account running the process with mode `0700` and files with mode `0600`. On Windows, use a DACL with inheritance disabled and full control granted exclusively to the owner.
3. The owner signs the configuration, including the relay address and rekey interval. The example below uses the first generation. Specify `--relay` again for every later generation that uses the relay. The relay address and rekey interval are separate from `network.json`.

```sh
umask 077
bin/nagiori relay-init --config network.json --dir tickets
bin/nagiori review --state owner --config network.json
bin/nagiori sign --state owner --config network.json --generation 1 \
  --renew-key "$(jq -er .public_key renew-public.json)" \
  --renew-pq-key "$(jq -er .pq_public_key renew-public.json)" \
  --relay 192.0.2.1:52200 --rekey-seconds 120 --out manifest.json
```

On the relay host, start the relay under a dedicated unprivileged account. Keep the owner's private keys and node state off the relay.

```sh
bin/nagiori relay --listen 192.0.2.1:52200 --tickets relay.json
```

The renewal authority issues a lease for `manifest.json` and distributes the resulting snapshot to the nodes.

```sh
bin/nagiori renew --state renew --manifest manifest.json --out snapshot.json
```

This node example uses `admin` as the state directory. Before the first acceptance, check the relay address, enrollment details and effective permissions shown by `review`. The initial permissions become the baseline for local approvals.

```sh
bin/nagiori review --state admin --snapshot snapshot.json
bin/nagiori accept --state admin --snapshot snapshot.json
bin/nagiori up --state admin --snapshot snapshot.json --ticket admin.ticket --dry-run
```

On Linux, follow the [dedicated TUN launcher example](../crates/net/README.md). On [Windows and macOS](desktop.md), obtain the privileges required for a live connection and remove `--dry-run` from the last command. Add `--relay-only` on nodes where direct discovery is prohibited. Relay mode requires a signed relay address even if you supply a ticket.

## Monitoring, rotation and shutdown

- Check the node's standard error for `auto-key peer=… serial=…`, `path peer=… mode=relay` and `mode=direct`. The relay address in `status` and the management console comes from the signed configuration. Use the path messages to check the active connection.
- Key exchange still goes through the relay while data flows directly. Both peers must use the same signed generation and attempt to connect to each other at the same time. After a restart, for example, a node may need to wait until its peer's next scheduled rekey. Keys expire within three rekey intervals of the start of the last successful exchange. Outages and path changes can cause packet loss.
- Tickets are stored unencrypted. Generate replacements in a new directory, replace the affected node's ticket and the matching relay registration together, then restart the affected processes. If you replace the entire registry, redistribute tickets to every node. The relay reads registrations only at startup. Changing the relay address also requires signing and redistributing the configuration and restarting the nodes.
- Tickets authenticate access to the relay. Revoking a node also requires [updating the signed configuration](operations.md). The relay can see both peers' outer addresses, IDs, timing and traffic volume. It can advertise false candidates or disrupt traffic. TLS terminates at the peers, and the relay never receives WireGuard decryption keys.

See [TCP relay for key exchange](rendezvous.md) and [UDP path selection](paths.md) for time limits and authentication procedures.
