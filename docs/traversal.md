# Relay-free UDP reachability (G08)

**English** · [日本語](traversal.ja.md)

The development command `nat-check` lets two consenting v3 nodes behind compatible IPv4 NATs check a direct UDP path. A self-hosted `observer` discovers mappings and exchanges signed candidates. It has no data forwarding function. Only the two nodes exchange direct checks. No relay, relay ticket, Cloudflare deployment, DNS name, TCP listener or TUN is required.

**A successful `nat-check` is provisional.** The command closes its socket and grants no VPN access. Notifications never launch these checks.

For a VPN connection in development builds, use [`up --nat-peer` (G09)](direct.md) on both ends of one explicitly selected pair with a signed `direct-only` policy. It performs its own discovery, keeps that socket for authentication and WireGuard, and rekeys without the observer. Start again if the mapping changes. The existing [VPN relay mode](relay.md) still uses TCP for key exchange.

## Run one check

1. Use the same approved, unexpired auto snapshot on both nodes. The owner must have signed an explicit `direct-only`, `relay-allowed` or `adaptive` policy. For a network without a relay, sign with `--path-policy direct-only` and omit `--relay`. An unsigned default, `relay-only`, pending local approval or a denied ACL stops the check before sending anything. Synchronize clocks. Stop `up` and any other writer for this state first.
2. On a reachable IPv4 host, set `OBSERVER_LISTEN` to its local UDP listening address and port. Provide the reviewed public v3 roster from this deployment as `network.json`. Never copy node states, tickets or owner secrets to the observer. Limit inbound UDP with a firewall where possible.

```sh
bin/nagiori observer --config network.json --listen "$OBSERVER_LISTEN"
```

3. On both nodes, set `OBSERVER` to the same public IPv4 address and UDP port, for example the server's public address and port 52200. Set `OBSERVER_KEY` to the 64 hex digits printed as `observer-key` on the trusted host. Verify the value through an independent authenticated channel. Restarting the observer changes the key and invalidates old cookies. It uses a fresh in-memory key, separate from all node keys. The observer is selected locally for this check. No new server address or key is written to the signed configuration.
4. Start the following commands a few seconds apart. Use the first on `laptop` and the second on `server`. The flow must be allowed from laptop to server on TCP port 443. This identifies the ACL decision only. Neither process opens TCP port 443.

```sh
bin/nagiori nat-check --state laptop --peer server --port 443 \
  --observer "$OBSERVER" --observer-key "$OBSERVER_KEY"
```

```sh
bin/nagiori nat-check --state server --peer laptop --accept --port 443 \
  --observer "$OBSERVER" --observer-key "$OBSERVER_KEY"
```

The command binds the node's signed IPv4 endpoint. If its address is not present behind NAT, use `--bind-ip` with a concrete local address. The signed port stays fixed. For an authorized UDP flow add `--protocol udp` on both ends. The attempt takes at most ten seconds, bounded by both leases and consent lifetimes. A timeout or a nonzero exit grants nothing. Start a fresh attempt on both ends after an address change.

A successful result is one JSON line per node. Compare `peer`, `generation`, `path` (`stun` or `lan`), `reachable: true`, `provisional: true` and the reciprocal `local_candidate` and `remote_candidate`. These fields disclose addresses. Protect or redact logs. A result cannot be reused as a credential.

For field evidence, append `--redact` to both `nat-check` commands. A successful STUN check prints only `{"path":"stun","reachable":true,"provisional":true}` and leaves stderr empty. A failed check with valid CLI arguments exits `1` with empty stdout and a generic `NAT check failed` diagnostic. Keep process arguments, parser diagnostics and observer logs private. The flag applies only to the check result.

## Consent and address checks

- A client holds the state lock, verifies the accepted snapshot, local approval and ACL, then uses one socket for STUN, signaling and both directions of the direct check. Each attempt has a fresh 96-bit ID. Each node signs its offers and acknowledgements with the Ed25519 identity pinned by the v3 configuration. The context binds network, owner, generation, manifest hash, directed peer IDs, protocol, application port, observer address and key, and lab mode. The signed message includes observed and optional LAN addresses, ports, sequence, consent stage, peer attempt ID and expiry.
- Only the pinned observer may attest an external candidate. It checks the source address and port, fresh cookie, node signature, roster, sequence and reciprocal pair before signing a receipt bound to the exact poll. Each client verifies the receipt and peer signature. Both must acknowledge the other's fresh attempt. A receipt alone never triggers a direct probe.
- Add `--allow-lan` on both nodes only when you trust the same private /24. Each must bind its exact signed address. The only LAN destination is the other node's signed endpoint. If both agree, try LAN first. A failed LAN check can fall back to the approved external candidate. A shared public IP permits only the explicit LAN option. A private address may be disclosed to the observer and peer when the local option is set.
- Reject self, VPN, loopback, link-local, multicast and special-use addresses. External candidates exclude private and shared IPv4 ranges. Skip last octet 0 or 255 and ports below 1024 or equal to 1900, 3702, 5353, 5355 or 11211. The isolated `--lab` mode is restricted to TEST-NET addresses and cannot mix with live addressing.
- Every signed direct check binds both offers, direction and candidate type and includes a new random challenge. Success requires valid reciprocal echoes and confirmation on the expected source socket. A changed observed mapping aborts the attempt. Traffic blocked by a firewall or a destination-dependent NAT can still prevent direct reachability.

## Traffic and trust boundaries

| Exchange | UDP payload | Bound per node and attempt |
|---|---:|---|
| IPv4 STUN Binding | 72 bytes each way | Up to 5 requests, 500 ms retry, 3 s mapping refresh |
| Signed candidate poll | 322 bytes each way | Up to 32 polls at least 250 ms apart |
| Direct check | 136 bytes | Up to 16 scheduled sends per candidate, at least 150 ms apart, at most two candidates |

The observer answers each admitted request at most once and never increases its size. Direct sends are timer-driven, independent of received packet volume. The client stops after 256 received datagrams. The observer caps fixed one-second windows at 512 requests overall, 32 per source IP and eight verified polls per member. It stores one active offer per member with a bounded replay history. These are in-memory limits. Shared egress IPs and high latency may require another attempt.

The restricted [STUN Binding](https://www.rfc-editor.org/rfc/rfc8489) exchange uses PADDING, XOR-MAPPED-ADDRESS and a private optional cookie attribute (`0xc10f`) bound to source, transaction and time. It requires the nagiori observer. Arbitrary public STUN services cannot complete the exchange. Binding is available before roster authentication. The observer and anyone on the path can see signaling metadata. Treat the observer as trusted for mapping evidence. A compromised observer can misreport or withhold information. The exchange authenticates provisional checks only. Full peer authentication including ML-DSA-87, hybrid TLS and permission to transmit VPN data remain separate.

## T14 verification

For a redacted JSON record covering T14 and T15, use the [combined Linux runner](direct.md#t15-verification). It requires TUN for T15. For T14 alone use the [Linux NAT lab prerequisites](relay.md) with iptables length and u32 matches. Run as a regular user in an environment supporting unprivileged namespaces. The detailed output contains addresses and test paths.

```sh
cargo build --release --locked --features vendored-openssl
unshare --user --map-current-user --keep-caps --net -- \
  python3 -B tests/traversal.py target/release/nagiori
```

By default, the lab applies one kernel SNAT translation to each endpoint. Append `--double-nat` to the Python command to add a second translation in a separate router namespace for each node. Each hop changes both address and UDP port. For example, `laptop` uses `192.0.2.3:51102` → `100.64.3.2:52102` → `198.51.100.3:54102`. Only the outer TEST-NET address is used as the external candidate. The shared address from [RFC 6598](https://www.rfc-editor.org/rfc/rfc6598) stays inside the lab. The LAN consent cases retain a separate local path.

The lab checks translations at each hop using separate receivers and verifies that replies reach the original UDP socket. The preflight uses a different destination port from discovery and the peer tests. The simulated mappings stay fixed across destinations and each node has a distinct outer address. These tests do not cover shared public IPs, destination-dependent mappings or real carrier networks.

Both topologies sign `direct-only` and start an observer without a relay. They exercise ten cases.

| Scenario | Pass condition |
|---|---|
| Denied ACL | Both nodes refuse before sending any packet. |
| Missing peer or mismatched observer pin | No direct probes. A lone node gets no signed candidate response. An incorrect pin prevents acceptance even when responses arrive. |
| STUN, mutual LAN consent, one-sided LAN consent or blocked LAN | Both nodes report reciprocal provisional candidates for generation 1. Only mutual consent with working LAN selects LAN. Blocked LAN must exercise both candidates. |
| STUN with `--redact` | Both nodes print exactly the three fields above and leave stderr empty. |
| Direct UDP blocked in both directions or in just one | Both nodes refuse the path. Input counters prove that the selected direction dropped probes and the reverse direction received probes in the one-way trial. |

Firewall counters check source ports, destinations, sizes, probe budgets, zero unexpected UDP/TCP and no observer amplification. Missing or malformed counter rows fail the test. Routes must remain unchanged. These checks cover the isolated Linux topology. Physical routers, carrier NAT, Windows and macOS networks still need acceptance testing.
