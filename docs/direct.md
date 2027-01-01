# Direct key exchange behind IPv4 NAT (G09)

**English** · [日本語](direct.ja.md)

The experimental `up --nat-peer` mode connects one selected pair behind compatible IPv4 NATs. The [G08 observer](traversal.md) helps the nodes find each other once. After setup, the pair can exchange WireGuard traffic and renew keys with the observer offline. This requires direct UDP in both directions. There is no TCP listener for key exchange, relay registration or relay fallback in this mode.

## Start a pair

1. Use the development build with OpenSSL 3.5+ on both ends. Follow [v3 setup](auto.md). Use an owner-signed `--path-policy direct-only` without a relay, an inner MTU of 576–1440, synchronized clocks and a current snapshot approved on both nodes. Check the entire signed ACL. This example requires permission from `laptop` to `server` on TCP 443.
2. On a reachable host, set `OBSERVER_LISTEN` to the UDP listen address and port and use only the reviewed public roster. Keep private state off this host.

```sh
bin/nagiori observer --config network.json --listen "$OBSERVER_LISTEN"
```

3. Set `OBSERVER` on both nodes to the same public IPv4 address and UDP port. Set `OBSERVER_KEY` to the 64 hex digits printed as `observer-key`. Verify them over an independent authenticated channel. A restart creates a new observer key. See [G08](traversal.md) for endpoint restrictions and metadata exposure.
4. The following are **engine commands**. On Linux, use the [TUN launcher](../crates/net/README.md) and supply absolute paths for the executable, state and snapshot. The engine needs the configured TUN on standard input and output. Run with `--dry-run` first to inspect the local plan without contacting the observer. For a complete isolated example run the T15 test below.
5. Start the two nodes within a few seconds of each other. The ten-second consent window includes the first key exchange and is capped by both leases. A previous `nat-check` result cannot authorize a VPN.

On `laptop` run

```sh
bin/nagiori up --state laptop --snapshot snapshot.json --interface mesh0 \
  --nat-peer server --nat-port 443 \
  --observer "$OBSERVER" --observer-key "$OBSERVER_KEY"
```

On `server` run

```sh
bin/nagiori up --state server --snapshot snapshot.json --interface mesh0 \
  --nat-peer laptop --nat-port 443 --nat-accept \
  --observer "$OBSERVER" --observer-key "$OBSERVER_KEY"
```

**The application port identifies the flow used to authorize discovery.** Once connected, both ends enforce the full signed ACL and flow state for that pair. Other ACL-permitted services can be reachable. For a UDP discovery flow set `--nat-protocol udp` on both ends. Only the flow destination sets `--nat-accept`. The engine opens no application listener.

If necessary, use `--listen LOCAL_IPV4:SIGNED_PORT` to bind a specific local address. The port must match the node's signed endpoint. Add `--allow-lan` on both nodes only for the approved private /24 and exact signed endpoints. Reserve `--lab` for isolated TEST-NET addresses. A ticket, relay features and automatic migration are unavailable. The regular TUN plan may include other virtual peer routes, but only the selected peer receives a key.

## Authentication and recovery

- The same bound UDP socket handles G08 discovery, control frames and WireGuard. Both sides sign the VPN intent separately from diagnostic consent. The binding covers the signed network, generation, manifest hash, directed flow, observer, fresh offers and selected candidate type. The packet loop accepts only the confirmed source IP and port. A mapped address never substitutes for a signed node identity.
- The lexicographically smaller node ID starts each exchange. `NGK1` frames carry only the TLS stream and final checks. Ed25519 signatures bind each TLS fragment and cumulative acknowledgement to the path, role and increasing exchange number. A server starts a worker only after verifying a fresh first fragment. Reordering, duplicates and retries are bounded. Each direction allows 32 KiB in 96 segments, a window of six and at most 16 sends per segment. Each fragment fits the configured UDP budget.
- A full [v3 TLS 1.3 exchange](auto.md) requires `SecP384r1MLKEM1024`, pinned mutual Ed25519 identities and fresh ML-DSA-87 proofs. Both proofs bind the TLS exporter to the path, exchange number and both roles. No resumption, 0-RTT or weaker group is offered. QUIC remains under consideration. The bounded UDP transport is specific to this development build.
- A separate exporter key authenticates reciprocal HMAC-SHA256 challenges with fresh nonces. Both directions must demonstrate readiness before local PSK installation. Each check uses a UDP payload of `round_up(inner_MTU, 16) + 32` bytes. This tests delivery at that size. It cannot rule out IP fragmentation or discover the path MTU. Only WireGuard carries application data.
- Each attempt lasts at most four seconds, with up to 256 outgoing control datagrams including at most 24 final checks. Each node processes at most 256 inbound control datagrams per fixed second. Periodic sends consume their budget even on local errors. The `send_errors` log reports cumulative local failures at powers of two. Severe loss can make the two peers switch at different times. A missing final acknowledgement triggers a bounded exchange retry.
- Look for `auto-key peer=… generation=… serial=1 path=direct-udp` on both ends, then test an allowed flow. Serial numbers count local installations. The client schedules new exchanges at the signed interval. WireGuard uses a ten-second persistent keepalive. A failed rekey cannot extend the previous key. At three intervals from the start of its exchange the engine removes the expired key and flow grants. A successful fresh exchange on the same mapping can restore access while the configuration and lease remain valid.
- If the address or port changes, stop both nodes and repeat discovery. A valid new generation stops the old path and requires fresh consent even when the ACL is unchanged. A same-generation lease renewal can continue. The observer cannot renew a lease. Any separate configuration sync remains independent. Existing [relay deployments](relay.md) still use a TCP rendezvous for key exchange.

## T15 verification

Use the [Linux NAT lab prerequisites](relay.md) including Python 3.12+, TUN, unprivileged user and network namespaces and iptables length, u32 and limit matches. Run as an ordinary user from the source root. This command runs [T14](traversal.md) and T15 in separate disposable namespaces.

```sh
cargo build --release --locked --features vendored-openssl
python3 -B tests/nat_acceptance.py target/release/nagiori --loss --negative > nat-results.json
python3 -B tests/nat_acceptance.py target/release/nagiori --loss --negative --double-nat > double-nat-results.json
```

The `--double-nat` run repeats both suites with [an additional carrier NAT hop](traversal.md#t14-verification) per endpoint. Confirm `double_nat` is `false` for the single-hop report and `true` for the two-hop report. Both must separately report `pass` for each suite. The second topology needs permission to enable IPv4 forwarding **inside a newly created network namespace**. Leave host forwarding unchanged.

Save the exit status and the single JSON record together with the tested revision. The record includes the scope, individual T14 and T15 outcomes and requested options. Raw child logs, addresses, IDs, keys and paths stay out of the record. Exit `0` means both suites passed, `1` means at least one suite failed or timed out and `2` means the prerequisites or arguments prevented a run. Treat `not_run` as unverified. Do not retry as root.

The default run covers direct setup, two renewals, expiry, recovery and generation change. Add `--loss` for the first dropped key frame and `--negative` for the two activation refusals. Use both for the full table below. To diagnose T15 alone, run the detailed test locally and keep its unredacted logs private.

```sh
unshare --user --map-current-user --keep-caps --net -- \
  python3 -B tests/direct.py target/release/nagiori --loss --negative
```

Add `--double-nat` to the detailed command for the second topology. The isolated test verifies the UDP address and port at each hop and checks return delivery before starting the temporary observer. No relay is started. Every key installation must report `path=direct-udp`. Firewall counters enforce the G08 discovery budgets and separately count the dropped key frames.

| Scenario | Pass condition |
|---|---|
| Diagnostic consent or one-way loss of all full-size confirmations | Neither node installs a key or emits WireGuard traffic. Both stop and release their routes. |
| Drop the first key frame | Both nodes reach serial 1. The observer stops. |
| Rekey twice with a five-second interval | A single TCP 443 connection survives through serial 3. TCP 22 is denied. Each direction delivers 3/3 inner UDP packets at each of 64, 1280 and 1380 bytes. |
| Block only key exchange | The established flow still works after a missed renewal. At expiry, established and new traffic are denied. |
| Unblock key exchange | Both nodes reach serial 4 and a new allowed connection works. Counters show no further observer traffic, unexpected UDP or underlay TCP. |
| Sign generation 2 | Both nodes record the generation and stop. The original routes return. |

These results cover the isolated Linux topology. Physical NATs, changing carrier mappings, high-latency paths and Windows or macOS networking still need field tests. The new transport has not undergone independent security review.
