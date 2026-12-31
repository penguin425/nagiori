# UDP path selection and relaying

**English** · [日本語](paths.ja.md)

When a signed v3 configuration specifies a relay, nodes use the same relay IP address and port for TCP key exchange and for UDP path discovery and forwarding. Each pair starts sending UDP traffic through the relay after [exchanging keys over TCP](rendezvous.md). A node switches to a direct path only after verifying it. Data transfer requires UDP even when using a relay.

Without a relay, use [G08 UDP reachability](traversal.md) to test a path or [G09 direct key exchange](direct.md) to connect one selected pair in a development build. Both use the observer for initial discovery. G09 performs subsequent rekeys directly. The registration and forwarding rules below apply to the VPN relay.

## Registration and path verification

1. A node authenticates its registration request with its ticket. The relay returns the request nonce, a fresh 128-bit nonce and the source IPv4 address and port it observed. The node must reply from the same socket. Registration succeeds only after the relay verifies the nonce and source address and port.
2. The node looks up a registered peer by ID to obtain the UDP source address and port the relay observed for that peer. The relay can forward traffic only to the observed source of a valid registration. Nodes cannot supply an arbitrary destination IP address.
3. Both nodes send probes to each other from the UDP sockets they used for registration. They authenticate probes with a dedicated key derived from their peer-to-peer TLS session. Each node checks the source against the candidate address and verifies both IDs, the HMAC and the sequence number. It selects the direct path after receiving a valid response to its own nonce.
4. If a node can no longer verify the direct path, it sends encrypted WireGuard packets through the relay. It keeps probing and switches back when verification succeeds. The peer endpoint passed to the tunnel engine stays fixed at the value in the signed configuration across path changes. When rekeying changes the probe key, the node must verify the direct path again.

Packets can be lost if the two nodes switch paths at different times or if a NAT mapping changes. There is no retransmission queue. Nodes use the relay when the mapping for the peer differs from the mapping for the relay, as can happen with symmetric NAT.

## Timing and limits

| Operation | Behavior |
|---|---|
| Initial registration and re-registration | Retry every second with a fresh nonce until registration succeeds. The relay retains the latest challenge for each node for up to 4 seconds. |
| Keeping a registration active | The node checks in every 4 seconds and re-registers after 15 seconds without a response. The relay expires a registration after 30 seconds without receiving traffic. |
| Refreshing a candidate | Query every second until a candidate arrives, then every 4 seconds. Accept at most one announcement per query before the next deadline. Discard unverified candidates after 15 seconds without a refresh, and clear candidates when registration shows a changed local mapping. |
| Direct path | Send at most one 93-byte probe per peer every 2 seconds, with a fresh nonce. Send at most four equal-size replies per peer per second after authentication. Changing the candidate or rekeying preserves these limits. Return to the relay 6 seconds after the last response. If the peer key expires first, stop traffic on both paths. |
| Relay processing | Each 1-second window allows 65,536 packets in total. Each node can send up to 8 registration packets and 8,192 regular packets. The relay can forward up to 8,192 packets to each destination. |
| Network size and packet limits | IPv4, 2–16 nodes. Maximum inner MTU of 1,280 bytes. Maximum UDP payload of 1,420 bytes, including 93 bytes of path overhead. |

On Linux, timers use elapsed time since boot, including time spent suspended. The node checks deadlines on the next processing cycle. It reports path changes as `path peer=server mode=relay` or `path peer=server mode=direct`.

## Trust and restrictions

The path header contains the identifier `MSP1`, the message type, 16-byte hashes of the source and destination IDs, a 16-byte nonce and an 8-byte sequence number. An HMAC-SHA256 tag covers the header and payload. Relay traffic uses a per-node ticket for authentication. Direct traffic uses a key known only to the two peers. After registration, a 128-packet receive window rejects duplicate and stale sequence numbers on both paths. The receiving node also checks inner packets with WireGuard and its inbound ACL.

The relay can see which nodes communicate, their outer addresses, timing and traffic volume. It can advertise false candidates or disrupt traffic. Nodes refuse ports below 1,024, overlay, link-local and multicast addresses, addresses ending in `.255`, and their own observed socket. Candidates must belong to the same address category as the relay.

| Address category | Additional conditions for direct probes |
|---|---|
| Public IPv4 | The observed port and IP can differ from the signed endpoint to support NAT. |
| RFC 1918 or shared address space | Each private range and the shared range are separate categories. The candidate must exactly match the peer's signed IP and port. If translation changes either, traffic stays on the relay. |
| Loopback lab | The candidate must match the peer's signed endpoint. Bind explicitly with `--listen` to the local node's signed loopback address and port. |
| TEST-NET lab | The documentation subnets form one category to allow test translations between them. |

Outside the loopback lab, the node also excludes its signed local IP, any explicitly bound IP and the relay IP. A wildcard bind cannot identify every local interface address. The relay's observation alone cannot establish ownership of a public address. Use `--relay-only` to prevent all direct probes.

When you pass `--relay-only` to `nagiori up`, the node neither probes nor uses direct paths. A relay that follows the protocol also stops advertising the node's candidate to peers. The relay can still see the source address. If a third party obtains a ticket, update the relay registration and replace the affected credentials.

## Signed path policy

The owner can set `--path-policy` on `sign` or `demo` in the auto profile. The following offline demo creates disposable credentials and a signed snapshot. It opens no tunnel. Replace the documentation address for a live [relay deployment](relay.md).

```sh
bin/nagiori demo --pq auto --dir lab --relay 192.0.2.1:52200 --path-policy adaptive
bin/nagiori review --state lab/admin --snapshot lab/snapshot.json
bin/nagiori status --state lab/admin
```

| Signed value | Relay option | Behavior |
|---|---|---|
| `direct-only` | Forbidden | By default, use fixed endpoints for TCP key exchange and UDP data. The experimental `up --nat-peer` mode uses UDP for both on one verified path. No automatic migration or relay fallback. |
| `relay-allowed` | Required | Use the signed relay for key exchange. Prefer verified direct UDP and use the relay when direct verification fails. |
| `relay-only` | Required | Suppress candidate sharing, direct probes and direct data in both directions. |
| `adaptive` | Required | Start with the same rules as `relay-allowed`. Also measure end-to-end relay quality and allow each sender to prefer the relay independently. |

### Rollout and local approval

The owner signs `payload_version: 4` and `path_policy` inside the existing v3 manifest. Allowing a peer relay uses version 5 of that payload. The envelope, hybrid key exchange, signatures, WireGuard and ACL checks are unchanged. Earlier Rust clients reject the new fields. Upgrade the [Worker and clients](sync.md), including renewal tooling, before publishing. Omitting the flag on **any** generation emits the legacy payload. Legacy configurations use direct-only without a relay and direct-first with one.

Verify the first snapshot out of band before enrollment. Its permissions establish the local baseline. When introducing or already tracking a versioned policy, adding or replacing a relay, lifting a direct ban or enabling adaptive routing requires local approval even with unchanged ACLs. A newer legacy payload cannot bypass that baseline. Nodes that have only used legacy payloads retain their original approval rules.

Inspect the signed snapshot on each affected node. Check `previous_path`, `path_policy`, `relay`, `path_approval_required` and the access changes. Only if approval is required and intended, set `REVIEWED_DIGEST` to the digest you reviewed and run the second command.

```sh
bin/nagiori review --state admin --snapshot snapshot.json
bin/nagiori approve --state admin --snapshot snapshot.json --digest "$REVIEWED_DIGEST"
```

A refused update advances the rollback checkpoint while preserving the approved baseline. Retrying it cannot grant access. The console and `status` show the signed policy and local approval. A relay address change also needs a restart and the corresponding ticket.

### How a sender switches

With `adaptive`, normal `up --ticket …` runs the comparison even without logs. Add `--path-stats` for telemetry. A local `--compare-paths` turns off quality switching on this sender and keeps measurement active. A signed or local relay-only restriction always takes precedence. Relay-specific flags require a signed relay.

1. Start direct-first. Apply the [comparison thresholds](#compare-direct-and-relayed-paths) to completed authenticated probes. Require two consecutive evaluations favoring the relay, each with a new result from **both** paths. Repeated ticks cannot count twice.
2. Hold a quality decision for at least eight seconds while both paths remain valid. Return to direct after two eligible comparisons without a clear relay advantage and the hold time. Rekeying or changing the direct candidate resets the decision. The reverse direction can still use its verified direct path.
3. Expiry overrides the hold. A missing registration or a relay peer reply aged six seconds cancels the quality preference. A relay PONG cannot extend it. Loss of direct proof uses the normal relay fallback while registered. Expired peer keys stop both paths.

Look for `mode=relay reason=quality` while `direct_verified=true`. A valid direct proof remains independent of the transmit choice. The comparison uses round trips and cannot locate which direction caused a delay.

## Peer Relay

When two devices cannot connect directly but both can reach a third device directly, that device can forward their encrypted WireGuard packets. The operator relay still handles key exchange, rekeying, registration, candidate discovery and fallback. A working peer relay can reduce the operator’s data traffic. It uses the host’s uplink and does not solve a UDP block.

### Authorization and hosting

Use the auto profile, a signed operator relay and 3–16 nodes belonging to one trusted network. The owner names one host, chooses `relay-allowed` or `adaptive` and sets a network-wide limit for that host. This example creates disposable state and shows what the clients will review. It does not start forwarding.

```sh
bin/nagiori demo --pq auto --dir peer-lab --relay 192.0.2.1:52200 \
  --path-policy relay-allowed --peer-relay admin --peer-relay-bytes-per-second 1048576
bin/nagiori review --state peer-lab/laptop --snapshot peer-lab/snapshot.json
bin/nagiori status --state peer-lab/admin
```

1. For deployment, follow the [relay setup](relay.md). Add the same `--path-policy`, `--peer-relay` and `--peer-relay-bytes-per-second` arguments to each owner `sign` command. Replace the example addresses and identities. Upgrade the Worker, signing and renewal tools and clients before publishing. Payload version 5 binds `peer_relay.node` and `peer_relay.bytes_per_second` to the signed network inside the v3 envelope.
2. Review the host identity, public key fingerprint and rate before enrollment. For an existing enrollment, granting or replacing a host, changing its keys or increasing the limit requires [local approval](#rollout-and-local-approval) even with identical ACLs. The console shows the signed authorization. Only the host process can consent to forwarding.
3. On the named device only, append `--host-peer-relay 524288 --path-stats` to the `nagiori up --ticket …` command after `--` in the [Linux launcher](../crates/net/README.md). In this example the host permits 512 KiB/s, below the owner’s 1 MiB/s. Both limits must be 8,192–16,777,216 bytes/s. Without the host flag the device remains an ordinary node.
4. Other participants can append `--path-stats` to observe their paths or `--no-peer-relay` to opt out. Local `--relay-only` suppresses peer relaying and all direct probes. Both restrictions conflict with hosting. To withdraw host consent, stop the process and restart without the hosting flag. For network-wide withdrawal, sign a newer generation without either peer relay option, keeping the desired path policy.

### Selection and trust

- For an unreachable direct destination, use a verified peer relay first and the operator relay otherwise. Return to direct after verification. With a working direct path, `adaptive` still compares only direct and operator relay quality. `--compare-paths` suppresses quality switching but keeps ordinary fallback. No multi-hop relay chains are allowed.
- The clients send a short probe through the host at most every two seconds per pair, even on standby. The host requires a live verified direct hop to each participant and recent requests from both for the same pair. Only an authenticated peer echo matching the outstanding nonce within two seconds proves the path. Proofs and forwarding requests expire after six seconds. Key expiration and loss of a required direct hop take precedence.
- Each mutually authenticated pair derives a separate `EXPORTER-mesh-vpn-v3-peer-relay` key bound to its generation. MSP1 types 22 and 23 carry forwarding requests and deliveries. The host checks the sender, address, tag and sequence, then replaces the hop envelope without enlarging the packet. The body is a WireGuard datagram or a fixed-size endpoint check (type 24 or 25). A host cannot answer an endpoint check using its hop key. Data returns to the original peer’s WireGuard and ACL checks.
- The host can see outer addresses, peer identifiers, timing and volumes. It can drop or delay traffic. It receives no endpoint pair keys. Use the same verified owner and network as the trust boundary. This provides no separate multi-tenant identity service.
- The smaller limit applies to all host forwarding combined, including checks and outer IPv4/UDP headers. Fixed one-second windows permit bursts at the boundary. Failed sends consume budget. Excess packets are dropped without queuing. The limit does not cap inbound traffic or ordinary host traffic.
- The peer path uses the existing MSP1 envelope. `--discover-mtu` still measures only the direct and operator paths. `path_mtu_bytes` stays unknown while sending via a peer. Validate large transfers in both directions.

### Observability

```sh
grep '^path-stats ' node.log | cut -d' ' -f2- | jq -c \
  '{local, peer, selected, peer_relay_verified, peer_relay_probes, peer_relay_host}'
python3 -B scripts/path_metrics.py < node.log | grep -E 'peer_relay|path="peer-relay"'
```

`selected="peer-relay"` identifies actual use. `peer_relay_verified` also covers standby. Read `peer_relay` for endpoint traffic and `peer_relay_probes` for round trips through the host. `peer_relay_host` is a node total repeated on each peer row. Do not sum those copies. The exporter emits the latest host counters once, including `nagiori_peer_relay_host_forwarded_bytes_total` and `nagiori_peer_relay_host_quota_drops_total`.

## Adaptive FEC

Phase 7 adds experimental forward error correction (FEC). Append `--adaptive-fec` to the **node** command on both ends of an existing `up --ticket …` deployment. On Linux this goes after the [launcher's](../crates/net/README.md) `--`. It enables local path statistics. Restart without the flag to disable it. No changes to the signed document or relay binary are required.

The experiment covers verified MSP1 direct paths and the signed operator relay. It follows the current transmit choice. It cannot enable a forbidden path or extend a path proof. Local and signed relay-only restrictions still apply. The fixed direct-only profile and Peer Relay traffic are excluded. The signed `adaptive` routing setting and `--compare-paths` are independent of FEC.

### When parity is sent

The receiver tracks gaps in the last 16–64 WireGuard transport counter positions for one inbound path and receiver index. Only originals accepted by WireGuard and the inbound ACL count as received. Reordering can fill holes before a report. Keepalives, policy drops, local failures and late packets can also cause gaps. Treat this as an estimate.

| Observed gaps | Action after authenticated feedback | Extra packets per complete group |
|---|---|---|
| Below 3%, insufficient samples or expired feedback | Originals only | 0 |
| 3% to below 10% | Four originals and one XOR parity packet | 25% |
| 10% or more | Two originals and one XOR parity packet | 50% |

Each sender transmits originals immediately. A group requires consecutive, nonempty encrypted transport packets with the same receiver index within 80 ms. One parity can restore **one** missing original. Two erasures in one group, missing parity, a long pause or an incomplete group can leave loss unrepaired. A recovered packet may still miss an application's deadline. There is no retransmission or HARQ. Extra traffic can worsen congestion.

### Authentication and limits

- After both identity proofs, opted-in endpoints derive `EXPORTER-mesh-vpn-v3-fec`. The pair authenticates MSP1 parity (26 direct, 27 relayed) and reports (28 direct, 29 relayed) under a separate sequence window. Relayed frames travel inside ordinary FORWARD/DELIVERY. The operator ticket alone cannot generate accepted FEC frames. Rekeying drops the channel. Changing paths clears the affected state without reopening the replay window.
- While observing gaps, an enabled receiver can send one report per peer per second, including to an older endpoint. A return to a healthy window triggers a cancellation. Reports are authenticated and visible on the path. They contain the receiver index, high counter, span and gap count. The sender requires matching recent traffic on that path and stops parity within three seconds without new valid feedback. One-sided activation cannot start parity.
- Parity contains the receiver index, first counter, group size, XOR of payload lengths and XOR of zero-padded ciphertexts including tags. The decoder holds up to 64 originals and 16 parity records for less than 250 ms per peer. Reconstructed datagrams go through the same WireGuard authentication, replay checks, flow table and ACL as ordinary data. They never seed another recovery.
- Each peer has separate transmit and receive limits of 128 parity packets and 64 KiB of parity UDP payload per fixed second, including MSP1 envelopes. Bursts can straddle a boundary. Reports are separate at 107 direct or 200 relayed UDP bytes per leg. Operator forwarding quotas still apply. No measurements are uploaded to Cloudflare.
- With a largest original of `L` WireGuard bytes, parity uses `L - 1` bytes plus one 93-byte envelope on direct paths or two on the relay. Skip parity if it would exceed the padded signed MTU budget or a smaller confirmed path limit. At inner MTU 1,280 and outer budget 1,433, relayed parity fits up to `L = 1220` bytes. Large originals still use the ordinary path. FEC does not fix an undersized path MTU.

### Measure recovery

```sh
grep '^path-stats ' node.log | cut -d' ' -f2- | jq -c \
  'select(.fec != null) | {local, peer, selected, fec}'
python3 -B scripts/path_metrics.py < node.log | grep 'nagiori_path_fec_'
```

Read the optional per-peer `fec` object in a [private node log](#record-one-node). `group_size` is the current transmit group (0, 2 or 4). Compare `parity_sent_total`, `parity_bytes_total` and `skipped_total` on the sender with `parity_received_total`, `recovery_attempts_total`, `recovered_total` and `rejected_total` on the receiver. `recovered_total` requires a TUN output from the engine. Verify application delivery separately. `send_errors_total` covers local parity and report errors. Ordinary data counters exclude parity and reports.

## Local path diagnostics

Diagnostics stay on the node. The direct probe budget and ACLs are unchanged. Both active comparison and adaptive routing add relay probes. With a signed relay, key exchange and rotation still depend on the TCP relay.

### Check the MTU budget offline

```sh
bin/nagiori path-mtu --outer-mtu 1400
bin/nagiori path-mtu --outer-mtu 1400 --inner-mtu 1232
```

The IPv4 MSP1 preflight budget rounds the inner MTU up to a multiple of 16 and adds 153 bytes (IPv4 20, UDP 8, MSP1 93, WireGuard 32). An inner MTU of 1,280 requires 1,433 bytes. Outer limits of 1,500, 1,433, 1,432 and 1,400 allow inner MTUs of 1,280, 1,280, 1,264 and 1,232 respectively. Below 729 bytes no supported inner MTU fits.

Read `fits` in the JSON output. A successful calculation can return `false`, with `max_inner_mtu` set to a suggested limit or `null`. The command uses your input (`measured: false`). It never changes a signed setting, route or interface. The initial relay egress check cannot verify a subsequently discovered direct path.

### Discover the path MTU

If small requests succeed but transfers stall, append `--discover-mtu` to the **node** command in the [Linux launcher](../crates/net/README.md) on **both peers**. Use the existing `up --ticket …` configuration and capture stderr in a private log. The option enables `--path-stats`. To observe without quality switching, add `--compare-paths` on both senders. A dry run sends nothing.

This experimental [RFC 8899](https://www.rfc-editor.org/rfc/rfc8899)-based search covers IPv4 MSP1 direct and relayed traffic. Use an upgraded Linux relay for the relayed measurements. It needs no flag. Older relays ignore the new probe type. Windows and macOS clients reject the option. Fixed-endpoint networks without a signed relay use the offline calculation above.

```sh
grep '^path-stats ' node.log | cut -d' ' -f2- | jq -c \
  'select(.peer == "server") | {selected, required_outer_mtu, path_mtu_bytes, mtu_discovery}'
python3 -B scripts/path_metrics.py < node.log | grep '^nagiori_path_mtu_'
```

Read `mtu_discovery.direct` and `mtu_discovery.relay` on each sender. A missing or expired acknowledgement leaves the confirmed size unknown. A passive peer, an old relay, loss of the small reply and filtering can all cause timeouts.

| Field | Meaning |
|---|---|
| `confirmed_outer_bytes` | Largest currently confirmed probe on the search grid, including IPv4 and UDP. A lower bound capped at the signed requirement. |
| `confirmed_inner_bytes` | Corresponding conservative inner packet budget, capped at the signed MTU. |
| `state` | `base` starts at 729 outer bytes. `search` refines the bound. `confirmed` reaches the signed budget. `limited` ends below it. `unavailable` indicates missing path authorization, reachability or a failed base check. |
| `sent_total`, `ack_total`, `timeout_total` | Size requests accepted by the socket, authenticated replies and expired requests. Cancellation after a path or key change does not count as a timeout. |
| `send_errors_total`, `mtu_errors_total` | Local probe send failures and the subset reported as `EMSGSIZE`. Neither increments timeouts. |

The top-level `path_mtu_bytes` follows the selected outbound path. Prometheus exposes `nagiori_path_mtu_bytes` and `nagiori_path_mtu_inner_bytes` per peer and path only while evidence is valid. Counters use the `nagiori_path_mtu_probe_` prefix. These measurements add no Worker or D1 operations.

**Example.** An inner MTU of 1,280 needs 1,433 outer bytes. With a 1,400-byte cutoff, 1,385 is the last confirmed grid point and 1,401 fails. The sender reports an inner budget of 1,232. Treat these numbers as directional delivery evidence. They cannot establish the exact physical link MTU.

**Routing.** When a path repeatedly fails a size above a working floor and the other path has confirmed the entire signed budget, signed `adaptive` mode prioritizes the full-size path over small-packet performance. The same freshness checks, two comparison rounds and eight-second hold apply. The receive proof stays independent. Relay-only never probes direct. If neither path supports the signed MTU, large transfers can still stall. Choose a smaller common MTU after checking both directions, sign a new generation and reprovision the TUN. The node never rewrites TCP MSS, the signed configuration or the interface MTU.

#### Probe protection and timing

- Peers independently derive a separate `EXPORTER-mesh-vpn-v3-mtu-probe` key after mutual TLS proofs. The MSP1 tag covers the kind, peer IDs, nonce, sequence, size and zero padding. The receiver checks the live address or registration and rejects mismatched sizes and paths. Only the outstanding nonce and size can be acknowledged within one second. No size packet reaches the WireGuard or TUN data handler.
- Direct requests and replies use kinds 16 and 17. Relay requests use inner kind 18 inside kinds 20 and 21. The short reply uses kind 19 inside ordinary forwarding. The sender sets IPv4 DF on requests with Linux `IP_PMTUDISC_PROBE`. The upgraded relay sets DF again on the second leg. Each restores its socket mode before ordinary traffic. This assumes a cooperating relay and network. An authenticated acknowledgement cannot establish whether an intermediate hop fragmented the packet.
- Each sender issues at most one request per second per path and peer. A receiver spaces replies by at least 500 ms. Direct replies are 123 outer bytes and relay replies 216 per leg. At maximum request size and cadence in both directions, direct plus relayed discovery costs about 9,708 IPv4 bytes/s per pair across all legs. Normal refresh is slower. Probes also run on idle pairs with active keys.
- Start at 576 inner bytes, try the signed ceiling and narrow the interval on a 16-byte grid. Three missed responses at a size or one local `EMSGSIZE` narrow the search. Recheck a stable bound after four seconds, retry the ceiling after twelve seconds at a lower bound and expire unrefreshed evidence after 24 seconds. A path switch expedites validation. A new direct candidate, lost verification or new relay registration clears the affected measurement. Rekeying clears both paths. Short rekey intervals may prevent convergence.

### Record one node

Add `--path-stats` to a live [v3 relay node](relay.md) using `up --ticket`. In the [Linux launcher](../crates/net/README.md), append the flag to the **node** command after `--`. Leave stdin and stdout attached to TUN. Capture only stderr, for example with `2>node.log` on the launcher. Use a private directory and `umask 077`. Keep a separate log per process and rotate or stop collection after the trial. Logs and metrics reveal signed node IDs, timing and volumes. Other stderr messages can include addresses.

Each `path-stats ` line contains a schema 1 JSON record per peer approximately every two seconds. `elapsed_ms` starts at the first sample on this process. A slow sink can miss batches. Cumulative counters restart with the process or a new signed generation. With `--relay-only`, direct probes remain disabled. A dry run produces no samples.

| Field | Interpretation |
|---|---|
| `selected`, `switch_total`, `active_seconds` | Local transmit choice (direct, peer-relay, relay or unavailable), changes between available paths, and time selected up to the validity deadline. Startup and unavailable time are excluded. |
| `effective_path_policy`, `direct_verified` | Policy after local restrictions and whether the direct path has a valid proof. Prometheus exposes `nagiori_path_effective_policy` and `nagiori_path_direct_verified`. |
| `probes.rtt_ms`, `jitter_ms` | Latest authenticated, in-time direct ECHO matched to a sent nonce. Jitter starts with the first absolute RTT difference, then moves 1/16 toward each new difference. Timings expire after six seconds. |
| `probes.response_ratio`, `window_samples` | Replies divided by replies plus timeouts over the last 16 resolved direct probes. Changing a key or candidate cancels pending work and clears the window and timings. Local failures and cancellations do not count as timeouts. This ratio cannot measure data loss. |
| `relay_contact_age_ms`, `relay_control_errors_total` | Node-wide age since registration ACK or PONG and local control send failures, repeated per peer. Never sum across peers. A PONG has no per-PING identifier and proves only relay contact. |
| `direct`, `relay` | Successful local sends of WireGuard datagrams, including handshakes. `tx_bytes_total` counts UDP payload bytes including MSP1. Direct PROBE/ECHO traffic is counted separately in `direct_control`. |
| `send_errors_total`, `mtu_errors_total`, `min_rejected_outer_bytes` | Local errors including short writes, the subset reporting message too long, and the smallest such IPv4 size. The OS can accept a datagram that is later dropped. |
| `tx_by_size`, `verified_rx_by_size` | Disjoint outer IPv4 sizes (UDP payload + 28 bytes) of 0–512, 513–1,200, 1,201–1,400 and 1,401+. Receive counts require WireGuard and inbound policy acceptance before TUN delivery. Handshakes and policy drops can make the totals differ. |
| `max_tx_outer_bytes`, `max_verified_rx_outer_bytes` | Largest observed sizes for each path type and peer in this generation. These can span candidate changes and IP reassembly. `required_outer_mtu` is a budget. With discovery, `path_mtu_bytes` is the selected outer bound or `null` when unknown. |

Convert a single node log to Prometheus text offline. The script emits the latest available samples for the highest generation at EOF. It starts no server and omits unavailable RTT, jitter and PMTU. `nagiori_relay_bytes_total` is the relay transmit byte count per peer. Do not add it to the same bytes in `nagiori_path_tx_bytes_total`.

```sh
umask 077
python3 -B scripts/path_metrics.py < node.log > node.prom
```

### Compare direct and relayed paths

For a comparison without automatic quality switching, add `--compare-paths` to the existing `up --ticket …` command on **both endpoints**. This enables `--path-stats` and sends small diagnostic packets through the signed relay, including while data flows directly. The relay needs no new option. Only participating endpoints answer. A missing response can mean the peer is offline, passive or running an older build. It cannot establish that the relay is slow. With `--relay-only`, a node can measure the relayed path but sends no direct probes and makes no recommendation.

```sh
grep '^path-stats ' node.log | cut -d' ' -f2- | jq -c \
  'select(.peer == "server") | {selected, direct_ms: .probes.rtt_ms, relay_ms: .relay_probes.rtt_ms, comparison}'
```

Read `selected` for the actual transmit path. For example, `selected="direct"` and `comparison.candidate="relay"` means the relay performed better in this window and data still flows directly. The diagnostic thread compares snapshots only. It has no authority to move traffic, establish reachability, change ACLs or extend a lease. The ordinary six-second direct fallback still applies.

| Observation | How to interpret it |
|---|---|
| `relay_probes` | Same counters, deadlines and 16-result response ratio as `probes`, for the full round trip through the relay to the peer and back. `relay_probe_control` counts local sends and errors for this exchange separately from WireGuard and directory traffic. |
| `comparison` | Uses the latest eight resolved probes per path sent within the last 18 seconds. Reports `direct_samples`, `direct_replies`, `direct_median_ms` and corresponding `relay_*` values. The median uses replies only. |
| `reason="response_rate"` | At least 20 percentage points more replies with median RTT at most 10 ms worse. A larger RTT penalty yields `conflicting` and no candidate. |
| `reason="latency"` | When the response gap is below 20 points, require a median RTT at least 15 ms and 20% lower with no worse response rate. Otherwise report `similar`. |
| `candidate=null` | No clear advantage or no comparison possible. Require a live registration, verified direct path, at least five resolved probes and three replies per path, and both latest replies less than six seconds old. Short rekey intervals can prevent sufficient samples. |

These thresholds are experimental. The direct and relay probes have different lengths and a relay could prioritize probes. Results describe small-packet RTT and response rates, not bandwidth, application loss or one-way latency. In Prometheus, compare `nagiori_path_selected` with `nagiori_path_candidate`, `nagiori_path_median_rtt_ms` and `nagiori_path_rtt_ms` by peer and path. Passive logs have no relay probe or candidate metrics.

#### Authentication and traffic budget

After the v3 mutual proofs, opted-in nodes derive a separate in-memory key with TLS exporter label `EXPORTER-mesh-vpn-v3-relay-probe` and the existing pair and generation context. No TLS handshake bytes change. A 93-byte HMAC-authenticated MSP1 request or reply (kind 14 or 15, empty body) travels inside the existing FORWARD/DELIVERY envelope. Each leg carries 186 UDP payload bytes, or 214 IPv4 bytes without options. A complete exchange takes four legs. Both endpoints initiating every two seconds generates approximately 856 IPv4 bytes/s across all legs per pair, before link overhead. Every configured peer with live keys is probed, including peers with no application traffic.

The receiver checks the registered relay session and outer ticket, inner peer IDs and HMAC, a separate replay window and a nonzero nonce. Only the outstanding nonce can satisfy an echo before the two-second deadline. Limit requests to one per peer per two seconds and equal-size replies to one per peer per one-second window. A new registration cancels pending measurements and clears relay timing while preserving the peer replay window. Rekeying clears both measurement windows. Neither change resets the per-peer send budgets. Measurement frames never enter WireGuard on updated nodes. Ordinary data still requires WireGuard and ACL verification.

### Diagnose a size-dependent failure in one direction

Use two short log extracts from the same test network and generation. Keep the peer pair on one stable path. Start the extracts with a complete sample **after** convergence, send a controlled burst on an already permitted flow, then finish both extracts after the last receive and at least one more report. Avoid other traffic and rekeys. The script compares counter changes and cannot align unrelated capture times. Each file must include at least two samples for the other node.

```sh
python3 -B scripts/path_metrics.py --check-sizes laptop.log server.log
python3 -B scripts/path_metrics.py --check-sizes server.log laptop.log
```

The first file is the sender. Check for `local_mtu_error` or `local_send_error` first. With at least three sends in each of the top two size bands and all 1,201–1,400 byte packets accounted for, zero verified receives above 1,400 yields `possible_size_selective_loss`. Matching large counts yield `large_packets_observed`. Partial evidence, path changes or inconsistent windows yield `inconclusive`. Check application delivery, policy and both directions before drawing conclusions. Neither this comparison nor a successful 93-byte probe establishes path MTU.

### Design follow-up for G10 and G12

[Rev. 0.5](nagiori-design.md#connection-gaps) distinguishes permission, reachability and transmit preference. Phase 4 implements this separation for a single signed relay and fixed direct-only deployments. The development build covers G08 in the [isolated Linux T14 lab](traversal.md#t14-verification). The [G09 test](direct.md) preserved one TCP flow through two rekeys after observer shutdown in the same isolated topology. These Linux tests provide partial T19 coverage. They do not establish availability on real NAT devices.

Phase 5 partially implements G12 on Linux IPv4 MSP1 paths. IPv6, fixed-endpoint discovery, other operating systems and real-device acceptance remain open. Phase 6 partially implements peer relaying (G11). HTTPS relaying and real-world acceptance remain open. Phase 7 adds the opt-in [Adaptive FEC experiment](#adaptive-fec). HARQ and deployment on physical networks remain open.

## Tests

Run `cargo test --locked --bin nagiori relay::path` to check candidate restrictions, packet lengths, replay rejection and processing limits. Where loopback UDP is available, also run `cargo test --locked --bin nagiori relay::path -- --ignored`. These tests check registration source matching, relay forwarding, bidirectional direct path verification and path switching. They use no external NAT devices.

Run both modes in an isolated Linux environment with the [NAT test prerequisites](relay.md).

```sh
unshare --user --map-current-user --keep-caps --net -- \
  python3 -B tests/nat.py target/debug/nagiori --path-quality
unshare --user --map-current-user --keep-caps --net -- \
  python3 -B tests/nat.py target/debug/nagiori --path-quality --relay-only
```

Send three UDP/5300 packets of each inner size (64, 1,232 and 1,280 bytes) in both directions. Drop only direct laptop-to-server packets above 1,400 outer bytes. Expect 0/3 at 1,280 in that direction despite continued direct checks. Expect 3/3 at every other size, in reverse, in relay-only mode and after recovery. The lab cross-checks delivery, counters and diagnosis. This provides partial T19 evidence and a T20 size-failure reproduction. This passive test does not exercise discovery.

The comparison lab requires the iptables length, u32 and statistic matches. It drops every third direct ECHO, checks that the relay becomes a candidate while data stays direct and verifies the recommendation clears on recovery. Relay-only mode must send zero off-relay packets. For a mixed deployment, append `--legacy /path/to/older/nagiori` to the first command to run the relay and admin with an earlier v3 build.

```sh
unshare --user --map-current-user --keep-caps --net -- \
  python3 -B tests/nat.py target/release/nagiori --compare-paths
unshare --user --map-current-user --keep-caps --net -- \
  python3 -B tests/nat.py target/release/nagiori --compare-paths --relay-only
```

Run the signed policy cases on an upgraded build. The adaptive test drops every third direct ECHO in one direction and checks the existing TCP connection through an asymmetric relay switch and recovery. With the live tunnel still running, the test then signs a relay-only generation and checks all six directions across rekeying for zero direct traffic. Lifting the ban in the next generation must stop all three clients pending local approval, even with identical ACLs. Both comparison cases keep sending directly during partial loss. Both relay-only cases require zero direct traffic. The final case tests rekey interruption and recovery over fixed endpoints.

```sh
unshare --user --map-current-user --keep-caps --net -- \
  python3 -B tests/nat.py target/release/nagiori --path-policy adaptive
unshare --user --map-current-user --keep-caps --net -- \
  python3 -B tests/nat.py target/release/nagiori --path-policy adaptive --compare-paths
unshare --user --map-current-user --keep-caps --net -- \
  python3 -B tests/nat.py target/release/nagiori --path-policy relay-allowed --compare-paths
unshare --user --map-current-user --keep-caps --net -- \
  python3 -B tests/nat.py target/release/nagiori --path-policy relay-only
unshare --user --map-current-user --keep-caps --net -- \
  python3 -B tests/nat.py target/release/nagiori --path-policy adaptive --relay-only
unshare --user --map-current-user --keep-caps --net -- \
  python3 -B tests/netns.py target/release/nagiori --auto --outage --path-policy direct-only
```

The discovery tests drop only packets above 1,400 outer bytes in one direction. Expect a 1,385-byte bound on the affected direct path or relay egress, and 1,433 in reverse. Inner 1,232 succeeds while 1,248 and 1,280 fail on the limited path. Adaptive mode delivers the larger sizes through the relay. Verify recovery to 1,433, DF, TCP continuity, a passive peer and Prometheus output. These are partial T19 and T20 checks.

```sh
unshare --user --map-current-user --keep-caps --net -- \
  python3 -B tests/nat.py target/release/nagiori --discover-mtu
unshare --user --map-current-user --keep-caps --net -- \
  python3 -B tests/nat.py target/release/nagiori --discover-mtu --path-policy adaptive
unshare --user --map-current-user --keep-caps --net -- \
  python3 -B tests/nat.py target/release/nagiori --discover-mtu --path-policy adaptive --compare-paths
unshare --user --map-current-user --keep-caps --net -- \
  python3 -B tests/nat.py target/release/nagiori --discover-mtu --path-policy relay-only
```

Run these five cases for partial G11 and T20 coverage. The first case also withdraws the signed grant during a direct outage and verifies that all three nodes stop using the host and the operator route remains usable. Check one TCP connection across direct, peer and operator paths in both switch directions. Also verify ACLs, bidirectional UDP, missing host consent, client opt-out, rate limiting and forced operator relay.

```sh
unshare --user --map-current-user --keep-caps --net -- \
  python3 -B tests/nat.py target/release/nagiori --peer-relay
unshare --user --map-current-user --keep-caps --net -- \
  python3 -B tests/nat.py target/release/nagiori --peer-relay no-consent
unshare --user --map-current-user --keep-caps --net -- \
  python3 -B tests/nat.py target/release/nagiori --peer-relay opt-out
unshare --user --map-current-user --keep-caps --net -- \
  python3 -B tests/nat.py target/release/nagiori --peer-relay limited
unshare --user --map-current-user --keep-caps --net -- \
  python3 -B tests/nat.py target/release/nagiori --peer-relay --relay-only
```

For Phase 7, use a release build and the same isolated Linux NAT prerequisites with the length, u32 and statistic matches. Drop every twentieth and then every fifth original UDP packet in one direction. After adaptation, require at least 99 of 100 unique payloads in each measured burst. Cross-check the kernel drop count against verified recoveries. Remove loss, check all 100 full-MTU originals, parity shutdown, passive admin, ACLs, TCP continuity and relay-only isolation. These deterministic patterns do not predict random or burst loss.

```sh
unshare --user --map-current-user --keep-caps --net -- \
  python3 -B tests/nat.py target/release/nagiori --adaptive-fec
unshare --user --map-current-user --keep-caps --net -- \
  python3 -B tests/nat.py target/release/nagiori --adaptive-fec --relay-only
```
