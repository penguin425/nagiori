# UDP path selection and relaying

**English** · [日本語](paths.ja.md)

When a signed v3 configuration specifies a relay, nodes use the same relay IP address and port for TCP key exchange and for UDP path discovery and forwarding. Each pair starts sending UDP traffic through the relay after [exchanging keys over TCP](rendezvous.md). A node switches to a direct path only after verifying it. Data transfer requires UDP even when using a relay.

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

## Tests

Run `cargo test --locked --bin nagiori relay::path` to check candidate restrictions, packet lengths, replay rejection and processing limits. Where loopback UDP is available, also run `cargo test --locked --bin nagiori relay::path -- --ignored`. These tests check registration source matching, relay forwarding, bidirectional direct path verification and path switching. They use no external NAT devices.
