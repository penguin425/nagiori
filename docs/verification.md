# nagiori verification record

**English** · [日本語](verification.ja.md)

## v0.5.0-rc.3 development verification

The desktop rehearsal tests the **published rc.2 binaries**. The Linux runs below use the rc.3 development checkout. Both provide partial evidence only.

| Scope | Verified | Remaining field tests |
|---|---|---|
| T12–T13 · [API suspension](edge-check.md) | `make dev-test` verified a live WebSocket with a matching Pong, then an administrator disabled the device. The existing socket closed with 1008. Conditional sync, snapshot retrieval and a new upgrade returned 403. | Cloudflare edge mTLS, certificate revocation at the issuer and external MFA. |
| T12–T13 · [Live sync](sync.md) | Three isolated Linux VPN nodes maintained traffic during a lost WebSocket and rejected upgrades. Polling applied the signed restriction, denying TCP 22 and retaining TCP 443. HTTP 403 stopped only the syncing node and released its routes. | Repeat across a real proxy with the deployed Worker. |
| T14–T15 · [Double NAT](direct.md) | Single and double NAT passed the loss and refusal suites. The second setup verified distinct UDP translations at both hops and successful replies. The direct path rekeyed twice, expired during a key exchange outage and recovered. | Physical carrier and residential networks, shared public addresses and endpoint-dependent NAT. |
| T18 · [Desktop tunnel lifecycle](platform-check.md) | [Hosted run 53091001243](https://github.com/penguin425/nagiori/actions/runs/53091001243) verified the rc.2 tag and commit, then exercised Wintun on Windows Server 2025 and utun on both macOS 15 architectures. Normal and forced shutdown passed all 12 checks on each platform. | Peer traffic, sleep and resume, network changes and physical device cleanup. |

The [rc.2 release](https://github.com/penguin425/nagiori/releases/tag/v0.5.0-rc.2) came from [5e93f2f](https://github.com/penguin425/nagiori/commit/5e93f2f8d583d12055f38f98b8f857c8dd49f91f095c0a7e74747c535e96bccc). The four archives and the checksum list passed [offline provenance verification](release-verification.md). The original GitHub Linux runner lacked namespace support. The NAT results come from a separate Linux host.

## v0.5.0-rc.2 acceptance checks

Use a single source revision and record its commit ID with each result. These checks cover parts of [T11–T20](nagiori-design.md#acceptance-tests). A missing report, an inconclusive check or an unavailable prerequisite gives no acceptance evidence.

| Scope | What the check covers | Still requires a separate environment |
|---|---|---|
| T12–T13 · [Control API](edge-check.md) | `make dev-test` runs against a disposable Worker. An enrolled device must get the Rust-verified snapshot, conditional polling must return 304 and a spare certificate must receive 403. It also checks the WebSocket upgrade and loss of access after revocation. | Run the read-only check on a dedicated Cloudflare hostname. Exercise actual notification loss and certificate revocation separately. |
| T14–T15 · [Discovery](traversal.md) and [direct rekey](direct.md) | Two isolated Linux SNAT endpoints exercise mutual consent, one-way blocking, initial packet loss, rekey and recovery after expiration. | Repeat on different physical networks and NAT types. `nat-check --redact` records provisional reachability only. |
| T17 · [Recovery](recovery.md) | `npm run test:d1` in `control/` rejects a reactivated credential and a missing spent invitation on separate imports, then checks an intact restore and renewal. | Restore a dedicated remote D1 database using Time Travel and reconcile later events independently. |
| T18 · [Native plans](platform-check.md) | Each build target checks three dry runs against the expected routes and compares host network state before and after. | Exercise real tunnel creation, interruption and cleanup on each supported desktop OS. |

Keep only the redacted JSON or pass lines, build identity and test environment class in a shared record. Keep all keys, SQL exports, raw network tables, observer logs and command arguments private. T11, T16, T19 and T20 have no new acceptance claims in this revision.

## v0.5.0-rc.1 local verification

The Linux x86-64 candidate passed 195 Rust tests, 11 separately run loopback tests, 81 Worker tests, 61 Python tests and [`make dev-test`](development.md). These results describe local checks before publication. They cover only part of [T11–T20](nagiori-design.md#acceptance-tests).

| Area | Observed result |
|---|---|
| Enrollment and management | Five consoles used distinct credentials. In Chromium, the owner signed a pending application, the publisher activated it and both the administrator and the new device confirmed approval. |
| Sync and notifications | Loopback mTLS rejected missing and cross-lab certificates. Miniflare served the signed snapshot and a conditional HTTP 304. The Durable Object sent only `sync`. A permitted TCP 443 request reached the recipient once. Disabling API credentials blocked the next fetch, recorded an audit event and closed the WebSocket with code 1008. |
| [Recovery](recovery.md) and [host checks](platform-check.md) | Local Wrangler D1 rehearsals covered ordinary recovery and expired lease replacement. Linux preflight and Windows and macOS fixtures passed. |

The lab creates no VPN tunnel. Live Cloudflare mTLS, external MFA, D1 Time Travel, real-network NAT behavior and desktop teardown on physical devices remain outside these results. The release tests simulated GitHub decisions. Follow [release verification](release-verification.md) to check the actual archives against the published tag.

## Historical v0.4.0 results

Tests ran on December 16, 2026 (Japan time), on Debian 13 x86-64 with Linux 6.18.64, Rust 1.100.1 and OpenSSL 3.5.7. The [README](../README.md) lists the commands. These results cover a single host and offer no guarantee of performance or security over the internet.

## How this record relates to v0.4.1

Design Rev. 0.5 compares v0.4.1 with the goals for [management and configuration](nagiori-design.md#gap-list) and [connectivity](nagiori-design.md#connection-gaps). The prototype has yet to pass any of the [T11–T20 acceptance tests](nagiori-design.md#acceptance-tests) in full.

- **T12–T13** have partial coverage. The [local sync tests](sync.md) use in-memory SQLite and a loopback HTTPS server to check signed updates, requests and reconnects. These tests do not exercise a live Cloudflare deployment.
- **T14–T15** require a relay-free path. The NAT tests below use a relay for TCP key exchange and rotation even when UDP data flows directly between peers.

## Compatibility after the rename

The compatibility tests used version 0.4.0 of both the former `mesh` command and `nagiori`. Both binaries accepted the state and signed configuration that `mesh` generated for three nodes in fixed-endpoint v1, v2 and v3 networks and in a v3 network with a relay. The v3 `review` output also matched.

In an isolated Linux environment, `tests/nat.py` ran `mesh` on `laptop` and `nagiori` on the other two nodes and the relay. The same TCP connection stayed open as traffic switched from the direct path to the relay and back. The console checks also covered the page title and displayed product name.

The rest of this record covers 0.4.0 as a whole. The Linux checks repeated after the rename covered all 105 Rust tests, formatting, Clippy, the console and the compatibility tests above. The desktop executables were also rebuilt.

## Test results

| Test | Result |
|---|---|
| `cargo test --workspace --locked` | 100 passed, comprising 6 routing, 7 packet, 18 ACL and node configuration, 17 signature, 19 main binary, 19 CLI and 14 WireGuard integration tests. |
| `cargo test --locked --bin nagiori -- --ignored` | 5 additional loopback relay tests passed, including 2 TCP and 3 UDP tests. |
| `cargo fmt --all --check` | No differences. |
| `cargo clippy --workspace --all-targets --locked -- -D warnings` | No warnings. |
| Release build | Succeeded for `x86_64-unknown-linux-gnu`. |
| `tests/netns.py` | Three nodes passed TCP and UDP, change planning, permission changes, shutdown on expiry and route restoration tests in v1, v2 and v3. The v2 test also rotated pairwise keys while running. |
| `tests/interop.py` | v1 interoperated with Debian's wireguard-go package 0.0.20231211-1+b9. TCP 22 round trips, inbound denial on TCP 8443 and reconnection on TCP 22 all passed. |
| Compatibility with earlier releases | 0.4.0 accepted the `admin` state and signed configuration generated by 0.1.0 for v1, 0.2.0 for v2 and 0.3.0 for v3. Each retained its original mode. |

The kernel WireGuard interface was unavailable in this environment, so the interoperability test used wireguard-go as an independent implementation. The test created TUN interfaces in real network namespaces and generated disposable keys. The Python test launcher and the manual `run-lab.py` launcher are separate implementations. Live traffic through `run-lab.py` remained untested.

## Results for chapters 22–25

| Test | Coverage |
|---|---|
| [NAT and relay](../tests/nat.py) | Linux SNAT translated the UDP source IP addresses and ports of three nodes. The relay ran in a separate network namespace. The test compared data in both directions on the same TCP connection between `laptop` and `server` as traffic went direct, through the relay and direct again. Outer packet counters confirmed each path. While relaying, the server still denied TCP 22 from `laptop` and accepted connections from `admin`. |
| Relay only | All three nodes sent zero TCP or UDP packets outside the relay. The same TCP connection carried round trips after rekeying in all six directions. Both tests confirmed removal of the TUN interfaces and restoration of the original IPv4 routes on exit. |
| Signatures and tickets | Rejected a modified relay IP, another node's ticket, a missing ticket and an unsigned relay address. Checked the relay MTU limit and outer packet overhead. |
| [Management console](../tests/console.py) | Tested signed configuration display, ACL editing, diffs, JSON download and a 360-pixel viewport with the actual server and Chromium. Rejected unauthenticated requests, mismatched Host and Origin values, drafts changed since review, and invalid snapshots. Node state files stayed unchanged. |
| Windows | Cross-compiled release and test executables for `x86_64-pc-windows-gnu` with MinGW. Checked the PE32+ format and imports. No DLLs were bundled. |
| macOS | Cross-compiled release and test executables for `aarch64-apple-darwin` and `x86_64-apple-darwin` with Zig. Checked the Mach-O CPU type and minimum OS version of 13.0. The build warned that it could not detect the Xcode SDK. |

The Windows and macOS test executables were built only. Startup on physical machines, key file protection, Wintun and utun connections, restoration on shutdown and connectivity across operating systems remained untested. The [desktop connection guide](desktop.md) lists checks for both platforms. Other gaps included real home routers and cellular connections, symmetric NAT, long-running operation, denial-of-service resilience, relay performance and an independent audit.

The records below include node-count boundary tests from earlier releases.

## Results for chapters 19–21

| Test | Result |
|---|---|
| Permission changes | `tests/approval_demo.py` detected a new grant for TCP 22 from `laptop` to `server` caused by a group change. Verified rejection, separate approval at each end and subsequent revocation. |
| Expanded access during live traffic | `tests/netns.py --guard` distributed a new signed grant. The two affected nodes stopped while `admin` moved to the new generation. The nodes rejected the old generation and approval values from another node. TCP 22 round trips succeeded after both ends approved and restarted. |
| Mutual authentication | In-memory TLS 1.3 produced a fresh shared key for each exchange, with matching keys at both ends. Rejected classical P-384-only connections, signatures for a different configuration, Ed25519 keys, ML-DSA-87 keys and mismatches in peer ID, IP address or direction. |
| Automatic rekeying | `tests/netns.py --auto --outage` used a 5-second interval. Both ends of all three pairs applied the new keys. An established TCP connection carried data in both directions on the same socket after rekeying. |
| Partial path failure | Blocking only the outer TCP connection of one pair stopped rekeying. The pair's TCP traffic failed after the 15-second key lifetime elapsed. TCP 443 on another pair continued. The affected pair recovered automatically when the block was lifted. |
| Expiry and restoration | A new configuration blocked an existing TCP 22 connection. The generation 3 lease expired after 15 seconds, stopping all three nodes. The test confirmed removal of the test TUN interfaces and restoration of the original IPv4 routes. |
| Node-count boundaries | With all application traffic denied, every node in 2-node and 64-node networks accepted the signed configuration. Snapshot sizes were 35,518 and 373,158 bytes respectively. The owner rejected a 65-node network before signing. |

Live traffic tests used three isolated Linux nodes on a single host. The 64-node limit was tested offline for enrollment and configuration acceptance. Concurrent connections across 64 nodes, packet loss on real links, long-running operation, NAT traversal on real networks and an independent audit remained outstanding. There is no guarantee of forward secrecy against quantum attacks if long-term keys leak. See also the [v3 operations guide](auto.md).

## Results for chapters 16–18 (v2)

| Test | Result |
|---|---|
| Enforcing the selected mode | Required all four signatures across the configuration and lease. Rejected removed signatures, a change to v1 and a mismatch with the trusted owner key. |
| Key sharing | Rejected an unverified fingerprint, a substituted virtual IP address and a missing sender secret or one with a single corrupted bit. Peers with mismatched PSKs could not communicate. |
| Key rotation | Generation 2 changed the ACL while keeping the same keys. In generation 3, all three nodes applied the previously generated epoch 2 keys and completed UDP round trips. Rejected replacements within the same epoch and attempts to accept old configurations again. |
| Offline node counts | Signing, renewal and acceptance by every node succeeded for 2 nodes (1 pair) and 24 nodes (276 pairs). The first attempt to create an offer for 25 nodes failed. |

The v0.2.0 node-count tests used three-character node IDs, one group per node and a default-deny policy with no rules. Snapshots measured 25,600 bytes for 2 nodes and 737,484 bytes for 24 nodes. Actual size depends on the configuration and remains subject to the 1 MiB limit. Tests did not cover live traffic with more than three nodes or interoperability with other v2 implementations. The custom distribution procedure had no security audit, and forward secrecy against quantum attacks remained unverified. See [setup and limitations](post-quantum.md) for details.

## Test coverage for [design document](nagiori-design.md) chapter 13

| ID | Verified | Remaining checks |
|---|---|---|
| T01 | Dry runs left routes unchanged. TUN interfaces disappeared and all IPv4 routes were restored on exit. | Compare DNS and firewall snapshots and repeat the tests. |
| T02 | Shared address space was usable. Overlaps prevented configuration changes. | Keep an SSH session open on a real LAN. |
| T03 | Checked four traffic paths and blocked an existing TCP connection. Unit tests covered an empty ACL. | Switch to deny-all during live traffic. |
| T04 | Checked peer-to-virtual-IP mappings. Rejected unexpected sources, malformed packets, fragments and replays. | Run continuous fuzz testing. |
| T05 | Checked signatures, configuration, expiry, network ID and generation. Older generations were rejected even after restart. | Verify the latest generation externally after restoring an entire VM. |
| T06 | A new generation blocked an existing TCP connection. All engines stopped when leases expired after 8 seconds in v1 and v2 and 15 seconds in v3. | Check handling of HTTP 403 from the distribution API and simulate delivery disruption. |
| T07 | Tested clock rollback, expiry boundaries and state reloads. | Force termination at every persistence step and test actual system suspend. |
| T08 | At MTU 1,380, UDP payloads of 1, 1,351 and 1,352 bytes completed round trips. The OS rejected 1,353 bytes. | Test nested encapsulation and sustained TCP transfers. |
| T09 | Rejected unsigned changes, a different owner, mismatched keys and overly permissive key file modes. | Test invitation reuse and API permissions by role. |
| T10 | Checked limits on configurations, nodes, rules and flows. | Test memory limits under real load and limits on concurrent enrollment. |

## Follow-up work identified during the 0.4.0 tests

1. Have the Linux helper independently verify signatures and permissions. Test file descriptor handoff across privilege boundaries and restoration after abnormal termination.
2. Separate distribution from signing and test enrollment approval, mTLS, short-lived invitations and revocation delivery. The [sync service](sync.md) now distributes signed snapshots over mTLS after manual enrollment.
3. Test NAT traversal across multiple physical links, recovery from relay outages, desktop connections and route restoration on physical machines, and comparative performance. Production use is outside the intended scope until an independent audit takes place.
