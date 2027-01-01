# nagiori

**English** · [日本語](README.ja.md)

nagiori is a self-hosted mesh VPN built on WireGuard. With the v3 profile, nodes automatically rotate shared keys using hybrid post-quantum key exchange. In relay mode, nodes behind NAT try a direct path and fall back to your own relay for encrypted traffic.

**[v0.5.0-rc.2](https://github.com/penguin425/nagiori/releases/tag/v0.5.0-rc.2)** adds redacted NAT diagnostics, D1 recovery tests and native routing checks. Try the [local demo](#try-the-management-consoles-locally) or read the [changelog](CHANGELOG.md).

The **v0.5.0-rc.3 development branch** tests [live API suspension](docs/edge-check.md), [double NAT and direct rekey](docs/direct.md) and [desktop tunnel cleanup](docs/platform-check.md). Use the development checkout for these tests. The demo commands below use the published rc.2 release.

**For isolated testing only.** The key exchange and additional authentication used in v3 have not been independently audited. Keep production networks and sensitive data out of the test environment.

[Downloads](https://github.com/penguin425/nagiori/releases) · [Verify a release](docs/release.md) · [Security reports](SECURITY.md) · [Design](docs/nagiori-design.md) · [PDF](docs/nagiori-design.pdf) · [Test results](docs/verification.md)

**Upgrading sync from v0.4.1?** Follow the [migration guide](docs/sync.md#upgrade-and-recovery). Apply the RC schema to each D1 database before switching the Worker. Check the owner keys, minimum generation and revocations against independent records, then republish a verified snapshot before reconnecting nodes.

## How nagiori compares

In v3, **each affected node must approve new access** even when the administrator has signed the change. If adding a laptop to a group would grant SSH access to a server, both the laptop and the server can review that specific permission. Revocations take effect without another approval.

| Feature | [nagiori 0.5.0-rc.2 with v3](docs/auto.md) | [Tailscale](https://github.com/tailscale/tailscale) | [NetBird](https://github.com/netbirdio/netbird#key-features) |
|---|---|---|---|
| Configuration | Manual setup, then [single-use invitations](docs/enrollment.md) for new devices. [Signed sync](docs/sync.md) or file delivery | Managed coordination service | Hosted or self-hosted management server |
| Access control | First matching allow or deny rule. Nodes approve new access locally | [Grants and ACLs](https://tailscale.com/docs/features/access-control/grants/grants-explained) combine matching permissions | Policies between groups |
| Relay fallback | [Self-hosted relay](docs/relay.md) uses TCP and UDP. An optional [peer relay](docs/paths.md#peer-relay) forwards encrypted data | [Peer relay or DERP](https://tailscale.com/docs/reference/connection-types) | [Relay service](https://github.com/netbirdio/netbird#a-bit-on-netbird-internals) |
| Post-quantum key exchange | P-384 + ML-KEM-1024 required | X25519 + ML-KEM-768 automatically [when both peers run v1.106 or later](https://tailscale.com/docs/concepts/post-quantum-cryptography) | [Experimental](https://github.com/netbirdio/netbird/blob/e13290061ce1989f1ef418c4ea95a09c6f8d89b0/client/cmd/pqkem.go#L16-L23) X25519 + ML-KEM-1024 |
| Peer lacks post-quantum support | Refuses the connection | Uses standard WireGuard | Falls back to classical exchange unless strict mode is enabled |
| Platforms | Traffic tested on Linux. [Windows x64 and macOS 13+](docs/desktop.md) builds available, pending on-device tests | Linux, Windows, macOS, iOS, Android | Linux, Windows, macOS, iOS, Android |

The Tailscale and NetBird columns reflect their public documentation and source code as of December 16, 2026. The nagiori column assumes **v3 with `--pq auto`**. Omitting `--pq` selects v1, which lacks post-quantum key exchange and local approval for new access.

[TailRemote](https://github.com/LewisOrton/tailremote) provides browser-based remote desktop access over an existing LAN or VPN.

## What still needs a relay?

Enrolled v3 nodes can [fetch signed updates and connection requests](docs/sync.md) over outbound HTTPS. A request only notifies the recipient. In [relay mode](docs/relay.md), peers behind NAT can send encrypted data directly over UDP, but they still use the TCP relay for initial key exchange and every key rotation.

The RC also offers [experimental direct key exchange (G09)](docs/direct.md) for one explicitly selected pair on a signed `direct-only` network. A self-hosted observer helps the peers find each other behind compatible IPv4 NATs. They then exchange and rotate keys directly and carry WireGuard traffic on the same UDP socket. The observer can stop after setup. A changed mapping requires a fresh start.

Design Rev. 0.5 lists the remaining work on [management and configuration (G01–G06)](docs/nagiori-design.md#gap-list) and [connectivity (G07–G12)](docs/nagiori-design.md#connection-gaps). Chapters 28–32 describe the proposed design. The [acceptance tests (T11–T20)](docs/nagiori-design.md#acceptance-tests) include establishing a direct path and rotating keys without a relay.

## Try the management consoles locally

On Linux or macOS, install the [development tools](docs/development.md). The demo needs the full source tree. If you already have the RC checkout, run just `make dev` from its root.

```sh
git clone --branch v0.5.0-rc.2 --depth 1 https://github.com/penguin425/nagiori.git
cd nagiori
make dev
```

When `nagiori dev ready` appears, open the full **Administrator** URL on the same computer. The `demo/lab` network has three devices and a pending application from `tablet`. You can [approve it with the Owner and Publisher consoles](docs/development.md#approve-the-pending-tablet). Keep the URLs private. They contain session credentials.

Miniflare runs the Worker, D1 and WebSocket notifications locally with temporary mTLS certificates. No Cloudflare account or domain is required. The lab exercises management and sync without opening a VPN tunnel. Press Ctrl+C to remove it. Each run starts fresh.

## Get started on Linux

Download and unpack the [Linux RC archive](https://github.com/penguin425/nagiori/releases/tag/v0.5.0-rc.2) or build from the source checkout above. Run the examples from the `nagiori` directory.

A source build requires stable Rust, Cargo, a C toolchain, pkg-config, and OpenSSL 3.5 or later with development headers (`libssl-dev` on Debian). The following build links to the system's `libssl.so.3` and `libcrypto.so.3`. To bundle OpenSSL as the release builds do, install Perl and make, then add `--features vendored-openssl` to the build command.

```sh
cargo build --release --locked
install -Dm755 target/release/nagiori bin/nagiori
bin/nagiori --version
```

The executable was renamed from `mesh` to `nagiori`. Existing state directories, keys, and signed configurations still work. The default interface name remains `mesh0`.

### Try local approval offline

With Python 3 and the compiled CLI, you can run the demo as a regular user without a TUN device, an external account, or network access.

```bash
python3 -B tests/approval_demo.py bin/nagiori
```

The demo creates three nodes, grants access to TCP port 22 through a group change, and shows how both endpoints initially reject the new permission. It then simulates separate approvals and revokes the permission. It removes its temporary keys and configuration on exit.

### Inspect a signed network in the console

Use the [local console](docs/console.md) to check public key fingerprints, edit a draft policy, and see which connections would change. No running relay or TUN device is needed.

```sh
lab="$(mktemp -d)/lab"
bin/nagiori demo --dir "$lab" --pq auto --relay 192.0.2.1:52200
bin/nagiori console --state "$lab/admin" --snapshot "$lab/snapshot.json"
```

Open the URL on the same machine. It contains a credential, so keep it private. Press Ctrl+C to stop the server. Keep the lab directory private and discard it when finished. It contains the private keys for every role.

![Local console showing a three-node test network](docs/console.png)

## Choose a profile at enrollment

| Profile | Keys and signatures | Approval for new access |
|---|---|---|
| [v3 `--pq auto`](docs/auto.md) | Mutual authentication and configuration signatures use Ed25519 and ML-DSA-87. P-384 and ML-KEM-1024 rotate keys for each pair of peers | The first accepted configuration sets the baseline. Later grants require local approval |
| [v2 `--pq required`](docs/post-quantum.md) | Manual ML-KEM-768 provisioning. Ed25519 and ML-DSA-65 sign configurations | None |
| v1 `--pq disabled` (default) | Standard WireGuard and Ed25519 | None |

In v3, `auto` means automatic key rotation. Nodes refuse to downgrade for an incompatible peer. To change profiles, enroll again in a new state directory. Distribute signed files manually for v1 and v2. Bootstrap the first v3 members [manually](docs/auto.md).

The RC supports [single-use invitations (G01)](docs/enrollment.md) for adding a node to an existing v3 network. Provision a dedicated mTLS client certificate and key first. Leave the certificate unregistered. The node generates its VPN keys locally and applies with `join`. The offline owner verifies the application fingerprint and signs the next generation. The new node reviews and approves its initial access before connecting.

In the [local management consoles (G03)](docs/management.md), the offline owner issues invitations, verifies applications and signs additions or removals. In a separate session the publisher can reject requests, publish signed changes and disable a device’s API access. Each affected node still approves new permissions locally.

[Organization management (G04)](docs/organizations.md) lets several networks share a Worker. Each network has its own hostname, D1 database, client certificate issuer and owner keys. Team members can view or operate the service without a signing key. Each network can require certificate-bound MFA tokens from an external identity provider for all management roles, including publishers.

For [rollout and recovery (G05)](docs/sync.md#upgrade-and-recovery), nodes can report which configuration they accepted. Operators can [quarantine one network, verify a D1 export and raise rollback protection after revocation](docs/recovery.md). **Reapply the D1 schema before upgrading any Worker**, including single-network deployments.

[Verify the signed release provenance](docs/release-verification.md) before installation and [check interface and route cleanup](docs/platform-check.md) in an isolated lab. The v0.4.1 archives predate the signing workflow.

### Receive configuration updates and connection requests behind NAT

After enrollment, v3 nodes can make outbound mutual TLS connections to a control service on Cloudflare Workers and D1. The default polling mode needs no Durable Objects. Optional WebSocket notifications prompt immediate checks. Polling continues if the socket disconnects.

Both endpoints check access policies. The receiving node verifies the signed request before displaying it. Receiving a request never opens a port or grants access. Follow the [sync guide](docs/sync.md) to run `sync` on its own or apply updates to a running VPN with `up --sync-config`.

### Connect peers

| Goal | How it works |
|---|---|
| Check direct reachability without a relay | Run [`observer` and `nat-check`](docs/traversal.md) to verify reciprocal UDP connectivity behind compatible IPv4 NATs. This provisional G08 check does not start a VPN. |
| Connect one pair without a relay | Use the experimental [`up --nat-peer`](docs/direct.md) on both nodes with a signed `direct-only` policy. There is no automatic migration or relay fallback. |
| Connect nodes behind NAT with a relay | [Set up a relay](docs/relay.md) for 2–16 v3 nodes over IPv4. Use an MTU of 1280 or less and allow outbound TCP and UDP. |
| Keep traffic flowing after a direct path fails | Relay mode checks the direct path every two seconds and falls back six seconds after the last response. Use `--relay-only` to disable direct probes. |
| Share a node’s uplink | [Peer Relay](docs/paths.md#peer-relay) lets one node designated by the owner opt in to forwarding encrypted traffic under a shared limit. The operator relay remains in use for key exchange and fallback. |
| Test a desktop build | [Windows uses Wintun and macOS uses utun](docs/desktop.md). Install the signed Wintun DLL separately on Windows. |

For [local path diagnostics](docs/paths.md#local-path-diagnostics), use `up --path-stats` to record direct RTT and size counters by path, or `path-mtu --outer-mtu 1400` to check the MTU budget offline. Add `--compare-paths` on both v3 endpoints with a signed relay to measure peer RTT through the relay and compare it with direct RTT. The recommendation is advisory.

Before enabling a [signed path policy](docs/paths.md#signed-path-policy), upgrade the Worker, clients and renewal tools. Older clients reject the new fields. In the auto profile, the owner can sign with `--path-policy adaptive --relay IP:PORT` to let each sender switch to a healthier relay while a direct path still works. On a node, `--compare-paths` keeps direct-first behavior and reports candidates only. Existing configurations keep their current behavior.

On Linux MSP1 networks, add `--discover-mtu` to both nodes to try [experimental path MTU discovery](docs/paths.md#discover-the-path-mtu). Each sender records the sizes acknowledged over direct and relayed paths. Signed `adaptive` mode can favor a path that carries the full configured size.

To try [Adaptive FEC](docs/paths.md#adaptive-fec), add `--adaptive-fec` on both MSP1 nodes. This experiment can recover one missing encrypted packet per group on direct and operator relay paths. It adds traffic during loss and is off by default.

## Test three nodes with real traffic

These Linux x86-64 tests require Python 3.12+, iproute2, util-linux (`unshare` and `setpriv`), `/dev/net/tun`, and support for unprivileged user and network namespaces. Run as a regular user.

```bash
unshare --user --map-current-user --keep-caps --net -- \
  python3 -B tests/netns.py --auto --outage bin/nagiori
```

The test shortens the rekey interval to five seconds and keeps TCP connections open while each pair rotates keys. It blocks the key exchange TCP connection for one pair, verifies that traffic stops when its keys expire, then restores the path and checks automatic recovery. Other pairs keep working.

A separate test checks that a signed grant stops both affected engines until each endpoint approves it. The test simulates those approvals, restarts the engines, and checks TCP port 22.

```bash
unshare --user --map-current-user --keep-caps --net -- \
  python3 -B tests/netns.py --guard bin/nagiori
```

For the standard v3 test, use `--auto` alone. Use `--pq` for v2 or omit both flags for v1. Each run creates private namespaces, a virtual bridge, veth pairs, and temporary TUN devices. All three engines drop privileges. The tests exchange data over real sockets. Ports 22 and 443 run test listeners without SSH or HTTPS authentication.

| Source | Destination | Initially | After a policy change |
|---|---|---|---|
| admin | server TCP 22 | Allowed | Generation 2 blocks existing and new connections |
| laptop | server TCP 22 | Denied | Still denied |
| laptop | server TCP 443 | Allowed | Can reconnect in generation 2 |
| server | laptop TCP 443 | Denied | A new connection in this direction is still denied |
| laptop | server UDP 5300 | Allowed in v3, denied in v1 and v2 | Allowed in all profiles, with replies checked |

The last lease deliberately expires after 15 seconds in v3 or 8 seconds in v1 and v2. A successful test stops the engines, prints `PASS   all TUN interfaces removed, original IPv4 routes restored`, and exits with status 0.

## Evaluate a policy without changing the host

These commands work without a TUN device. They create a new disposable lab, display the local state, and check three connections against a draft.

```bash
lab="$(mktemp -d)/lab"
bin/nagiori demo --pq auto --dir "$lab"
bin/nagiori status --state "$lab/admin"
bin/nagiori eval --config "$lab/network.json" --from admin --to server --port 22
bin/nagiori eval --config "$lab/network.json" --from laptop --to server --port 443
bin/nagiori eval --config "$lab/network.json" --from laptop --to server --port 22
```

The last command intentionally returns exit code 1 for denied access. `eval` only evaluates the draft. Use `accept` to verify and store a signed snapshot. Unlike the offline approval demo, `nagiori demo` leaves its temporary directory in place. Protect and discard the keys when finished.

On Linux the following command inspects routes and interfaces and prints a proposed plan in JSON. It stops if Netlink is inaccessible or if it detects conflicting routes, unsupported policy routing, a VRF, or a known MTU problem.

```bash
bin/nagiori up --dry-run --state "$lab/admin" --snapshot "$lab/snapshot.json"
```

## Build and run the test suite

The reference environment used Rust 1.100.1 on Debian 13 x86-64. Cargo needs network access the first time it downloads dependencies. The NAT tests also require [iptables and kernel SNAT support](docs/relay.md).

```bash
cargo build --release --locked
cargo test --workspace --locked
cargo test --locked --bin nagiori -- --ignored
python3 -B tests/console.py target/release/nagiori
unshare --user --map-current-user --keep-caps --net -- \
  python3 -B tests/nat.py target/release/nagiori
unshare --user --map-current-user --keep-caps --net -- \
  python3 -B tests/nat.py target/release/nagiori --relay-only
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
python3 -B tests/approval_demo.py target/release/nagiori
unshare --user --map-current-user --keep-caps --net -- \
  python3 -B tests/netns.py --guard target/release/nagiori
unshare --user --map-current-user --keep-caps --net -- \
  python3 -B tests/netns.py --auto --outage target/release/nagiori
unshare --user --map-current-user --keep-caps --net -- \
  python3 -B tests/netns.py --pq target/release/nagiori
unshare --user --map-current-user --keep-caps --net -- \
  python3 -B tests/netns.py target/release/nagiori
```

The [sync tests](docs/sync.md) cover the Worker, mutual TLS, notification delivery, and live policy updates.

There is also an optional v1 interoperability test with `wireguard-go`. Run it on a disposable test machine. It creates a private mount namespace and a temporary `/run` for control sockets. Only the `wireguard-go` process retains `NET_ADMIN` inside the test namespace to set the MTU.

```bash
unshare --user --map-current-user --keep-caps --net -- \
  python3 -B tests/interop.py "$(command -v wireguard-go)" target/release/nagiori
```

## Provision v1 keys manually

This procedure is for v1. For newer profiles, follow the [v3 enrollment and approval guide](docs/auto.md) or the [v2 provisioning guide](docs/post-quantum.md).

Distribute v1 signed documents manually. Transfer and verify public keys out of band wherever examples reuse a variable on another machine. Each state directory needs a trusted local parent and must be absent before initialization. The public keys printed at initialization are 32 bytes encoded in hexadecimal.

1. Initialize the owner on an offline machine.

   ```bash
   owner_pub=$(bin/nagiori init --state owner --role owner --network office)
   ```

2. Pin the owner key on a separate renewal authority and on each node. Choose a unique node ID such as `admin`, `laptop`, or `server`.

   ```bash
   renew_pub=$(bin/nagiori init --state renew --role renew --network office --owner-key "$owner_pub")
   bin/nagiori init --state admin --role node --network office --owner-key "$owner_pub" --node admin
   ```

3. On the owner machine, copy the [example](crates/policy/examples/network.json) to `network.json`. Replace every `public_key` with the corresponding verified key. The signer rejects the sample keys. Review the outer endpoints, virtual IPs, groups, and ACLs against the [operating constraints](docs/operations.md).

   ```bash
   bin/nagiori sign --state owner --config network.json --generation 1 \
     --renew-key "$renew_pub" --out manifest.json
   ```

4. The renewal authority checks the network ID, owner signature, and highest accepted generation. It issues a lease and distributes the snapshot. It refuses to issue a lease for an older generation.

   ```bash
   bin/nagiori renew --state renew --manifest manifest.json --out snapshot.json
   ```

5. Each node verifies and records the snapshot. Even a signed generation that removes the local node advances its checkpoint, preventing a return to older permissions.

   ```bash
   bin/nagiori accept --state admin --snapshot snapshot.json
   bin/nagiori up --dry-run --state admin --snapshot snapshot.json
   ```

On Linux, `nagiori up` runs in the foreground with a TUN device on standard input and output. See the [isolated TUN launcher](crates/net/README.md). Stop it with SIGTERM or Ctrl+C. This release has no background service to configure the host automatically.

## Implementation and limits

- The [design](docs/nagiori-design.md) covers [pairwise keys](src/pq.rs) and [ML-DSA signatures](crates/trust/src/pq.rs) in chapters 16–18.
- Chapters 19–21 cover [mutual TLS](src/auto/tls.rs), [key rotation](src/auto/rotate.rs), [access changes](crates/policy/src/impact.rs), and [local approval](src/review.rs).
- Chapters 22–25 cover the [relay](src/relay.rs), [path selection](src/relay/path.rs), [console](src/console.rs), and [desktop client](src/desktop.rs).
- [nagiori-trust](crates/trust/src/lib.rs) and the [local store](src/store.rs) handle signatures and keys. [nagiori-wire](crates/wire/src/lib.rs) and the [event loop](src/runtime.rs) handle traffic.
- [nagiori-policy](crates/policy/src/lib.rs) evaluates new flows. [nagiori-packet](crates/packet/src/lib.rs) tracks both directions. [nagiori-net](crates/net/src/lib.rs) checks the host network.

The [test report](docs/verification.md) and [operations guide](docs/operations.md) describe coverage, trust assumptions, expiration, and revocation.

Open work includes automatic issuance of client certificates, production validation of tenant isolation, path setup triggered by a connection request, standard STUN/TURN interoperability, HTTPS relaying when UDP is unavailable, DNS integration, IPv6 and cross-platform path MTU discovery. Independent security review and performance benchmarks are still pending.

## Contributing and license

Read the [contribution guide](CONTRIBUTING.md) before opening a pull request. Report suspected vulnerabilities [privately](SECURITY.md).

[MIT License](LICENSE) © 2026 nagiori. Dependencies retain their own licenses.
