# nagiori

**English** · [日本語](README.ja.md)

nagiori is a self-hosted mesh VPN built on WireGuard. With the v3 profile, nodes automatically rotate shared keys using hybrid post-quantum key exchange. In relay mode, nodes behind NAT try a direct path and fall back to your own relay for encrypted traffic.

**For isolated testing only.** The key exchange and additional authentication used in v3 have not been independently audited. Keep production networks and sensitive data out of the test environment.

[Downloads](https://github.com/penguin425/nagiori/releases) · [Verify a release](docs/release.md) · [Security reports](SECURITY.md) · [Design](docs/nagiori-design.md) · [PDF](docs/nagiori-design.pdf) · [Test results](docs/verification.md)

**Upgrading sync from v0.4.1?** That release uses the earlier Worker and D1 schema. Deploying the updated sync service from `main` requires a [migration](docs/sync.md#upgrade-and-recovery). Pin the owner keys, set the minimum generation, apply the schema and republish a verified snapshot before reconnecting nodes.

## How nagiori compares

In v3, **each affected node must approve new access** even when the administrator has signed the change. If adding a laptop to a group would grant SSH access to a server, both the laptop and the server can review that specific permission. Revocations take effect without another approval.

| Feature | [nagiori 0.4.1 with v3](docs/auto.md) | [Tailscale](https://github.com/tailscale/tailscale) | [NetBird](https://github.com/netbirdio/netbird#key-features) |
|---|---|---|---|
| Configuration | Manual enrollment, then [signed sync](docs/sync.md) or file delivery | Managed coordination service | Hosted or self-hosted management server |
| Access control | First matching allow or deny rule. Nodes approve new access locally | [Grants and ACLs](https://tailscale.com/docs/features/access-control/grants/grants-explained) combine matching permissions | Policies between groups |
| Relay fallback | [Self-hosted relay](docs/relay.md) requires TCP and UDP | [Peer relay or DERP](https://tailscale.com/docs/reference/connection-types) | [Relay service](https://github.com/netbirdio/netbird#a-bit-on-netbird-internals) |
| Post-quantum key exchange | P-384 + ML-KEM-1024 required | X25519 + ML-KEM-768 automatically [when both peers run v1.106 or later](https://tailscale.com/docs/concepts/post-quantum-cryptography) | [Experimental](https://github.com/netbirdio/netbird/blob/e13290061ce1989f1ef418c4ea95a09c6f8d89b0/client/cmd/pqkem.go#L16-L23) X25519 + ML-KEM-1024 |
| Peer lacks post-quantum support | Refuses the connection | Uses standard WireGuard | Falls back to classical exchange unless strict mode is enabled |
| Platforms | Traffic tested on Linux. [Windows x64 and macOS 13+](docs/desktop.md) builds available, pending on-device tests | Linux, Windows, macOS, iOS, Android | Linux, Windows, macOS, iOS, Android |

This comparison reflects public documentation and source code as of December 16, 2026. The nagiori column assumes **v3 with `--pq auto`**. Omitting `--pq` selects v1, which lacks post-quantum key exchange and local approval for new access.

[TailRemote](https://github.com/LewisOrton/tailremote) provides browser-based remote desktop access over an existing LAN or VPN.

## What still needs a relay?

In v0.4.1, manually enrolled v3 nodes can [fetch signed updates and connection requests](docs/sync.md) over outbound HTTPS. A request only notifies the recipient. In [relay mode](docs/relay.md), peers behind NAT can send encrypted data directly over UDP, but they still use the TCP relay for initial key exchange and every key rotation.

Design Rev. 0.5 lists the remaining work on [management and configuration (G01–G06)](docs/nagiori-design.md#gap-list) and [connectivity (G07–G12)](docs/nagiori-design.md#connection-gaps). Chapters 28–32 describe the proposed design. The [acceptance tests (T11–T20)](docs/nagiori-design.md#acceptance-tests) include establishing a direct path and rotating keys without a relay.

## Get started on Linux

Download and unpack a [release](https://github.com/penguin425/nagiori/releases) or build from source. Run the examples from the `nagiori` directory.

A source build requires stable Rust, Cargo, a C toolchain, pkg-config, and OpenSSL 3.5 or later with development headers (`libssl-dev` on Debian). The following build links to the system's `libssl.so.3` and `libcrypto.so.3`. To bundle OpenSSL as the release builds do, install Perl and make, then add `--features vendored-openssl` to the build command.

```sh
git clone https://github.com/penguin425/nagiori.git
cd nagiori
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

In v3, `auto` means automatic key rotation. Nodes refuse to downgrade for an incompatible peer. To change profiles, enroll again in a new state directory. Distribute signed files manually for v1, v2, and the first v3 configuration.

### Receive configuration updates and connection requests behind NAT

After enrollment, v3 nodes can make outbound mutual TLS connections to a control service on Cloudflare Workers and D1. The default polling mode needs no Durable Objects. Optional WebSocket notifications prompt immediate checks. Polling continues if the socket disconnects.

Both endpoints check access policies. The receiving node verifies the signed request before displaying it. Receiving a request never opens a port or grants access. Follow the [sync guide](docs/sync.md) to run `sync` on its own or apply updates to a running VPN with `up --sync-config`.

### Connect peers

| Goal | How it works |
|---|---|
| Connect nodes behind NAT | [Set up a relay](docs/relay.md) for 2–16 v3 nodes over IPv4. Use an MTU of 1280 or less and allow outbound TCP and UDP. |
| Keep traffic flowing after a direct path fails | Relay mode checks the direct path every two seconds and falls back six seconds after the last response. Use `--relay-only` to disable direct probes. |
| Test a desktop build | [Windows uses Wintun and macOS uses utun](docs/desktop.md). Install the signed Wintun DLL separately on Windows. |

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

Open work includes automatic enrollment, multi-tenant management, path setup triggered by a connection request, standard STUN/TURN interoperability, HTTPS relaying when UDP is unavailable, DNS integration, IPv6, path MTU discovery, and signing or publishing from the console. Independent security review and performance benchmarks are still pending.

## Contributing and license

Read the [contribution guide](CONTRIBUTING.md) before opening a pull request. Report suspected vulnerabilities [privately](SECURITY.md).

[MIT License](LICENSE) © 2026 nagiori. Dependencies retain their own licenses.
