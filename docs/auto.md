# Automatic key exchange with v3

**English** · [日本語](auto.ja.md)

In the v0.4.1 experimental release, `--pq auto` lets each pair of nodes derive and periodically rotate a WireGuard preshared key (PSK). Administrators enroll the nodes, distribute the initial configuration and renew leases. After initial acceptance, you can [fetch signed configurations automatically and receive connection requests](sync.md). Each affected node must also approve changes that expand its access.

To add a node to an existing v3 network in a development build, follow [single-use enrollment](enrollment.md). Use a dedicated, CA-verified mTLS leaf certificate and key that are separate from the VPN keys. Leave the certificate out of `clients`. The offline owner verifies the applicant’s fingerprint and signs a new generation and enrollment grant. On the invited node use `join-status --snapshot` followed by `review` and `approve` for the initial configuration. The manual procedure below remains available for initial setup.

**Test in an isolated environment without sensitive data.** The procedure that binds the key exchange to WireGuard is experimental and has had no external audit. See the [verification record](verification.md) for test results and limitations.

The examples use Linux nodes with fixed endpoints. See [relay setup](relay.md) for relaying and NAT traversal, the [management console](console.md) for editing rules locally, and [desktop connections](desktop.md) for Windows and macOS.

Development builds also support [direct key exchange behind IPv4 NAT](direct.md) for one approved pair. That mode needs a signed `direct-only` policy and a temporary observer. Its key exchange uses UDP. The fixed-endpoint TCP instructions below apply to the default mode.

## 1. Check the configuration on one machine

Run these commands as an unprivileged user from the `nagiori` directory in the release archive. The examples use `jq` to read JSON. GitHub release binaries include OpenSSL. If you build from source, follow the [README](../README.md) and substitute `target/release/nagiori` for `bin/nagiori`. The default Linux source build uses the system's OpenSSL 3.5 or later (`libssl.so.3` and `libcrypto.so.3`).

```bash
umask 077
lab="$(mktemp -d)/lab"
bin/nagiori demo --pq auto --dir "$lab"
bin/nagiori status --state "$lab/admin" |
  jq '{pq, generation, rekey_seconds, local_policy_accepted, lease_seconds_left}'
bin/nagiori eval --config "$lab/network.json" --from admin --to server --port 22
bin/nagiori eval --config "$lab/network.json" --from laptop --to server --port 443
bin/nagiori eval --config "$lab/network.json" --from laptop --to server --protocol udp --port 5300
```

Check that each node has accepted generation 1. For `admin`, expect `pq` to be `auto`, `rekey_seconds` to be `120` and `local_policy_accepted` to be `true`. The policy allows all three flows above. The next command checks a denied flow and returns exit code 1.

```bash
bin/nagiori eval --config "$lab/network.json" --from laptop --to server --port 22
```

`demo` creates disposable keys and signed documents and completes the initial enrollment of all three nodes. `eval` checks how the draft policy would handle a new flow. Neither command starts the VPN. Keep the demo directory private because it contains the private keys for the owner, the renewal authority (`renew` role) and every node.

## 2. Test automatic rotation with three isolated nodes

The traffic tests require Python 3.12 or later, iproute2, util-linux, `/dev/net/tun`, and support for unprivileged user and network namespaces. Run the tests as a regular user. They create their own temporary environment independently of the demo.

```bash
unshare --user --map-current-user --keep-caps --net -- \
  python3 -B tests/netns.py --auto bin/nagiori
```

The test sets a five-second rekey interval. It checks that keys rotate at both ends of all three pairs while an established TCP connection stays open. It then revokes access to TCP port 22 in a new signed generation and tests both existing and new connections. It also checks UDP replies, lease expiry, TUN removal and restoration of the routing table. Test TCP listeners run on ports 22 and 443.

The next test temporarily blocks only the TCP key exchange between `admin` and `server`. It checks that the affected pair stops forwarding, the `laptop`–`server` pair stays connected and the affected pair recovers when the block is lifted.

```bash
unshare --user --map-current-user --keep-caps --net -- \
  python3 -B tests/netns.py --auto --outage bin/nagiori
```

Run the following test to grant additional access. The two affected engines should stop when they receive the new signed grant. After both nodes approve the change and restart, the test checks connectivity to TCP port 22. The script simulates local approval on each node in the disposable environment.

```bash
unshare --user --map-current-user --keep-caps --net -- \
  python3 -B tests/netns.py --guard bin/nagiori
```

In `tests/netns.py`, `--auto` selects v3 and `--pq` selects the [manual v2 procedure](post-quantum.md). With the full source tree, you can also run `cargo test --locked --test auto_cli` without a TUN device to check individual enrollment, signature verification, generation handling and access approvals.

## 3. Enroll each node separately

This example creates a network called `office` independently of the demo. There is no automatic migration of v1 or v2 state. Enroll all roles from scratch. If you run both networks during migration, give them distinct network IDs, state directories and virtual IP ranges. Omitting `--pq auto` during initialization selects v1.

Use a separate workspace for each role, set `umask 077` and give `--state` a path that does not yet exist. Transfer public information and signed documents over an authenticated, encrypted channel. Keep each state directory on the machine that created it.

### Pin the public keys of the owner and renewal authority

Run this command on the owner's offline machine.

```bash
bin/nagiori init --role owner --state owner --network office --pq auto > owner-public.json
```

Send `owner-public.json` to the renewal authority and each participating node. Use a separate channel to verify that both public keys match the values on the owner's screen. Then set these variables on each recipient machine.

```bash
owner_ed="$(jq -er .public_key owner-public.json)"
owner_pq="$(jq -er .pq_public_key owner-public.json)"
```

Initialize the renewal authority in an environment isolated from the distribution server. Send the public information it generates back to the owner.

```bash
bin/nagiori init --role renew --state renew --network office --pq auto \
  --owner-key "$owner_ed" --owner-pq-key "$owner_pq" > renew-public.json
```

### Verify the node public keys

Run the following commands on each node, setting `id` to `admin`, `laptop` or `server` as appropriate. Each machine uses `node` as its local state directory. Return only the public information to the owner.

```bash
id=admin
bin/nagiori init --role node --state node --node "$id" --network office --pq auto \
  --owner-key "$owner_ed" --owner-pq-key "$owner_pq" > "$id-public.json"
```

The owner should use a separate channel to verify the identity and public keys of the renewal authority and each node. The same field names hold different keys depending on the role. All keys use lowercase hexadecimal. The lengths below are in bytes before hex encoding.

| Role | `public_key` | `pq_public_key` |
|---|---|---|
| Owner or renewal authority | Ed25519, 32 bytes | ML-DSA-87, 2,592 bytes |
| Participating node | WireGuard, 32 bytes | Ed25519 and ML-DSA-87 authentication keys, 2,624 bytes in total. Copy the entire value into `auth_key`. |

### Configure endpoints and access rules

The owner adds the verified public keys to the [sample configuration](../crates/policy/examples/network.json). This example assumes that `192.0.2.2`, `192.0.2.3` and `192.0.2.5` are already assigned on an isolated network. Substitute the fixed IPv4 addresses used in your lab.

```bash
jq --slurpfile a admin-public.json --slurpfile l laptop-public.json \
   --slurpfile s server-public.json '
  {admin:$a[0], laptop:$l[0], server:$s[0]} as $keys |
  {admin:"192.0.2.2:51101", laptop:"192.0.2.3:51102", server:"192.0.2.5:51103"} as $ep |
  .nodes |= map(.public_key = $keys[.id].public_key |
                .auth_key = $keys[.id].pq_public_key |
                .endpoint = $ep[.id])
' crates/policy/examples/network.json > network.json
bin/nagiori review --state owner --config network.json
```

- Each node's `endpoint` must accept TCP and UDP on the same port number. TCP carries the key exchange and UDP carries WireGuard traffic. The node whose ID comes first in ASCII order initiates the TCP connection. Here, `admin` connects to `laptop` and `server`, and `laptop` connects to `server`. Key exchanges still take place when the application ACL denies all traffic.
- The sample configuration covers TCP ports 22 and 443. The v3 demo also allows UDP port 5300 from `group:users` to `group:servers` at enrollment. To run the same UDP test with a manual configuration, add that rule before signing.
- A v3 network supports 2 to 64 nodes. Each document is limited to 1 MiB. Every node needs a fixed endpoint and an `auth_key`. Omit the v2 `kem_key` field and skip the `offer` and `pin-offer` commands.

### Sign the configuration, issue a lease and accept the first snapshot

As the owner, check each node's ID, virtual IP, endpoint and key fingerprint under `identities` in the `review` output. `changes` shows differences in effective access since the last configuration you signed. The initial review uses a deny-all baseline. Once the details are correct, sign the configuration and send `manifest.json` to the renewal authority.

```bash
renew_ed="$(jq -er .public_key renew-public.json)"
renew_pq="$(jq -er .pq_public_key renew-public.json)"
bin/nagiori sign --state owner --config network.json --generation 1 \
  --renew-key "$renew_ed" --renew-pq-key "$renew_pq" \
  --rekey-seconds 120 --out manifest.json
```

The renewal authority verifies the owner's signatures and issues a lease. Distribute the resulting `snapshot.json` to each node. The snapshot contains the manifest and the lease, each signed with both Ed25519 and ML-DSA-87.

```bash
bin/nagiori renew --state renew --manifest manifest.json --out snapshot.json
```

Review the initial permissions on each node. When `initial` is `true`, no separate approval is required. **The first snapshot a node accepts sets its local access limit.** Review the snapshot before accepting it. If it allows unintended traffic, ask the owner to correct the configuration.

```bash
bin/nagiori review --state node --snapshot snapshot.json
```

```bash
bin/nagiori accept --state node --snapshot snapshot.json
bin/nagiori up --dry-run --state node --snapshot snapshot.json
```

`accept` saves the configuration. `up --dry-run` displays the proposed Linux network changes. To start the VPN, use the [TUN launcher for isolated labs](../crates/net/README.md) with the path to the local `node` directory and the port from this node's `endpoint`. The engine inherits a nonpersistent TUN device on standard input and standard output.

## 4. Approve additional access on the affected nodes

Suppose `laptop` needs access to TCP port 22 on `server`. The owner adds an allow rule before the rule that denies everyone access to TCP port 22, then reruns `bin/nagiori review --state owner --config network.json`. Check that the output matches the intended change.

```json
{"src":"laptop","dst":"server","protocol":"tcp","port_start":22,"port_end":22,"granted":true}
```

If the change is correct, repeat the signing procedure with `--generation 2` and have the renewal authority issue a new lease. On each node, save the new snapshot separately as `next.json`. Stop the engine before reviewing and approving the change locally.

```bash
bin/nagiori review --state node --snapshot next.json > review.json
jq '{node, generation, rekey_seconds, identities, changes, approval_required, digest}' review.json
```

`changes` lists changes to incoming and outgoing permissions for this node. Port ranges include both endpoints. A `granted` value of `true` indicates a new permission and `false` indicates a revocation. In this example, both `laptop` and `server` report `approval_required` as `true`. **Run the next commands only after reviewing the change on that node and deciding to allow it.**

```bash
digest="$(jq -er .digest review.json)"
bin/nagiori approve --state node --snapshot next.json --digest "$digest"
bin/nagiori status --state node | jq '{generation, local_policy_accepted}'
```

Approval applies to increases in effective access. Review endpoints and rekey intervals separately because changes to those values alone do not trigger approval. The digest binds the node's local baseline, the proposed configuration and the signed manifest. The owner's output, another node's digest and the SHA-256 of the entire file cannot substitute for it. Repeat the review if the contents change. Never automate approval in a way that skips review.

- **Unaffected nodes and reductions in access.** If `approval_required` is `false`, run `bin/nagiori accept --state node --snapshot next.json`. Restoring a permission after accepting its revocation requires fresh approval.
- **Attempting acceptance before approval.** A new grant causes `accept` to fail even when the signatures are valid. A running engine stops forwarding if it loads that generation. The node records the highest verified generation, preventing a return to earlier generations. Its approved access limit stays unchanged. Review and approve that same configuration or ask the owner for a newer generation with narrower permissions. Neither `review` nor `up --dry-run` changes the acceptance state.
- **Restarting.** Pass the approved or accepted file to `--snapshot` at startup. Replace it atomically on the same filesystem for subsequent updates. Use a service allowed at both ends to test connectivity. The generation and approval fields in `status` alone cannot confirm that traffic is flowing.

## 5. Understand key rotation and its limits

| Event | What to check |
|---|---|
| Automatic key rotation | The signed `--rekey-seconds` setting ranges from 5 to 3,600 seconds and defaults to 120. Timely rotation preserves existing flows. Each pair can exchange traffic only after completing its first key exchange. |
| Repeated key exchange failures | The node stops forwarding to the affected peer three rekey intervals after the start of the last successful exchange. The default deadline is 360 seconds. Verify the fixed TCP endpoint and check that both ends use the same signed generation. Traffic can resume after a successful retry. |
| New configuration generation | The engine resets all peer keys and flows. Reconnect existing TCP sessions. Recreate the TUN device if addresses or routes also change. |
| Expired lease | All forwarding stops. Before expiry, the renewal authority should run `renew` again on the same configuration and distribute the new lease. A lease lasts up to 24 hours and the configuration itself lasts up to 30 days. Automatic key rotation extends neither lifetime. |

Key exchange uses TLS 1.3 with `SecP384r1MLKEM1024` exclusively. The peers authenticate each other with their enrolled Ed25519 keys. On every connection, each peer also verifies an ML-DSA-87 proof bound to the configuration hash, the node pair and the direction. Authentication and PSK derivation use separate TLS exporter outputs. Session resumption is disabled. Each pair's PSK stays in memory only. Rotation rebuilds the WireGuard session, so some packets may be lost during the switch. Applications must handle UDP retransmission.

The goal is to reduce the impact of a future long-term key leak on past traffic. Forward secrecy against quantum attacks is not guaranteed. Each node stores its long-term private keys and most recently approved access policy locally. Local approval cannot prevent overly broad initial grants, compromise of an administrator account, deletion of local state or rollback of that state. See [revocation and incident response](operations.md) for further operational limits.
