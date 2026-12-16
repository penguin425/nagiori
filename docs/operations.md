# Signatures, revocation and recovery

**English** · [日本語](operations.ja.md)

A **manifest** is the network configuration signed by the owner. A **lease** is a short-lived authorization from the renewal authority to use that manifest. A **snapshot** contains both documents. Each node verifies its snapshot locally before forwarding traffic.

## Trust and key storage

At enrollment, pin the network ID and the owner's Ed25519 public key. The owner designates the renewal authority's Ed25519 public key in the signed manifest. Generate a separate X25519 key pair for each node's WireGuard traffic.

| Enrollment option | Trust requirements |
|---|---|
| `--pq auto` (v3) | Pin the v3 profile. The owner signs the manifest with Ed25519 and ML-DSA-87. The renewal authority signs each lease with both algorithms. A node's initial permissions set its access limit. See the [v3 guide](auto.md) for key management and approval of expanded access. |
| `--pq required` (v2) | Pin v2 and the owner's ML-DSA-65 public key. Include the renewal authority's ML-DSA-65 public key in the manifest. Each node needs an ML-KEM-768 key pair. See the [v2 guide](post-quantum.md) for initialization and key rotation. |

The maximum size for an incoming document is 1 MiB. Signatures cover fixed-order JSON arrays that include the document type, version and network ID. A lease includes the SHA-256 digest of the exact bytes the owner signed for the manifest. This format is incompatible with CBOR, COSE and YAML.

**Signed documents are readable by anyone who obtains a copy.** The signatures detect tampering. The documents disclose every node's public keys, addresses, groups and rules. Use an authenticated, confidential channel and share documents only with authorized recipients.

Restrict each state directory to the account that owns it. Protect the entire directory, including the following files.

| File | Contents |
|---|---|
| `secret` | A 32-byte private key |
| `state.json` | Trust anchors, accepted documents and the highest generation seen |
| `pq-secret` | Additional private key material for v2 or v3 |
| `pair-*` | Per-pair secrets on the sending side in v2 |

Key files are stored in plaintext. The security model assumes you trust parent directories, the filesystem, the OS clock and the account running nagiori. A local administrator can alter state, and restoring an entire virtual machine can roll it back.

Keep private keys out of command-line arguments, diagnostics and example files. On Linux, nagiori disables core dumps and prevents the process from acquiring additional privileges at startup. It provides no hardware key isolation or guarantee of complete memory erasure.

## Network and policy limits

- **Addresses and identities.** Each network uses one IPv4 range. Assign a unique `/32` virtual address to each node. A network supports 1–256 nodes in v1, 2–24 in v2 and 2–64 in v3. Each node may belong to up to 64 groups. The policy can contain up to 1,024 rules. Node IDs, group names and rule IDs must start with an ASCII letter or digit and contain at most 63 characters. The remaining characters may be ASCII letters, digits, periods, underscores or hyphens.
- **Endpoints.** Each `endpoint` specifies an outer IPv4 address and UDP port. Fixed peers must match both the expected source address and port. In v3 without a relay, every node needs a fixed outer IP and a TCP listener on the same port number as UDP. If the source IP changes in transit, use [relay mode](relay.md). In v1 and v2, at most one node may omit its endpoint. That node initiates contact with a fixed peer, which learns the return address from authenticated data. Coverage across common NAT configurations remains unverified.
- **Access rules.** The first matching rule wins. Unmatched traffic is denied, so an empty list denies all traffic. Use `*` or `group:NAME` for `src` and `dst`. Specify a destination `port` from 1 through 65,535 for `tcp` and `udp`. Omit `port` for `any`, which covers only the supported TCP and UDP traffic. Remove references to a group when you remove its last member.
- **Relays.** Relay mode supports 2–16 v3 nodes and an MTU of 576–1,280 bytes. The signed configuration pins the relay address. Deliver each node's ticket through a separate channel. The relay header and authentication tag add 93 bytes even on a direct path in this mode.
- **Packet size.** The standard virtual MTU range is 576–9,000 bytes. Checks against known outer path limits account for rounding up to a multiple of 16 bytes and 60 bytes of headers. The end-to-end path MTU can still be lower. nagiori rejects IPv4 fragments, IP options, ICMP, TCP Fast Open and UDP packets without checksums.
- **Flow tracking.** Each peer can have up to 512 tracked flows. The ACL evaluates the initiating SYN of a new TCP connection. Only replies that match a tracked flow pass. Idle UDP flows and unestablished TCP connections expire after 30 seconds, established TCP connections after 7,440 seconds and closing TCP connections after 120 seconds. The host TCP stack must also validate sequence numbers and receive windows.

## Update the configuration

For v3, review the change in effective permissions before signing. On the owner machine, run `nagiori review --state owner --config network.json`. To review a received snapshot on a node, run `nagiori review --state node --snapshot snapshot.json`.

**A new grant stops all forwarding on the affected node until approval.** Adding a peer or changing group membership can grant access even if no rule text changes. Schedule distribution for a maintenance window and use the digest printed by the affected node to approve the change. Keep the node's state directory writable only by its owner. A distributor that handles signed files needs no access to this directory.

The comparison allows up to 8,388,608 rule checks and 16,384 ranges in the result. If either limit is exceeded, nagiori stops the update without applying a partial comparison. Simplify the policy and issue a new generation.

1. **Edit and sign.** Start from the latest known good configuration. Check ports and groups, then increase the generation number before signing. Each virtual IP stays bound to its original node ID and WireGuard public key. Allocate a new IP when rotating a long-term WireGuard key.
2. **Renew the lease.** The renewal authority retrieves the latest signed manifest and runs `nagiori renew` again. A manifest can last up to 30 days and a lease up to 24 hours. Shorten either lifetime with `--ttl` in seconds. A lease can never outlive its manifest. Avoid issuing different leases for the same generation within the same second.
3. **Distribute the snapshot.** Deliver `snapshot.json` securely to the configured path on each node. Write a temporary file on the destination filesystem and replace the snapshot atomically. The engine rereads the local file about every half second. Arrange regular renewals, file delivery and clock synchronization separately.
4. **Check the running VPN.** A renewed lease for the same generation preserves existing flows. A new generation replaces all flows and tunnels. Even TCP connections that remain permitted must reconnect. The engine stops if the new configuration removes the local node or if changes to the virtual IP, peer routes, outer peer IPs, relay, local endpoint or MTU make the current TUN setup unusable. Check the interface, routes and listening addresses before restarting.
5. **Verify the result.** `nagiori status` shows the last saved state. Check the engine's standard error and test permitted application traffic to confirm a live connection. If state was saved but output failed, recover the document with `nagiori export --state owner --out manifest.json` or `nagiori export --state renew --out snapshot.json`.

After a v3 node accepts its first snapshot locally, [mTLS configuration sync](sync.md) can replace the file delivery in step 3. The renewal authority runs `nagiori publish` after every renewal. Each node uses `nagiori up --sync-config` to fetch updates. In this mode nagiori ignores edits to the local snapshot. Disable the node's control API client certificates if you lose it.

## Revoke a lost node

1. Put deny rules for the lost node at the top of the ACL in both directions. Sign and distribute the change. If you use sync, disable and revoke every control API certificate for that node.
2. Remove the node from the configuration, sign a new generation and distribute it. In v2, rotate keys for every remaining pair. In v3, reestablish connections with the new signed configuration. Stop the network if only one node remains in v2 or v3.
3. Check that all peers received the update. A peer that cannot fetch it may continue to allow access until the old lease expires, potentially for up to 24 hours. In an emergency, also disable accounts on destination hosts and terminate existing sessions.

## Recover from failures

- **Expired or rejected updates.** Read errors, malformed documents and older generations never extend a valid lease. The process exits when its lease expires or it cannot apply a valid newer generation. Obtain a fresh lease before restarting.
- **Clock changes.** Linux checks both wall time and `CLOCK_BOOTTIME`, which includes time spent suspended. Windows and macOS check the wall-clock deadline and accumulate the greater of monotonic and wall-clock elapsed time for each interval. A large forward clock adjustment can stop the engine early.
- **State recovery.** nagiori stores the highest generation and the accepted document in one file. It flushes a temporary file, replaces the saved file and syncs the directory where supported. Deleting state or restoring an old backup loses rollback protection for the missing history. Verify the latest generation with the owner through an independent channel before resuming.
- **Traffic outside the VPN.** The VPN ACL applies only to tunneled traffic. Use the host firewall or network namespaces to restrict services reachable through a physical interface. There is no kill switch to prevent fallback to ordinary routes if the TUN interface disappears. Use a dedicated isolated environment for sensitive traffic.
