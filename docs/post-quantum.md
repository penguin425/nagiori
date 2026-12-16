# Setting up manual key exchange in v2

**English** · [日本語](post-quantum.ja.md)

The v2 enrollment procedure differs from [automatic key exchange in v3](auto.md), introduced in v0.3.0.

In the experimental Linux release 0.2.0, you select `--pq required` for the entire network at enrollment. Each pair of nodes uses a 32-byte pre-shared key (PSK) derived from ML-KEM-768 alongside WireGuard's X25519. Both the configuration and the lease require Ed25519 and ML-DSA-65 signatures. If signature or key verification fails, the software never falls back to compatibility mode automatically.

This mode supports 2–24 nodes. Each distributed document can be at most 1 MiB. The ciphertext distribution procedure is specific to this experimental release and has undergone neither an independent audit nor FIPS certification. Use an isolated environment without sensitive data.

## Try it on one machine

Run these commands from the extracted `nagiori` directory. The demo creates three disposable nodes, an owner and a renewal authority. It generates keys, signs the configuration and verifies it without starting network traffic.

```bash
lab="$(mktemp -d)/lab"
bin/nagiori demo --pq required --dir "$lab"
bin/nagiori status --state "$lab/admin"
bin/nagiori eval --config "$lab/network.json" --from admin --to server --port 22
```

Check that all three nodes report `accepted` and that `admin` reports `pq` as `required` and `generation` as 1. The demo stores private keys for every role together and pins fingerprints automatically. **Never distribute this directory.**

To test live traffic, run the following command in an environment that meets the [README prerequisites](../README.md). This test creates its own temporary environment. You can run it without creating the demo first.

```bash
unshare --user --map-current-user --keep-caps --net -- \
  python3 -B tests/netns.py --pq bin/nagiori
```

## Prepare keys on separate machines

The rest of this guide sets up a new network independent of the demo. Run each command on the machine assigned to that role. For `--state`, use a new directory managed exclusively by that machine. Protect the parent directory as well. Transfer files over a confidential, authenticated channel.

### 1. Pin the owner's keys

On the offline owner machine, run the following command.

```bash
bin/nagiori init --network office --state owner --role owner --pq required
```

The JSON output contains the public keys `public_key` and `pq_public_key` in lowercase hexadecimal. The renewal authority and every node must verify both values with the owner over an independent channel and store them locally in the shell variables `owner_ed` and `owner_pq`. Use the values without the surrounding JSON quotes for every variable below. Keep private keys on the machines that generated them.

On the renewal authority's machine, run the following command. The owner verifies both public keys from the output in the same way and sets `renew_ed` and `renew_pq` on the owner machine.

```bash
bin/nagiori init --network office --state renew --role renew --pq required \
  --owner-key "$owner_ed" --owner-pq-key "$owner_pq"
```

Run the following commands on each node, setting `id` to `admin`, `laptop` or `server` as appropriate.

```bash
id=admin
bin/nagiori init --network office --role node --state "$id" --node "$id" \
  --pq required --owner-key "$owner_ed" --owner-pq-key "$owner_pq"
```

### 2. Add public keys and prepare ciphertexts

The owner copies the [example configuration](../crates/policy/examples/network.json) to `network.json` and verifies both public keys for each node ID over an independent channel. Copy each node's `public_key` output into the field of the same name. Put its `pq_public_key` value into a new **`kem_key`** field. Review the outer UDP destinations, virtual IP addresses, groups and ACL, then send the same unsigned configuration to each node.

For each pair, the node whose ID comes first in ASCII order generates the ciphertext. In this example, `admin` and `laptop` each run the command below. The `server` node only receives ciphertexts. The ACL determines which side may initiate traffic.

```bash
bin/nagiori offer --state "$id" --config network.json --epoch 1 --out "$id.json"
```

On the owner machine, create a directory with `mkdir -m 700 offers` and place the output files at `offers/admin.json` and `offers/laptop.json`.

**Anyone with the public keys can generate ciphertexts.** The owner must verify the 64-character hexadecimal fingerprint displayed by each sender over a trusted channel independent of the file transfer. The fingerprint is the SHA-256 digest of the program's formatted JSON. Hashing the entire file including the trailing newline gives a different value. Set `admin_digest` and `laptop_digest` to the verified fingerprints and pin them on the owner machine.

```bash
bin/nagiori pin-offer --state owner --node admin --epoch 1 --digest "$admin_digest"
bin/nagiori pin-offer --state owner --node laptop --epoch 1 --digest "$laptop_digest"
```

### 3. Sign and distribute the configuration

The owner signs the configuration and sends `manifest.json` to the renewal authority.

```bash
bin/nagiori sign --state owner --config network.json --generation 1 \
  --renew-key "$renew_ed" --renew-pq-key "$renew_pq" \
  --offers offers --out manifest.json
```

The renewal authority verifies the owner's signatures, issues a lease and sends `snapshot.json` to each node.

```bash
bin/nagiori renew --state renew --manifest manifest.json --out snapshot.json
```

Each node accepts the snapshot and checks the plan before changing any Linux routes. See the [TUN launcher guide](../crates/net/README.md) to start live traffic.

```bash
bin/nagiori accept --state "$id" --snapshot snapshot.json
bin/nagiori up --dry-run --state "$id" --snapshot snapshot.json
```

## Updates and recovery

| Goal | Procedure |
|---|---|
| Extend the lease only | The renewal authority runs `renew` again for the same configuration and atomically replaces the current snapshot. The lease cannot extend beyond the configuration's expiration time. |
| Change only the ACL | Keep the offers and fingerprints, increment `generation` and repeat step 3. Reestablish existing connections. |
| Rotate keys, add or remove nodes, or change virtual IP addresses | Increment `epoch` on all senders and regenerate all offers in a separate directory. Verify the fingerprints again and increment `generation` as well. Recreate the TUN interface if routes change. |
| Recover from a lost secret file | Rotate keys without reverting to an older state. For a lost node, first distribute deny rules in both directions. See [revocation and recovery](operations.md). |
| Migrate from v1 | Use a new network ID, fresh state and keys, and a non-overlapping virtual IP range. Enroll every node again, then shut down the old configuration after migration. |

`nagiori up` holds an exclusive lock on the state. Generate offers before startup or during a maintenance shutdown. For a live transition, generate the next offers in advance, then pin fingerprints, sign and distribute at cutover. Once you pin a new fingerprint, the owner can no longer sign with an older offer from the same node. Traffic may be interrupted until both peers have the new keys.

When a node accepts a new signed configuration, it records the highest generation even if a missing secret file prevents startup. The `checkpoint_member` field in `status` records membership. Test connectivity with traffic the ACL permits.

## Secret storage and security limits

- Use mode `0700` for state directories and `0600` for files. The `pq-secret` file contains a 32-byte signing seed or a 64-byte node seed. Each `pair-*` file contains a 32-byte intermediate key stored by the sender. These secrets are stored in plaintext. Protect backups to the same standard as the original files.
- Old intermediate keys remain on disk until removed. An attacker can recover a past PSK from the sender's intermediate key for that exchange, or from the receiver's long-term private key and the corresponding historical ciphertext. This mode provides no guarantee of forward secrecy against quantum attacks.
- This release does not rotate pairwise keys automatically. It preserves the standard WireGuard packet format and completes its own enrollment, signing and key distribution procedures before traffic starts. See the [verification record](verification.md) for test coverage.
