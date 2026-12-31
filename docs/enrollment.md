# Enroll a v3 node with a single-use invitation (G01)

**English** · [日本語](enrollment.ja.md)

This development feature adds one device to an existing v3 network. The owner can stay offline. The device creates its VPN keys locally. The Worker registers the device's client certificate automatically after the publisher presents both a current signed snapshot and a separate grant from the owner.

**A leaked invitation can be consumed by another client with a trusted certificate.** Confirm the device fingerprint independently before signing. Issuing or submitting an invitation grants no VPN access.

## Before starting

- Use a source build with the matching Worker and [D1 schema](../control/schema.sql). Apply the schema before upgrading a deployment, including one that already uses sync. The current publication transaction checks `enrollment_requests`. Use one network per hostname and D1 database. To share a Worker, follow [organization setup (G04)](organizations.md) and use the designated certificate issuer and owner keys for each network. See [sync setup and recovery](sync.md).
- Bootstrap the owner, renewal authority, publisher and initial membership using the [manual procedure](auto.md). Publish a valid, leased v3 snapshot. The owner's last signed generation and manifest hash must match the published baseline. Synchronize clocks. Complete one enrollment before changing the generation or inviting another device.
- Keep state, invitation and approval files in trusted directories outside source control. Use `umask 077` on Unix. Use new filenames for the invitation, application, initial snapshot, manifest and grant. Transfer files using authenticated, encrypted channels. Never transfer private keys.
- The examples use `nagiori` from the development build on PATH. Replace the documentation hostname, virtual IP, endpoint, group and filenames with your own. The endpoint below belongs to TEST-NET and is suitable only for a lab.

## 1. Prepare the device certificate

The client needs a dedicated leaf certificate accepted by the control hostname's mTLS validator. It must have no entry in `clients` or `administrators`, even an inactive one. To make a separate P-256 key and PKCS#10 certificate signing request locally, run

```sh
nagiori join-csr --node tablet --key tablet.key --out tablet.csr
```

Give **only** `tablet.csr` to the client certificate authority trusted by your deployment. Install the issued client certificate as `tablet.pem`, leaf first, with intermediate certificates as needed. The Worker has no CA key. Certificate issuance remains an external step. You can also use an existing dedicated unregistered certificate with its private key.

Create `tablet.json` independently of the invitation. Use the exact lowercase HTTPS origin, omitting the default port and trailing slash. Add `"ca": "server-ca.pem"` for a private server CA. Paths resolve relative to the config file.

```json
{
  "origin": "https://control.example.com",
  "cert": "tablet.pem",
  "key": "tablet.key",
  "notifications": "poll",
  "interval_seconds": 60
}
```

## 2. Issue and submit

**Offline owner** — Choose a new node ID. The owner signs the target name, origin, network, generation, manifest hash, time window and SHA-256 digest of a random 256-bit token. The default and maximum lifetime is 600 seconds, capped by the manifest expiration.

```sh
nagiori invite --state owner --origin https://control.example.com \
  --node tablet --ttl 600 --out tablet.invite
```

Send `tablet.invite` to the intended device. Communicate the printed `owner_fingerprint` by a separate authenticated channel. It covers both owner keys, network and origin. Verify those details independently before setting `OWNER_FINGERPRINT`.

**Device** — Start with a new state directory. Use `--invite-file -` to supply a protected stream on standard input. Keep the token out of arguments, environment variables, URLs and logs.

```sh
nagiori join --state tablet --config tablet.json \
  --invite-file tablet.invite --owner-fingerprint "$OWNER_FINGERPRINT"
nagiori join-status --state tablet --config tablet.json
```

The node generates its WireGuard, Ed25519 and ML-DSA-87 keys. The application proves possession of both authentication keys and binds a fresh request ID, invitation, node ID, network, generation, manifest, WireGuard public key and mTLS leaf fingerprint. TLS verifies possession of the certificate key. The first WireGuard handshake confirms the traffic key.

The Worker checks signatures and consumes the token digest in one conditional insert against the live baseline. D1 stores the public application and digest. The token is absent from D1 and the node checkpoint. While `pending`, the device can query its own status. It cannot fetch snapshots, sync, open event streams, send connection requests or start candidate discovery. Tell the publisher the `request_id`. Send the application `fingerprint` directly to the offline owner over a separate authenticated channel.

## 3. Review and approve

**Publisher** — Set `REQUEST_ID` to the supplied ID. Use the registered publisher certificate and transfer `application.json` to the offline owner.

```sh
nagiori join-fetch --config publisher.json \
  --request-id "$REQUEST_ID" --out application.json
```

**Offline owner** — Independently verify both proofs, assign the IP, signed endpoint and groups, and inspect changes to effective access. Repeat `--group` for multiple groups.

```sh
nagiori join-review --state owner --application application.json \
  --ip 10.250.0.6 --endpoint 192.0.2.6:51106 --group users
```

Compare `fingerprint` with the value obtained from the device. Use the device's value for `DEVICE_FINGERPRINT`. Set `OWNER_REVIEW_DIGEST` to the reviewed `digest`. Any change to the assignment requires a new review.

```sh
nagiori join-approve --state owner --application application.json \
  --ip 10.250.0.6 --endpoint 192.0.2.6:51106 --group users \
  --fingerprint "$DEVICE_FINGERPRINT" --digest "$OWNER_REVIEW_DIGEST" \
  --out manifest2.json --grant grant.json
```

The CLI appends this node to the last signed network and advances the generation once. It preserves the prior rules, renewal keys, delegation end, rekey interval and path policy. Group membership can still grant access. The owner signs the manifest and a separate grant that binds the application fingerprint and request ID to that manifest. All three signed enrollment documents require Ed25519 and ML-DSA-87. Keep an updated network draft for future manual signing.

## 4. Renew, publish and activate

**Renewal authority and publisher** — Transfer the two signed files. Use the correct isolated renewal state and publisher credentials.

```sh
nagiori renew --state renew --manifest manifest2.json --ttl 3600 --out snapshot2.json
nagiori publish --state renew --config publisher.json --enrollment grant.json
```

The publisher validates the grant locally, publishes the snapshot, then requests certificate activation. These are two HTTP operations. The Worker checks that the current leased manifest matches the grant and device keys. One D1 transaction approves the pending request and inserts the node certificate. No manual SQL registration is needed. A later publication removing the member or changing its VPN keys disables the old certificate. Do not reuse retired node IDs or credentials.

**Device** — Fetch the approved snapshot to a new file. The node verifies the owner and renewal signatures, generation, lease, identity and both local VPN keys.

```sh
nagiori join-status --state tablet --config tablet.json --snapshot initial.json
nagiori review --state tablet --snapshot initial.json
```

Check all permissions and the signed path policy. Use the device's local review `digest` as `LOCAL_REVIEW_DIGEST`. An invited node requires explicit first approval even if it has no new ACL grants. `accept`, `sync` and `up` cannot bypass this step.

```sh
nagiori approve --state tablet --snapshot initial.json --digest "$LOCAL_REVIEW_DIGEST"
nagiori sync --state tablet --config tablet.json --snapshot current.json --once
```

Review expansions on existing devices too. Registration does not start the VPN, reprovision TUN devices, update an observer's roster or mint relay tickets. Follow the appropriate [direct](direct.md) or [relay](relay.md) setup.

## Rejection and recovery

- If submission times out, keep the device state and check `join-status` first. A pending result includes the original request ID and fingerprint. Retry the same command only if submission did not reach the Worker and the invitation is still live.
- At most 64 applications may be pending. Approval must reach the Worker within 24 hours of submission. Rejection spends the invitation. The publisher can reject a pending request as follows.

```sh
nagiori join-reject --config publisher.json --request-id "$REQUEST_ID"
```

- Use a new invitation and a new state directory after rejection or expiration. A still-unregistered, valid certificate can be reused. A changed baseline requires a fresh application. Resolve the previous pending request first.
- If exporting failed after the owner committed the generation, recover the same signed documents before signing anything else.

```sh
nagiori export --state owner --out recovered.json --grant recovered-grant.json
```

- If publication succeeded but activation failed, check the status before retrying. Retry with the same live generation and grant only while pending. Approval and rejection are mutually exclusive. **Rejection does not revoke a signed manifest.** If an unwanted member is already signed, issue and publish a newer generation removing it and revoke the certificate. Allow for the previous lease lifetime.
- After a database restore, isolate the service and reconcile approvals, spent invitations and revocations from independent records. Do not trust pending requests from an uncertain backup. Wait out outstanding invitations and follow [sync recovery](sync.md#upgrade-and-recovery).

## T11 verification

From the source root, use Linux, Node.js 24, Python 3 and OpenSSL. The tests use an ephemeral CA, real loopback TLS, the Worker handler and in-memory SQLite. No Cloudflare deployment is required.

```sh
cargo build --locked --features vendored-openssl
(cd control && npm ci --ignore-scripts && npm test)
cargo test --workspace --locked --features vendored-openssl
python3 -B -u tests/enrollment.py target/debug/nagiori
```

Pass criteria include one winner in concurrent submissions, one decision during an approval/rejection race, rejection of modified signatures and fingerprints, no pending snapshot access, byte-identical recovery of signed files, explicit local review, successful sync, rejection followed by fresh reapplication and retirement on key replacement or removal. Retain test names, exit codes and redacted PASS lines. Do not archive the temporary database, tokens or private state. Real Cloudflare mTLS and D1, desktop certificate provisioning and backup recovery still need acceptance tests.
