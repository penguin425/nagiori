# Manage invitations and device access (G03)

**English** · [日本語](management.ja.md)

Use two local consoles to manage an existing v3 network. The **offline owner** authorizes VPN membership. The **publisher** uses a renewal key and mTLS to deliver the signed changes. The [node viewer](console.md) keeps its existing read and draft permissions.

| Task | Offline owner | Publisher |
|---|---|---|
| Issue a single-use invitation | Create the private file and owner fingerprint | — |
| Review an application | Verify the device fingerprint and assign its address and groups | Download the verified application or reject it |
| Add or remove VPN membership | Inspect effective permissions and sign the change | Verify the files, issue a lease and publish |
| Respond to a lost device | Sign its removal | Disable API certificates, then publish the removal |

## Before starting

- Use a development build with the matching Worker. **Reapply [control/schema.sql](../control/schema.sql) before upgrading an existing D1 database**, even if enrollment already works. The new trigger disables manually registered certificates on future removals. Reconcile earlier revocations separately. See [sync setup and recovery](sync.md).
- Start with a [provisioned network](auto.md), a valid owner manifest and a current published lease. Compare the signed generation and full manifest hash under **Network details** on both machines. Check that the publisher reports a match with the service. Keep clocks synchronized.
- Use a trusted local browser profile without untrusted extensions. Keep all state, private outputs and downloads in dedicated directories outside the repository. Use authenticated, encrypted transfer between roles. Never transfer private keys, share a console URL or expose a console through a proxy or port forward.
- The commands below assume a single-network Worker. In [organization mode (G04)](organizations.md), networks share a Worker and use separate hostnames, databases, client certificate issuers and owner keys. The publisher needs an active publisher certificate and the [sync configuration](sync.md). Each applicant needs its own CA-verified, unregistered client certificate and configuration as described in [G01](enrollment.md). The UI does not issue CA certificates.

## Start the sessions

Run each command on its designated machine. Replace the paths and the example hostname. Use a lowercase HTTPS origin without a path, trailing slash or default port. On Unix, protect the parent directory and use a private file creation mask.

**Owner** — The service name is bound into the invitations. This process makes no connection to the service. Use a separate private outbox outside the owner state directory. The console creates the final directory if missing.

```sh
umask 077
nagiori console --state owner --owner-origin https://control.example.com --outbox ./outbox
```

**Publisher** — Select trusted renewal state and a fixed configuration file at startup. In organization mode append `--organization` with the expected organization ID to the command below. Team members use `--operator-config` in their own sessions. Only the publisher can publish snapshots and activate approved certificates.

```sh
umask 077
nagiori console --state renew --publisher-config publisher.json
```

Open the entire URL printed by each command on that same machine. It points to `127.0.0.1` and includes a session credential after `#`. Each management session lasts 30 minutes from startup. The page removes the fragment and holds the credential in memory. Use **Refresh** inside the page. After a browser reload, reopen the original URL if still valid. Stop the process with Ctrl+C and close the tab when finished. Restart for a new session. The URL grants all capabilities of the chosen role.

## Add a device

1. **Owner** — Choose **Issue invitation**. Set a fresh device ID such as `tablet` and a lifetime of 1 to 600 seconds. Send only the indicated `.invite` file from the outbox to that device. Communicate the full owner fingerprint independently over an authenticated channel. The browser receives the filename and receipt. The token stays in the private file.
2. **Device** — Set `INVITE_FILE` to the received file path and `OWNER_FINGERPRINT` to the independently verified value. Use fresh state. Give the resulting application fingerprint directly to the owner through a separate authenticated channel.

```sh
nagiori join --state tablet --config tablet.json \
  --invite-file "$INVITE_FILE" --owner-fingerprint "$OWNER_FINGERPRINT"
nagiori join-status --state tablet --config tablet.json
```

3. **Publisher** — Select **Refresh**. In **Pending applications**, choose **Download** and transfer the verified application JSON to the owner. For an unwanted application choose **Reject** and type its device ID. Rejection spends the invitation. It cannot cancel a signed approval. Coordinate decisions before signing.
4. **Owner** — Select **Review application**, choose the JSON, then enter the virtual IPv4 address, endpoint with port and comma-separated groups. Check **Review permissions**, the request ID, the endpoint, and every newly allowed flow. Enter the full fingerprint supplied independently by the device. Choose **Sign approval**. Send the resulting manifest and grant together to the publisher. The grant binds this exact application to the new signed generation.
5. **Publisher** — Choose **Publish change**. Select both files, click **Review publication**, inspect the device and effective access, then **Publish**. The publisher checks the signed change against its current state, uses the previous lease duration capped at the manifest expiry, publishes the snapshot and requests certificate activation. Refresh and check for an active API certificate.
6. **Device** — Fetch the initial snapshot and review it. Set `LOCAL_REVIEW_DIGEST` to the digest of the reviewed local permissions before accepting them.

```sh
nagiori join-status --state tablet --config tablet.json --snapshot initial.json
nagiori review --state tablet --snapshot initial.json
nagiori approve --state tablet --snapshot initial.json --digest "$LOCAL_REVIEW_DIGEST"
nagiori sync --state tablet --config tablet.json --snapshot current.json --once
```

Complete **one membership change at a time**. Approval must reach the service within 24 hours of submission. Changing the generation invalidates other applications based on the previous manifest. Reject stale requests and use fresh invitations. Do not reuse retired IDs, keys or reserved addresses. Record changes in any separate network draft before signing from it again.

## Revoke a lost device

1. **Publisher** — Select **Disable API**, type the device ID and confirm. The Worker disables all active API certificates for that member and requests a WebSocket recheck if configured. Check the counts after refresh. This does not revoke a CA certificate, remove VPN membership or guarantee immediate disconnection.
2. **Owner** — Check **Permissions** and the identity fingerprint. Choose **Revoke**, inspect the lost permissions, any orphaned ACL rules and any peer relay authorization being removed. Type the exact ID and select **Sign revocation**. At least two devices must remain. With only two devices, disable API access, isolate the lost peer and arrange a replacement or retire the network.
3. **Publisher** — Use **Publish change** with the new manifest alone. Check **Review publication** and choose **Publish**. The publication transaction retires API credentials for removed members. Verify the published generation, then check sync on remaining devices. Revoke the compromised certificate with the CA and rotate any affected relay tickets or other independent credentials separately.

**Existing leases can continue to authorize traffic until peers sync or the leases expire.** Use independent containment if immediate isolation is required. Device rows and permissions describe signed configuration. Certificate counts describe the API. In organization mode, [optional reports](sync.md) show which snapshot a device claims to have applied. A missing report leaves the result unknown. Even a current report cannot confirm a live VPN connection.

## Interrupted changes

- An outdated review fails. Use **Refresh** and inspect the change again. If signature or time checks fail, check the clock, owner pins, current lease and mTLS settings.
- If signing succeeded but writing files failed, use **Export files** on the owner before making another change. It writes the current generation to new filenames. Lost invitation secrets cannot be recovered this way.
- If delivery failed after saving the lease, refresh and choose **Publish change** with the same files. For **Activation pending**, retry with both files. The publisher rechecks the original membership change and reuses the saved lease. If the service already has that manifest, the retry only needs to activate the credential. If the response was lost, check the device's status and certificate counts before retrying.
- Stop and reconcile state if a signed addition was rejected or expired. Remove any unwanted signed member in a newer generation. For expired leases, skipped generations or other manual recovery use the [renewal and publication procedure](enrollment.md) and [sync recovery](sync.md) with the latest authorized manifest. Never restore an older checkpoint to force a retry.

## Local verification

Use Linux, Node.js 24, OpenSSL and Python 3 with the locked Worker dependencies. The last test also needs Python Playwright and Chromium. These commands use disposable state, local TLS and in-memory SQLite.

```sh
cargo build --locked --features vendored-openssl
(cd control && npm ci --ignore-scripts && npm test)
python3 -B -u tests/management.py target/debug/nagiori
python3 -B -u tests/management_ui.py target/debug/nagiori
```

The tests cover role separation, confirmation, stale reviews, interrupted publication and activation, certificate retirement and rollback protection. The [organization tests](organizations.md) also exercise cross-organization isolation locally. T16 remains partial. Real Cloudflare deployment, identity-provider MFA, physical desktop testing and independent security review still need verification.
