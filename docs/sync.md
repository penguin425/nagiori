# Configuration sync and connection requests in v3

**English** · [日本語](sync.ja.md)

**Version scope.** Use the Worker and clients from the same source revision. The rc.2 and rc.3 checks use the rc.1 API and schema. Upgrading a v0.4.1 control service requires a D1 schema update and a fresh publication. For an existing deployment, read [Upgrade and recovery](#upgrade-and-recovery) before switching versions.

For a quiet test deployment, run the [read-only control API checks](edge-check.md) with an enrolled certificate, an unregistered certificate and a snapshot already verified by the Rust client. You can rehearse the checks locally with `make dev-test`.

For [signed path policies](paths.md#signed-path-policy), upgrade the Worker, signer, renewal authority and all nodes before distributing a version 4 or 5 payload. The v3 envelope, mTLS and polling protocol stay the same. A pending path expansion blocks activation and signed connection requests even on retry. Inspect `previous_path`, `path_policy`, `peer_relay`, `relay` and `path_approval_required` in the node review. Measurements stay on the nodes and generate no Worker calls or D1 writes.

A node behind NAT can fetch signed configuration updates and connection requests over an outbound connection to the control API. It needs no inbound port for the API. For example, an `admin` node on the road can tell a home `server` that it wants to connect on TCP port 22.

**A connection request is a notification.** The recipient checks the signatures and access control list (ACL) and displays permitted requests. Receiving one never starts SSH, opens a port, or grants VPN access. To carry traffic, use an existing [fixed connection](auto.md) or [relay](relay.md). Exchanging endpoint candidates and starting UDP hole punching in response to a notification are future work.

| Mode | Cloudflare services | Node setting for `notifications` | Behavior |
|---|---|---|---|
| Polling only (default) | Workers and D1 | `poll` | Check every 60 seconds by default. No Durable Object is required. |
| Polling with immediate notifications | Workers, D1 and Durable Objects | `websocket` | A WebSocket that supports hibernation signals changes. Polling continues. |

The only application message on the WebSocket is the text `sync`. Nodes keep polling during a disconnect and check again when the socket reconnects. They fetch configuration and requests over HTTPS with mutual TLS (mTLS).

The Worker never receives VPN traffic or private signing keys. **Cloudflare and D1 administrators can see the configuration, ACLs, public node keys, and request details such as destinations and ports.** Use test data in an isolated environment.

## Test locally

Run [`make dev`](development.md) from the source root to try the consoles, signed sync and notifications with disposable credentials. Run `make dev-test` for an automated check. Both use Miniflare on loopback and leave any deployed Worker and D1 untouched.

Build the client and Worker from the same source revision. The Worker lives in `control/`, which the platform-specific binary archives omit. For a tagged version, use the **Source code** archive on [GitHub Releases](https://github.com/penguin425/nagiori/releases).

Run these commands from the repository root. In addition to the [build prerequisites](../README.md), install Node.js 24, Python 3 and the OpenSSL command-line tools. The local tests require no Cloudflare account.

```bash
cargo build --locked
(cd control && npm ci --ignore-scripts && npm test)
python3 -B tests/notification_sync.py target/debug/nagiori --worker
```

The Node.js tests use in-memory SQLite and local fixtures to check authentication, publication, notification queues and session expiry. They also check concurrent invitation use, pending access restrictions, approval, rejection and client revocation. The Python test runs the CLI against a loopback server with temporary certificates. It exercises mTLS, notifications, reconnection, fallback to polling, tampered signatures, rollback attempts and permission increases. With `--worker`, it also checks that the Worker's JavaScript verifier accepts a manifest, lease and connection request signed by the Rust CLI.

On Linux with Python 3.12 or later and the [network namespace test prerequisites](auto.md), you can also test live updates and shutdown. Run as an unprivileged user.

```bash
unshare --user --map-current-user --keep-caps --net -- \
  python3 -B tests/notification_vpn.py target/debug/nagiori
unshare --user --map-current-user --keep-caps --net -- \
  python3 -B tests/notification_vpn.py target/debug/nagiori --drop-websocket
```

The first run uses live notifications. The second drops the established WebSocket and refuses subsequent upgrades. A conditional 304 and a successful TCP connection must occur during the outage before any new policy is published. The test then relies on HTTPS polling alone.

Only one of the three nodes syncs through the control API. The test publishes a new generation that revokes TCP port 22 and checks that port 443 still works. It then checks that an HTTP 403 stops only the syncing node, removes its TUN interface and restores its routes.

## Set up Cloudflare

These commands set up **one Worker for one network**. Use the [manual procedure](auto.md) to establish the initial v3 network. Verify both owner public keys through a separate channel. Reapply [schema.sql](../control/schema.sql) to **every** D1 database before upgrading, including legacy deployments. For a single-network Worker leave `tenant_identity` empty.

To share a Worker across organizations, follow [organization setup (G04)](organizations.md) instead. Each network needs its own HTTPS hostname, D1 binding, pinned owner keys and client certificate issuer. The Worker matches the origin and Cloudflare's verified issuer key identifier (`certIssuerSKI`) to the configured network and checks the database identity. A missing or mismatched binding prevents access.

To add another node with [a single-use invitation (G01)](enrollment.md), provision its own CA-verified mTLS leaf certificate and private key first. **Do not add the applicant to the SQL below.** An unregistered client may submit a signed application and check its own status. The Worker cannot issue certificates or approve membership. The offline owner must sign both the new manifest and a grant binding the application to it.

1. Make a working copy of `control/` outside version control. The examples use `lab` as the `NETWORK_ID`. Choose `wrangler.toml` for polling or `wrangler.ws.toml` to add WebSocket notifications. Deploy only one configuration because both use the same Worker name.
2. Enable [Cloudflare client certificate validation](https://developers.cloudflare.com/ssl/client-certificates/) and TLS 1.3 on the dedicated hostname. Give the renewal authority and each node a distinct mTLS certificate and private key. Keep these separate from VPN signing keys. The Worker checks certificate presentation, verification, revocation and the SHA-256 fingerprint using `request.cf.tlsClientAuth`. It ignores identity headers supplied by the client.
3. Install dependencies from the checked-in lockfile with Node.js 24. Create a D1 database only for a new deployment. **Creating the database, executing remote SQL and deploying the Worker change your Cloudflare account.**

```bash
cd control
npm ci --ignore-scripts
cfg=wrangler.toml              # Use wrangler.ws.toml for WebSocket notifications
node tools/owner-pin.js /path/to/owner-public.json
# New deployment only
npx wrangler@4.173.1 d1 create nagiori-control --config "$cfg"
```

Set `database_id` in the chosen file. Add the route at the top level and edit the existing `[vars]` section. The empty key and zero generation in the templates disable requests until configured. Keep `workers.dev` and preview URLs disabled.

```toml
routes = [{ pattern = "control.example.com", custom_domain = true }]

[vars]
NETWORK_ID = "lab"
OWNER_KEYS = "<paste the single output line from owner-pin.js>"
MIN_GENERATION = 1
```

- Set `NETWORK_ID` to the value in the signed manifest. Use only the verified public output of `nagiori init --role owner --pq auto` for the pin. Never derive it from D1 or a downloaded snapshot.
- `OWNER_KEYS` is one quoted string. The tool concatenates the raw Ed25519 (32 bytes) and ML-DSA-87 (2,592 bytes) public keys, then encodes them once with standard padded Base64.
- Set `MIN_GENERATION` to the latest independently verified generation as an unquoted integer from 1 to 9,007,199,254,740,991. Use `1` only for generation 1. Keep the highest generation, manifest hash and revocation record outside D1. Raise the minimum and redeploy as new generations take effect. The minimum alone cannot detect a rollback within one generation.

Apply the schema and compute the SHA-256 fingerprint of each client's **leaf certificate**. A hash of the public key alone will not match.

```bash
npx wrangler@4.173.1 d1 execute nagiori-control --config "$cfg" --remote --file schema.sql
openssl x509 -in admin.pem -noout -fingerprint -sha256 | cut -d= -f2 | tr -d ':' | tr 'A-F' 'a-f'
```

Substitute the 64 lowercase hexadecimal digits from each certificate for the corresponding placeholder. Run the SQL in the D1 console. Each `node_id` must match the node ID in the signed network configuration.

```sql
INSERT INTO clients(fingerprint, role, node_id) VALUES
  ('<publisher certificate fingerprint>', 'publisher', NULL),
  ('<admin certificate fingerprint>', 'node', 'admin'),
  ('<server certificate fingerprint>', 'node', 'server');
```

Check the build, then deploy.

```bash
npx wrangler@4.173.1 deploy --config "$cfg" --dry-run
npx wrangler@4.173.1 deploy --config "$cfg"
```

Disable redirects and response rewriting on the API hostname. Have the registered publisher [publish a current snapshot](#publish-and-receive-updates) before starting clients. Confirm that enrolled nodes can fetch it and that unregistered and revoked test certificates cannot fetch it. For an invited node, `publish --enrollment` publishes the signed snapshot first and then submits the owner's grant. If activation fails, the snapshot can already be live. Check `join-status` before retrying.

**Use `wrangler.local.toml` and `test/local.js` only for local tests.** They substitute a test header for mTLS authentication during local tests. Never deploy them or expose the local test server.

### Publisher operations (G03)

The [local publisher console](management.md) uses the configured mTLS origin. On single-network deployments the following endpoints require an active `publisher` certificate. In [organization mode](organizations.md), `viewer`, `operator` and `administrator` can also read the overview. Only `operator` and `administrator` among those three can disable API access. Both endpoints require a live verified snapshot at or above the configured generation floor for the pinned owner and network.

- `GET /v1/admin` returns the generation, manifest hash, lease expiry and counts of active and disabled API credentials per current member. It lists up to 64 pending applications for this origin, including their proof fingerprints and deadlines. The summary excludes tokens, certificates and application documents.
- `POST /v1/disable` checks the network, generation, manifest hash and member ID at the time of the write. It disables all active API credentials for that member and requests a WebSocket recheck when enabled. A stale review or a device with no active credentials returns HTTP 409. Refresh the summary and check the current state before retrying.

Disabling API access leaves pending applications and signed VPN membership unchanged. To remove a device, publish the owner’s signed removal. The D1 trigger `retire_removed_members` disables manual and invited registrations for removed members in the publication transaction. Re-adding the same ID never reactivates those registrations.

## Upgrade and recovery

### Migrate a v0.4.1 network to v0.5.0-rc.1

1. **Pause writes and isolate the API.** Drain existing sessions. Save a consistent D1 backup, Worker configuration and bindings, and protected copies of the signing, renewal and node state. Independently confirm the owner keys, highest accepted generation, manifest hash, current lease, membership and revoked certificates. Keep these records outside D1.
2. **Update D1 first.** Use the RC's [setup instructions](#set-up-cloudflare) and lockfile. Apply [`control/schema.sql`](../control/schema.sql) to each existing D1 before switching the Worker. Skip database creation and the sample client inserts. Existing registrations remain in `clients`. Reconcile every fingerprint, role and revocation against independent records and disable retired credentials. The new removal trigger only covers future changes. Leave `tenant_identity` empty for a single network. Never copy legacy `snapshots` or `notices` into `verified_snapshots` or `verified_notices`.
3. **Switch the Worker while isolated.** Check the D1 binding, hostname and `NETWORK_ID`. Pin `OWNER_KEYS` from the independently verified owner public keys. Set `MIN_GENERATION` to the highest confirmed generation. Use the matching polling or WebSocket configuration. Upgrade the signer and renewal tools, then admit only the publisher. [Republish](#publish-and-receive-updates) from trusted renewal state, renewing the lease first if necessary. Check the resulting generation, manifest hash and lease against the independent record.
4. **Restore client access in stages.** Upgrade nodes in place, keeping their accepted state, approvals and any existing `notifications.dat` and `notifications-backup.dat`. Run `sync --once` on one enrolled node and confirm that an unregistered and a revoked test certificate cannot fetch the snapshot. Check continuous sync separately if using WebSockets. Reopen the API only after these checks pass. Wait for all tools and nodes to support the new path policies before signing a v4 or v5 payload.

### If migration fails or state rolls back

Keep the service isolated if any check fails. Reverting the Worker alone can expose stale legacy rows. Restoring an old D1 backup can re-enable revoked credentials. Preserve the failed state, reconcile all later decisions and republish the latest verified configuration using the matching Worker and schema. Never lower the generation floor to accept an older backup. API isolation does not stop peers with live VPN leases.

- **Organization mode.** Follow the [checkpoint and quarantine procedure](recovery.md). Record a trusted checkpoint while the network is current. Before reopening, verify the restored copy, database identity, team roles, MFA requirement, external recovery pin and each route's `min_generation`. Reconcile revocations after the checkpoint separately. Use bootstrap SQL only on fresh databases.
- **Uncertain database.** Rebuild in a fresh database from independent records, leaving verified snapshots and notices empty until publication. Recover each invited node's approved enrollment record together with its client registration or leave that credential disabled. A client row alone loses the binding to the approved VPN keys. If invitation history is uncertain, stop issuing invitations and keep enrollment closed until outstanding invitations expire. Reconcile pending requests before reopening.
- **Lost node history.** If the entire state directory rolled back or both replay files were lost, independently check the node's generation, approvals and revocations. With a trusted clock, keep it isolated for at least 180 seconds after the last possible delivery so older requests expire. Waiting cannot restore the node's configuration checkpoint.

## Publish and receive updates

Store a configuration file in a trusted directory on each host. This example is `server.json`. In `admin.json` and `publisher.json`, supply the certificate and key for the corresponding client. Relative paths resolve from the directory containing the configuration file.

```json
{
  "origin": "https://control.example.com",
  "cert": "server-chain.pem",
  "key": "server.key",
  "ca": "server-ca-bundle.pem",
  "notifications": "poll",
  "interval_seconds": 60
}
```

- Set `origin` to an HTTPS origin. Omit user information, paths and query strings. The client never follows redirects.
- Set `cert` to a PEM chain with the client's leaf certificate first. The PEM private key in `key` must be readable without a prompt. On Unix, the account running nagiori must own the key file and set its mode to `0600`. On Windows, restrict read access to that account on a local filesystem. Protect the configuration file against unauthorized edits too.
- Set `ca` to a PEM bundle of CAs trusted to verify the **control API's server certificate**. An explicit bundle replaces OpenSSL's default trust sources. Omitting the setting uses OpenSSL defaults. An explicit bundle is recommended because release binaries may lack access to the OS certificate store.
- To enable immediate notifications on a node, set `notifications` to `websocket`. Set `interval_seconds` between 5 and 120. The client adds a random delay of less than 10% of the interval to spread out polls. Restart the process after changing certificates or settings.

For networks requiring [management MFA](organizations.md), set `"admin_token_file": "admin.jwt"` in each management or publisher configuration. Obtain a short-lived access token from the external provider for that exact origin and mTLS certificate. Save the raw token in a private file and replace it atomically when renewed. The client rereads the file on each management request. Omit this setting from node configurations.

### Optional device reports (G05)

In organization mode only, add `"report_status": true` to the node's sync JSON to report acceptance of each verified snapshot. The default is off. After local acceptance, the node sends the snapshot ETag to `POST /v1/applied` over mTLS. The service checks the active member and current lease, then keeps the latest report per node. A new lease at the same generation has a different ETag. Repeating a report with the same certificate and ETag preserves the original timestamp. Disabling that certificate removes its report.

Continuous sync retries an outstanding report after a transient error, and a newer accepted snapshot replaces the pending report. With reporting enabled, `sync --once` can return an error after local acceptance if the service did not confirm the report. HTTP 401 or 403 stops sync. A report records the device's claim about a configuration. It grants no access, extends no lease and cannot prove that VPN traffic is flowing. Treat missing reports as unknown.

### Publish and sync

Use the Rust CLI to publish snapshots and submit requests. The Worker accepts unambiguous UTF-8 JSON, including compact and pretty-printed CLI output. It rejects duplicate fields and numeric spellings that change when reserialized. Preserve the original bytes because the snapshot ETag includes whitespace.

Run each command from the appropriate host's working directory. After every `nagiori renew`, the renewal authority publishes its latest signed snapshot. Publishing preserves the existing signatures and expiration time.

```bash
nagiori publish --state renew --config publisher.json
```

After the initial `nagiori accept` on `server`, try one fetch, then start continuous sync. The `--once` mode skips WebSockets. Use a dedicated JSON file for `--snapshot`. **This is an output path.** Sync replaces the file with the verified snapshot.

```bash
nagiori sync --state server --config server.json --snapshot server-current.json --once
nagiori sync --state server --config server.json --snapshot server-current.json
```

Send a connection request from `admin`. The sender can use the same state directory as a running `sync` or `up` process.

```bash
nagiori request --state admin --config admin.json --peer server --protocol tcp --port 22
```

If the request passes the checks, `server` writes one JSON line to standard output. It includes `sender`, `recipient`, `protocol`, `port`, `id` and `expires`. The recipient sends no acknowledgment that it processed the request. Do not automatically execute commands in response to notifications.

To apply updates to a live VPN, stop the standalone `sync` process and add `--sync-config server.json` to your existing `nagiori up` command. Linux still requires the [TUN launcher](../crates/net/README.md). Only one process at a time may update a given state directory.

- With sync enabled, `up` fetches a valid configuration before forwarding traffic. It then applies updates from the API and ignores direct edits to the local `--snapshot` file. Connection requests go to standard error. Protect logs because they can contain node IDs and other metadata.
- `up --dry-run` reads the local signed file without connecting to the network or changing state. Omit `--sync-config` to continue distributing snapshots as files.

## Verification and failures

| Event | Behavior |
|---|---|
| No changes | The ETag for `GET /v1/sync` covers the snapshot ETag and the recipient's pending requests. After checking the certificate, enrollment and current membership, the Worker returns HTTP 304 for a match. The lease keeps its original expiration time. |
| Publication | Before storing a snapshot, the Worker checks both Ed25519 and ML-DSA-87 signatures on the manifest against the pinned owner keys. It checks both signatures on the lease using the renewal keys in that signed manifest. |
| Deployment settings | Missing or malformed owner pins or generation limits can cause HTTP 503. The Worker rejects publication below the configured generation floor with HTTP 409. Verify the settings against independent records before retrying. |
| First sync or changed configuration | The node fetches the full document with `GET /v1/snapshot`. It independently checks the signatures, network, generation and validity period before processing notifications. |
| Expanded access | The node saves the highest generation and a copy for review, then stops. [Review and approve the changes](auto.md) on each affected endpoint before restarting. Revocations alone require no approval. |
| HTTP 401 or 403 from the API | Denial of a sync or snapshot fetch stops the sync process and any VPN running with that sync. If only WebSocket access fails, HTTPS polling continues. |
| Network failure or invalid response | An initial fetch failure prevents startup. A running client retries with increasing delays. An existing VPN can continue only while the signed configuration, lease and traffic keys remain valid. |
| Lost node | Disable API access in the [publisher console](management.md) or set `active=0` for all its certificates in D1 `clients`. Revoke the certificates with the CA and publish a signed generation that removes the node. Confirm that each peer applies the change and disconnects. Revocation may take time to reach offline nodes. |

### WebSocket lifetime

A session can send hints until certificate expiry or five minutes after the WebSocket handshake, whichever comes first. Cloudflare refreshes its revocation check on a new mTLS connection. Before each `sync` hint the Durable Object checks the deadline, active certificate registration, membership and lease. It schedules an idle check within 60 seconds, but the alarm can run late. Disable revoked fingerprints in D1 as well. Polling remains available if the socket closes.

### Connection request checks

Nodes submit requests with `POST /v1/requests`. The Worker verifies the Ed25519 and ML-DSA-87 signatures against the sender's `auth_key` in the signed configuration before queueing. The recipient independently verifies both signatures. The Worker and both endpoints enforce the signed ACL. Before allocating queue space, the Worker applies the first matching rule for the sender, recipient, protocol and port. It denies requests without a matching allow rule. Each signature covers the network, generation, manifest hash, sender, recipient, protocol, port, random request ID, issue time and expiration time.

A request lasts at most 180 seconds. The sender bounds it by its lease and the recipient rejects requests extending past its own accepted lease. Recipients ignore expired, duplicate and tampered requests. Before displaying a request they record it in both `notifications.dat` and `notifications-backup.dat`. They merge unexpired entries from both files, including a single existing history after an upgrade. Neither copy protects against a full rollback.

The Worker permits up to 16 pending requests per recipient, 4 per sender–recipient pair and 16 per sender across the network. A full queue returns HTTP 429. Expired requests disappear from fetch results immediately. The Worker cleans them up on submission and hourly. A node can miss a request if it stays offline until expiry or crashes between recording and displaying it. Delivery is best effort.

## Estimate costs

With 16 nodes polling every 60 seconds, expect about **23,040 scheduled requests per day** before accounting for the random delay. Each HTTP 304 counts as one request. Budget separately for initial fetches, configuration changes, notifications, retries and WebSocket reconnects. D1 counts rows read separately from HTTP requests. Regular polls perform no database writes. Include a D1 identity lookup on each request. If reporting is enabled, budget an extra request for each new accepted snapshot, including lease renewals, plus retries and restarts. The Worker stores the latest report separately from polling.

Budget CPU time for JavaScript ML-DSA verification. Measure it on your Workers plan with representative snapshot sizes and request volumes before deployment. Include WebSocket reconnects and idle checks. Monitor [Workers](https://developers.cloudflare.com/workers/platform/pricing/), [D1](https://developers.cloudflare.com/d1/platform/pricing/) and [Durable Objects](https://developers.cloudflare.com/durable-objects/platform/pricing/) usage. Apply rate limits on the dedicated hostname as needed.
