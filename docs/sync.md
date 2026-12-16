# Configuration sync and connection requests in v3

**English** · [日本語](sync.ja.md)

A node behind NAT can fetch signed configuration updates and connection requests over an outbound connection to the control API. It needs no inbound port for the API. For example, an `admin` node on the road can tell a home `server` that it wants to connect on TCP port 22.

**A connection request is a notification.** The recipient checks the signatures and access control list (ACL) and displays permitted requests. Receiving one never starts SSH, opens a port, or grants VPN access. To carry traffic, use an existing [fixed connection](auto.md) or [relay](relay.md). Exchanging endpoint candidates and starting UDP hole punching in response to a notification are future work.

| Mode | Cloudflare services | Node setting for `notifications` | Behavior |
|---|---|---|---|
| Polling only (default) | Workers and D1 | `poll` | Check every 60 seconds by default. No Durable Object is required. |
| Polling with immediate notifications | Workers, D1 and Durable Objects | `websocket` | A WebSocket that supports hibernation signals changes. Polling continues. |

The only application message on the WebSocket is the text `sync`. Nodes keep polling during a disconnect and check again when the socket reconnects. They fetch configuration and requests over HTTPS with mutual TLS (mTLS).

The Worker never receives VPN traffic or private signing keys. **Cloudflare and D1 administrators can see the configuration, ACLs, public node keys, and request details such as destinations and ports.** Use test data in an isolated environment.

## Test locally

Use a source checkout that matches your version of nagiori. The Worker lives in `control/`, which the platform-specific binary archives omit. To get it, open the matching tag on [GitHub Releases](https://github.com/penguin425/nagiori/releases) and download the **Source code** archive.

Run these commands from the repository root. In addition to the [build prerequisites](../README.md), install Node.js 24, Python 3 and the OpenSSL command-line tools. The local tests require no Cloudflare account.

```bash
cargo build --locked
node control/test/worker.test.js
python3 -B tests/notification_sync.py target/debug/nagiori
```

The Node.js test uses SQLite in memory to check authentication, publication rules, notification routing and expiration. The Python test runs the actual CLI against a loopback server with temporary certificates. It exercises mTLS, notifications, reconnection, fallback to polling, tampered signatures, rollback attempts and permission increases.

On Linux with Python 3.12 or later and the [network namespace test prerequisites](auto.md), you can also test live updates and shutdown. Run as an unprivileged user.

```bash
unshare --user --map-current-user --keep-caps --net -- \
  python3 -B tests/notification_vpn.py target/debug/nagiori
```

Only one of the three nodes syncs through the control API. The test publishes a new generation that revokes TCP port 22 and checks that port 443 still works. It then checks that an HTTP 403 stops only the syncing node, removes its TUN interface and restores its routes.

## Set up Cloudflare

Use a separate Worker, hostname and D1 database for each network. Follow the [manual enrollment procedure](auto.md) to join an existing v3 network and verify the trusted public keys. The service does not automate enrollment or manage multiple organizations.

1. Make a working copy of `control/` outside version control. The examples use `lab` as the `NETWORK_ID`. Choose `wrangler.toml` for polling or `wrangler.ws.toml` to add WebSocket notifications. Deploy only one configuration because both use the same Worker name.
2. Enable [Cloudflare client certificate validation](https://developers.cloudflare.com/ssl/client-certificates/) and TLS 1.3 on the dedicated hostname. Give the renewal authority and each node a distinct mTLS certificate and private key. Keep these separate from VPN signing keys. The Worker checks certificate presentation, verification, revocation and the SHA-256 fingerprint using `request.cf.tlsClientAuth`. It ignores identity headers supplied by the client.
3. Create the D1 database from the working copy. Local testing used Wrangler 4.173.1. **Creating the database, executing remote SQL and deploying the Worker change your Cloudflare account.**

```bash
cd control
cfg=wrangler.toml              # Use wrangler.ws.toml for WebSocket notifications
npx wrangler@4.173.1 d1 create nagiori-control --config "$cfg"
```

Replace `database_id` in your chosen configuration with the ID from the command output. Set `NETWORK_ID` to the network ID in the signed manifest. Add a route for your hostname at the top of the file, before `[vars]`. Both `workers.dev` and preview URLs are disabled by default.

```toml
routes = [{ pattern = "control.example.com", custom_domain = true }]
```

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

Verify that an unregistered certificate is denied, the registered publisher can publish, and enrolled nodes can fetch the snapshot. Revoke a test certificate and verify that access stops. Disable redirects to login pages and any response rewriting on the API hostname.

**Use `wrangler.local.toml` and `test/local.js` only for local tests.** They substitute a test header for mTLS authentication during local tests. Never deploy them or expose the local test server.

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
| First sync or changed configuration | The node fetches the full document with `GET /v1/snapshot`. It verifies the signatures, network, generation and validity period before processing notifications. The Worker checks structure and consistency. Signature verification belongs to the nodes. |
| Expanded access | The node saves the highest generation and a copy for review, then stops. [Review and approve the changes](auto.md) on each affected endpoint before restarting. Revocations alone require no approval. |
| HTTP 401 or 403 from the API | Denial of a sync or snapshot fetch stops the sync process and any VPN running with that sync. If only WebSocket access fails, HTTPS polling continues. |
| Network failure or invalid response | An initial fetch failure prevents startup. A running client retries with increasing delays. An existing VPN can continue only while the signed configuration, lease and traffic keys remain valid. |
| Lost node | Set `active=0` for all of its certificates in the D1 `clients` table, revoke those certificates, then sign and distribute a generation that removes the node. Confirm that each peer applies the change and disconnects. Revocation may take time to reach offline nodes. |

### Connection request checks

Nodes submit requests with `POST /v1/requests`. Both endpoints check the ACL. The sender uses its v3 node authentication keys to sign a request-specific message with Ed25519 and ML-DSA-87. The recipient verifies both signatures. Each signature covers the network, generation, manifest hash, sender, recipient, protocol, port, random request ID, issue time and expiration time.

A request lasts at most 180 seconds and expires no later than the sender's lease. Recipients ignore expired, duplicate and tampered requests. They keep a local record of received requests in `notifications.dat` in the state directory.

Each recipient can have up to 16 pending requests. A full queue returns HTTP 429. Expired requests disappear from fetch results immediately. The Worker deletes them on the next submission and in an hourly cleanup job. A node can miss requests that expire while it is offline or if it crashes after recording a request and before displaying it. Such requests are never redelivered.

## Estimate costs

With 16 nodes polling every 60 seconds, expect about **23,040 scheduled requests per day** before accounting for the random delay. Each HTTP 304 counts as one request. Budget separately for initial fetches, configuration changes, notifications, retries and WebSocket reconnects. D1 counts rows read separately from HTTP requests. Regular polls perform no database writes.

Monitor actual usage for [Workers](https://developers.cloudflare.com/workers/platform/pricing/), [D1](https://developers.cloudflare.com/d1/platform/pricing/) and [Durable Objects](https://developers.cloudflare.com/durable-objects/platform/pricing/). Apply rate limits on the dedicated hostname as needed.
