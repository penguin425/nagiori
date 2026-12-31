# Run the control plane locally

**English** · [日本語](development.ja.md)

From the repository root, start a disposable network with five management consoles, a local Worker, D1 and a Durable Object for WebSocket notifications.

```sh
make dev
```

Use Linux or macOS with a POSIX shell, Make, Python 3.11+, Node.js 24 with npm, and the OpenSSL 3 CLI. Check that `openssl version` reports OpenSSL 3, especially on macOS.

The default build also needs stable Rust with Cargo, Perl and a C compiler. The first run can take several minutes to download dependencies and build nagiori and OpenSSL. If Cargo is unavailable, the launcher looks for an existing `target/debug/nagiori`. To use a trusted executable built from the same source revision, provide its absolute path.

```sh
NAGIORI_BIN=/absolute/path/to/nagiori make dev
```

The launcher caches npm dependencies under `target/nagiori-dev` and bundles the Worker for the temporary lab. Miniflare runs the Worker and its bindings locally. You need no Cloudflare account, login, domain or deployment. The lab runs as an ordinary user and creates no TUN interface or VPN routes.

## Open the consoles

Wait for `nagiori dev ready` and leave the terminal running. Open the full **Administrator** URL in a trusted browser on the same computer. Under organization `demo`, network `lab`, expect three devices (`admin`, `laptop`, `server`) and one pending application (`tablet`). The node `admin` and the administrator use separate credentials.

Each URL includes a secret after `#`. Keep the terminal output private and never forward the ports. The page clears the fragment on load. Use **Refresh** inside the page, or reopen the full URL after a browser reload. Sessions expire 30 minutes after startup. **Control API** requires a client certificate and serves the CLI and consoles.

| Console | What you can try |
|---|---|
| Viewer | Read device, report and application summaries. |
| Operator | Download or reject an application and disable device API credentials. |
| Administrator | Perform operator actions, manage team access and inspect the audit log. |
| Owner | Issue invitations, review permissions and sign membership changes offline. |
| Publisher | Perform operator actions, inspect the team and audit log, publish signed changes and activate approved certificates. |

Only the owner signs membership changes. Only the publisher publishes them. **Disable API** blocks further authenticated API access with the affected device credentials. To remove VPN membership, follow the [signed revocation procedure](management.md#revoke-a-lost-device).

## Submit a signed request

Try this **before changing membership**. In a second terminal, replace the values below with the paths printed next to **Binary** and **Lab** in the running session.

```sh
export BINARY='/absolute/path/to/nagiori'
export LAB='/absolute/path/to/lab'
(
  cd "$LAB" || exit 1
  "$BINARY" request --state laptop --config laptop.json \
    --peer server --protocol tcp --port 443 &&
  "$BINARY" sync --state server --config server.json \
    --snapshot server-current.json --once
)
```

The Worker verifies the signatures and ACL before queuing the request. Expect `connection request submitted`, followed by a JSON line from `server` with sender `laptop` and port `443`. This tests [request delivery](sync.md). It opens no connection to `server:443` and sends no VPN traffic.

## Approve the pending tablet

The launcher already issued a single-use invitation and submitted the application. Open the **Publisher** and **Owner** URLs in separate tabs.

1. In **Publisher**, find `tablet` under **Pending applications** and select **Download**. Save the application JSON privately.
2. In **Owner**, choose **Review application**, select the JSON and enter `10.250.0.6` for the virtual IPv4 address, `192.0.2.6:51106` for the endpoint and `users` for the group. These addresses are for the demo.
3. Choose **Review permissions**. Check the device and allowed flows. Enter the full **Tablet fingerprint** printed by the launcher, then choose **Sign approval**. Note the manifest and grant filenames shown in the dialog.
4. In **Publisher**, choose **Publish change**. Select both files from the `outbox` directory under **Lab**. Choose **Review publication**, check the changes and select **Publish**.
5. Use **Refresh** in **Administrator**. Expect generation 2, an active API credential for `tablet` and an empty queue. For local device approval after publication, see [device management](management.md#add-a-device).

## Security boundaries

Each launch creates a private CA, issues one-day certificates and deletes the CA private key. The loopback HTTPS service verifies client certificates with TLS 1.3. Each lab has its own signing keys. Keep them separate from real networks and leave the CA out of the system trust store.

The lab puts all roles on one machine for convenience. In production, separate the roles, verify fingerprints over an independent authenticated channel and configure [organization security](organizations.md). Local checks do not cover the Cloudflare edge, external MFA or real VPN connectivity.

## Stop, reset and test

Press Ctrl+C in the launcher terminal and close the browser tabs. Normal shutdown removes the private lab, including keys, the outbox and local service state. Browser downloads outside the lab remain on disk. Delete those separately. Run `make dev` again for fresh credentials and the original sample data after a change or expiry.

To start a separate lab, exercise it and shut it down automatically, run the following from the repository root.

```sh
make dev-test
```

The test checks role separation, mTLS rejection, conditional polling, signed request delivery over the API, WebSocket notifications and closure after access is disabled, and cleanup on Ctrl+C.
