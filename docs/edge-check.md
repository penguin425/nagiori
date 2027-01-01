# Check a test control API with mTLS

**English** · [日本語](edge-check.ja.md)

Use `scripts/edge_check.py` from a trusted source checkout with Python 3.11+ and TLS 1.3. It checks a single authorized, dedicated test origin. It sends only GETs. It does not deploy, publish, send requests to peers, report status or change credentials. An optional WebSocket handshake briefly opens a session.

## Rehearse locally

Start [`make dev`](development.md) and wait for `nagiori dev ready`. In a second terminal at the repository root, replace `LAB` with the private **Lab** directory from the banner. Run before sending connection requests or changing the network.

```sh
LAB=/absolute/path/to/lab
python3 -I scripts/edge_check.py \
  --config "$LAB/laptop.json" --denied-config "$LAB/spare.json" \
  --snapshot "$LAB/laptop-current.json" --websocket
```

The lab uses a temporary CA, loopback TLS and Miniflare. `make dev-test` runs the check against a fresh lab and expects it to fail after disabling the device. Neither result establishes that the public Cloudflare edge is configured correctly.

## Check an existing staging deployment

Use a quiet [test network](sync.md). Pause changes and let any pending requests expire. Keep the following inputs in a private directory outside the repository.

- `laptop.json` is the sync profile of an active device. `spare.json` belongs to a different, CA-valid device certificate that has **never been registered**. Both use the same HTTPS hostname on port 443 and identical server trust roots. Only the local lab uses `127.0.0.1` with a custom port.
- Each profile specifies `origin`, `cert` and `key`. Paths are relative to that profile. Use regular files, PEM certificates with the leaf first and an unencrypted private key owned by the caller (`chmod 600` on POSIX). Optional `ca` replaces system trust. Keep administrative credentials out of these profiles.
- `laptop-current.json` is the exact current snapshot previously accepted and saved by the trusted Rust client using `nagiori sync --once` after local review and initial acceptance. Use the original bytes including the final newline. **The checker reads this file and does not verify signatures itself.** Never substitute an unverified download. Creating the reference is separate and may update local state or report status.

From the repository root set `LAB` to that directory. Omit `--websocket` for polling-only deployments. Use a fresh evidence file for each run.

```sh
umask 077
LAB=/absolute/path/to/private-staging-inputs
python3 -I scripts/edge_check.py \
  --config "$LAB/laptop.json" --denied-config "$LAB/spare.json" \
  --snapshot "$LAB/laptop-current.json" --websocket > "$LAB/edge.json"
```

## Read the evidence

Accept only exit 0 and one JSON object with `result` equal to `pass` and every requested check present and true. A failure exits 1 and marks the first failed stage false. Later checks are absent. Missing output or an interrupted process provides no pass. Save the JSON, source revision and whether this was local or staging. Keep keys, profiles, URLs, response bodies and identifiers out of shared evidence.

| Stage | Pass condition |
|---|---|
| `inputs` | Both profiles load, use the same origin and CA, have different leaves and the reference contains a v3 manifest and lease. |
| `sync`, `snapshot` | Verified TLS 1.3 and client certificates, two HTTP 200s, SHA-256 ETags matching each body, an empty request queue and the expected snapshot tag and bytes. |
| `sync_conditional`, `snapshot_conditional` | Each GET with `If-None-Match` returns 304 with the same digest. |
| `sync_denied`, `snapshot_denied` | The spare receives an empty 403 without an ETag both with and without the known validator. A TLS failure, redirect or 304 fails the check. |
| `websocket`, `websocket_denied` | When requested, `/v1/events` returns a valid RFC 6455 upgrade for the member and 403 for the spare. |

One successful run uses eight HTTPS requests plus two optional upgrade requests. Budget for Worker invocations, D1 reads and a brief Durable Object connection if enabled. Billing depends on the deployment and plan. There are no automatic retries. A publication or queued request during the run can cause failure. Reconcile the signed reference and retry in a quiet window. Use the Rust publisher for staging. Other serializers may change whitespace and therefore the ETag, even with identical signatures.

This is partial evidence for T12 and T13. It does not exercise signature rejection, lease expiry, ACL enforcement, hint delivery, replay, live WebSocket revocation, polling during an outage or D1 recovery. Run those tests separately.
