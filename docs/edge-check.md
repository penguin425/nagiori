# Check a test control API with mTLS

**English** · [日本語](edge-check.ja.md)

Use `scripts/edge_check.py` from a trusted source checkout with Python 3.11+ and TLS 1.3. It checks a single authorized, dedicated test origin. It sends only GETs. It does not deploy, publish, send requests to peers, report status or change credentials. The optional revocation watch exchanges WebSocket control frames only.

## Rehearse locally

Start [`make dev`](development.md) and wait for `nagiori dev ready`. In a second terminal at the repository root, replace `LAB` with the private **Lab** directory from the banner. Run before sending connection requests or changing the network.

```sh
LAB=/absolute/path/to/lab
python3 -I scripts/edge_check.py \
  --config "$LAB/laptop.json" --denied-config "$LAB/spare.json" \
  --snapshot "$LAB/laptop-current.json" --websocket
```

The lab uses a temporary CA, loopback TLS and Miniflare. `make dev-test` runs both the baseline and a live revocation watch in a fresh lab. The lab Administrator disables the test device. This covers loopback behavior only.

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

## Watch a live API suspension

Use `--watch-revocation` only with a dedicated disposable member and permission to suspend it. This option includes `--websocket`. Stop other clients using the same identity. Use a fresh snapshot with more than three minutes remaining on the lease, current certificates and a synchronized clock. Keep the network quiet.

```sh
umask 077
LAB=/absolute/path/to/private-staging-inputs
python3 -I scripts/edge_check.py \
  --config "$LAB/laptop.json" --denied-config "$LAB/spare.json" \
  --snapshot "$LAB/laptop-current.json" --watch-revocation > "$LAB/revocation.json"
```

1. Wait for `READY Disable API access for the test device now.` on standard error. The checker first verifies an active socket by sending a masked Ping and requiring the matching Pong within ten seconds. If the signal never arrives, do not suspend the device.
2. In a separate [management console](management.md), verify the test member and choose **Disable API** as an authorized operator. **This disables all active API certificates for that device.** Do not use a production member. VPN membership and CA certificate status are separate.
3. Keep the checker running. It expects a policy Close within 120 seconds of the signal. An unexpected frame, a network error, a timeout or a successful reconnect fails the test. The checker sends no application messages and does not reactivate the credential.
4. Match the JSON result to the administrator's `device.disable` audit event in the private lab. The observation window includes operator response time. A policy Close can have other causes, so the report alone cannot establish who triggered it or the exact revocation delay.

## Read the evidence

Accept only exit 0 and one JSON object with `result` equal to `pass` and every requested check present and true. A failure exits 1 and marks the first failed stage false. Later checks are absent. Missing output or an interrupted process provides no pass. Save the JSON, source revision and whether this was local or staging. Keep keys, profiles, URLs, response bodies and identifiers out of shared evidence.

| Stage | Pass condition |
|---|---|
| `inputs` | Both profiles load, use the same origin and CA, have different leaves and the reference contains a v3 manifest and lease. |
| `sync`, `snapshot` | Verified TLS 1.3 and client certificates, two HTTP 200s, SHA-256 ETags matching each body, an empty request queue and the expected snapshot tag and bytes. |
| `sync_conditional`, `snapshot_conditional` | Each GET with `If-None-Match` returns 304 with the same digest. |
| `sync_denied`, `snapshot_denied` | The spare receives an empty 403 without an ETag both with and without the known validator. A TLS failure, redirect or 304 fails the check. |
| `websocket`, `websocket_denied` | When requested, `/v1/events` returns a valid RFC 6455 upgrade for the member and 403 for the spare. |
| `revocation_close` | The live channel responds to the Ping, then sends a valid unmasked Close with code 1008 before the deadline. |
| `revoked_sync`, `revoked_snapshot`, `revoked_reconnect` | Fresh TLS connections using the suspended identity receive an empty 403 without an ETag for both conditional GETs and the WebSocket reconnect. |

A successful baseline uses eight HTTPS requests plus two optional upgrade requests. The revocation watch uses 13 requests in all, excluding the separate management action. Budget for Worker invocations, D1 reads and a brief Durable Object connection if enabled. Billing depends on the deployment and plan. There are no automatic retries. A publication or queued request during the run can cause failure. Reconcile the signed reference and retry in a quiet window. Use the Rust publisher for staging. Other serializers may change whitespace and therefore the ETag, even with identical signatures.

This is partial evidence for T12 and T13. It does not exercise signature rejection, lease expiry, ACL enforcement, hint delivery, replay, CA-level revocation, polling during an outage or D1 recovery. Run those tests separately.
