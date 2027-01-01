# Changelog

## [0.5.0-rc.3](https://github.com/penguin425/nagiori/releases/tag/v0.5.0-rc.3)

- Use [`--watch-revocation`](docs/edge-check.md) to observe an existing notification channel during an administrator's suspension of a disposable API credential. Confirm that conditional polling and reconnection are denied.
- Rehearse [live policy enforcement](docs/sync.md) on three isolated Linux nodes while the WebSocket is disconnected and reconnects are blocked.
- Add [double NAT](docs/traversal.md) to the isolated discovery and direct rekey tests. Verify both port translations and return paths.
- Exercise normal and forced shutdown of a real desktop tunnel in a separate [disposable VM lab](docs/platform-check.md). The lab tests the published rc.2 binaries.
- The wire protocol, signed configuration format and D1 schema remain unchanged.

## [0.5.0-rc.2](https://github.com/penguin425/nagiori/releases/tag/v0.5.0-rc.2)

- Check an authorized [staging API](docs/edge-check.md) against a locally verified snapshot. `make dev-test` runs the same checks over loopback mTLS and tests loss of access after revocation.
- Rehearse [recovery](docs/recovery.md) on fresh local D1 databases. Two incomplete restores must fail before any activation plan can be issued.
- Use [`nat-check --redact`](docs/traversal.md) to share the type of path and provisional reachability without publishing device names or addresses. The default output stays compatible.
- Run [direct path and rekey tests](docs/direct.md) in isolated Linux namespaces. The summary distinguishes missing prerequisites from failed checks.
- Verify all three demo plans and compare host routing before and after each [native preflight](docs/platform-check.md) on the four build targets.
- Pin Wrangler for the D1 rehearsal and update the direct and Miniflare copies of `ws` to 8.23.4. The VPN protocol and D1 schema are unchanged.

## [0.5.0-rc.1](https://github.com/penguin425/nagiori/releases/tag/v0.5.0-rc.1)

**Release candidate for isolated testing.** This version adds a complete local enrollment demo and opt-in experiments for connecting peers behind IPv4 NAT. The v3 key exchange and authentication design still needs independent review.

### Try it

Use the [source checkout for this tag](https://github.com/penguin425/nagiori/tree/v0.5.0-rc.1) and follow the [local development guide](docs/development.md). Run `make dev` to start a disposable Worker, D1 database, WebSocket hub and five management consoles. Open the Administrator URL privately. Try approving `tablet` with the Owner and Publisher consoles. Press Ctrl+C to remove the lab. The demo needs no Cloudflare account and creates no VPN interface.

### Devices and administration

- Issue [single-use invitations](docs/enrollment.md), verify device key ownership, review access and sign enrollment offline. Publishing the signed change and activating the device certificate are separate steps.
- [Manage devices](docs/management.md) with separate Owner, Publisher, Administrator, Operator and Viewer roles. Disable API access immediately and sign a removal to revoke VPN membership.
- Isolate [organizations](docs/organizations.md) by hostname, certificate issuer, owner keys and database. Inspect management events and opt-in device receipts. Use independent [recovery checkpoints](docs/recovery.md) to check restored state.
- Verify signed publications, connection requests and the first matching ACL before accepting queued work. Bound WebSocket lifetimes and retain conditional polling if notifications fail.

### Connectivity

- Test [UDP reachability](docs/traversal.md) and [direct key exchange](docs/direct.md) for one selected peer pair behind compatible IPv4 NATs. The observer is needed for discovery. Direct mode requires bidirectional UDP and has no relay fallback.
- Inspect [path quality and MTU](docs/paths.md), select a signed routing policy and try adaptive switching or an authorized peer relay. Peer relaying still uses the deployment's control relay for key exchange. Experimental adaptive FEC requires opt-in at both endpoints.

### Upgrading from 0.4.1

1. Read the [migration and recovery procedure](docs/sync.md#upgrade-and-recovery) before switching the Worker. Back up the database and retain independent records of owner keys, generations, revocations and replay state. Apply the RC schema to every D1 database. Start organization mode with fresh databases.
2. Republish a verified snapshot and test both allowed and disabled credentials before reconnecting clients. Upgrade the Worker, renewal tools and clients before enabling new path policy payloads. Older clients reject those payloads.
3. [Verify the publisher and checksums](docs/release-verification.md) before extracting platform archives. Windows still requires a separately installed signed Wintun DLL.

### Validation limits

See the [verification record](docs/verification.md) for the scope of local tests. Live Cloudflare restore and edge behavior, real-world NAT coverage, sustained traffic and physical Windows and macOS tunnel recovery remain open. GitHub-generated source downloads are outside the platform artifact attestation.

[日本語の概要](README.ja.md) · [移行手順](docs/sync.ja.md#更新と復旧) · [ローカル環境](docs/development.ja.md) · [配布物の検証](docs/release-verification.ja.md)
