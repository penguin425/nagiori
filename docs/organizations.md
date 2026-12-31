# Organizations and team access (G04)

**English** · [日本語](organizations.ja.md)

One Worker can serve up to 16 networks across organizations, subject to Cloudflare limits. Each network has its own hostname, D1 database, client certificate issuer, owner keys and management team. Two organizations can both have a network called `lab` with a node called `server`. Their credentials, invitations, settings, queues, quotas, reports and audit records stay separate.

**Before upgrading, apply [schema.sql](../control/schema.sql) to every database**, including existing single-network installations. Keep the original [sync configuration](sync.md) and an empty `tenant_identity` table for those installations. Use fresh databases for organization mode. There is no automatic conversion of existing memberships, revocations or replay history. Never repurpose a live database or clear its identity to recover access.

## Trust and isolation

1. Enforce TLS 1.3 and [client certificate validation](https://developers.cloudflare.com/ssl/client-certificates/) at each hostname. Restrict each host to its dedicated trusted issuer. Confirm that Cloudflare supplies the issuer's 20-byte key identifier in `request.cf.tlsClientAuth.certIssuerSKI`. An identifier alone cannot establish CA trust. Avoid accepting certificates from arbitrary tenant-controlled CAs.
2. The Worker checks the verified, unrevoked leaf, HTTPS origin and issuer identifier. Client headers cannot select an organization. The Worker compares the organization, network, origin, owner pin and issuer with `tenant_identity` in D1. A misplaced binding fails closed. Each optional WebSocket hub derives its ID from this identity and checks scope on wakeup.
3. Keep deployments and D1 administration under trusted platform control. Anyone with access to the shared code or bindings could affect every network. Use separate deployments for independent administrators. Cloudflare and D1 operators can see network metadata. Budget for a database identity check per request, management reads, optional reports and any Durable Objects.

## Prepare a fresh deployment

Use Node.js 24 and a private copy of `control/` from the source tree. Prepare an [initial v3 network](auto.md) for each entry. Keep the registry, generated files and test databases outside version control.

```sh
umask 077
cd control
npm ci --ignore-scripts
cp organizations.example.json registry.json
openssl x509 -in issuer.pem -noout -ext subjectKeyIdentifier
openssl x509 -in admin.pem -outform DER | openssl dgst -sha256
openssl x509 -in publisher.pem -outform DER | openssl dgst -sha256
```

Replace every placeholder in [the example](../control/organizations.example.json). Repeat the certificate checks per network. Verify fingerprints independently with their owners.

| Field | Value |
|---|---|
| `organization`, `network` | Unique pair. Each ID starts with an ASCII letter or digit and contains up to 63 letters, digits, dots, underscores or hyphens. |
| `origin` | Dedicated lowercase HTTPS origin such as `https://alpha.example.com`, without a port, trailing slash or path. |
| `database`, `database_id` | Unique binding such as `DB_ALPHA` and the lowercase UUID of a new D1 database. |
| `owner_keys` | Path relative to the registry to the verified public JSON. Only `public_key` and `pq_public_key` are accepted, with 64 and 5184 lowercase hex digits respectively. Use distinct Ed25519 and ML-DSA-87 keys for each network. |
| `min_generation` | Last independently confirmed generation, at least 1. |
| `issuer_ski` | Issuing CA's subject key identifier, 40 lowercase hex digits without separators. |
| `administrator`, `publisher` | Separate SHA-256 fingerprints of the DER leaf certificates, each 64 lowercase hex digits. |

Generate a new directory and check both alternatives. The following Wrangler commands only build bundles and use local D1 storage. Start with an empty storage path for each rehearsal.

```sh
node tools/organizations.js registry.json ./generated
for cfg in generated/wrangler.toml generated/wrangler.ws.toml; do
  npx wrangler@4.173.1 deploy --dry-run --config "$cfg" || exit 1
done
cfg=generated/wrangler.toml
for db in DB_ALPHA DB_BETA; do
  for file in schema.sql "generated/bootstrap-$db.sql"; do
    npx wrangler@4.173.1 d1 execute "$db" --local --persist-to ./rehearsal --config "$cfg" --file "$file" || exit 1
  done
  npx wrangler@4.173.1 d1 execute "$db" --local --persist-to ./rehearsal --config "$cfg" --command 'SELECT organization, network, origin FROM tenant_identity' || exit 1
done
```

Expect exactly one matching row per database. The generator creates `TENANTS` and separate `OWNER_KEYS_*` public pins. It rejects variables over 5 KiB. Keep the files in place. Do not combine the registry with legacy `DB`, `NETWORK_ID`, `OWNER_KEYS` or `MIN_GENERATION` bindings. Pick **one** configuration for the shared Worker named `nagiori-organizations`. The default uses polling. The WebSocket alternative adds Durable Objects.

For a controlled rollout, verify each database UUID and apply the schema followed by its matching bootstrap script once to the fresh database. This initializes the identity, administrator and publisher together. Follow [sync setup](sync.md) to register only the original nodes in their respective databases. Do not duplicate the publisher or manually insert applicants. Review host routes, CA settings and any MFA policy before exposing the service. Keep test handlers, preview URLs and `workers.dev` disabled. Verify both organizations with disposable identities first.

## Start and operate the consoles

Use separate machines and private [mTLS configurations](sync.md) for each role. The publisher first uploads the current signed configuration. The management API requires a live lease. An example administrator configuration follows.

```json
{
  "origin": "https://alpha.example.com",
  "cert": "admin.pem",
  "key": "admin.key",
  "ca": "server-ca.pem"
}
```

The optional `ca` verifies the server. Protect the private key with mode `0600` on Unix. Run each command with the corresponding identity. Stop a console before reusing its local state.

```sh
nagiori publish --state renew --config publisher.json
nagiori console --state renew --publisher-config publisher.json --organization alpha
```

```sh
nagiori console --operator-config admin.json --organization alpha --network lab --owner-keys alpha-owner-public.json
```

```sh
nagiori console --state owner --owner-origin https://alpha.example.com --outbox ./outbox
```

Open the loopback URL on the same computer. Protect the session fragment, use **Refresh** inside the page and close the console after use. Sessions expire after 30 minutes. Team sessions check the organization, network, pinned owner, certificate and role on each action. They need no owner or renewal state.

| Role | Allowed actions |
|---|---|
| Viewer | Read device, report and application summaries. |
| Operator | Viewer actions, download verified applications, reject pending applications and disable device API credentials. |
| Administrator | Operator actions, inspect the team and audit log, grant, change and retire other team certificates. |
| Publisher | Operator actions, inspect the team and audit log, publish signed snapshots and activate approved certificates. |
| Offline owner | Issue invitations, review permissions and sign membership changes in the [owner console](management.md). |

Under **Team access**, choose **Add access**, **Change role** or **Retire**. Verify the full fingerprint with the intended person and type it to confirm. The API checks the current administrator, generation, manifest hash and previous target role at the write. It forbids changing your own role or reusing retired certificates. Grant a second administrator access before rotating the first. Restart after a role change. Revoke compromised certificates with the CA as well.

The team list shows up to 128 certificates including up to 64 active entries. `GET /v1/admin` returns the latest 64 audit events to authorized roles. `POST /v1/role` takes `network`, `generation`, `manifest_hash`, `fingerprint`, `previous` (null for a grant) and `role`. `POST /v1/retire` requires the previous role and omits `role`. On a conflict refresh and review again.

The audit log records committed role changes, API stops, application rejections and activations, and publications in the same transaction as each change. D1 retains up to 4096 events per network. The history excludes denied attempts and can be modified by database administrators. Preserve an independent protected record for incident response. **Disabling API access cannot immediately invalidate existing VPN leases.** Complete [signed revocation](management.md) and check the remaining peers.

## Require MFA for management

MFA is off by default. In organization mode an external identity provider or trusted broker can require a fresh second factor for all management requests, including viewing, publication and activation. Plan for automated renewal and token refresh before enabling it. The offline owner and ordinary node sync use separate credentials.

- Configure a Worker binding named `MFA_` plus the database binding, for example `MFA_DB_ALPHA`. Its JSON string contains exactly `issuer` (the issuer's HTTPS URL) and `jwks` (a public JWK set with one to four pinned P-256 or RSA keys with unique `kid` values). Verify these keys independently. No keys are downloaded from the token. Allow overlap when rotating keys.
- Enable the matching flag in that network's D1 using the statement below. Setting only one side blocks management. Protect both settings against removal.

```sql
INSERT INTO admin_mfa(singleton) VALUES (1);
```

- Require the provider to authenticate the correct person and bind their token to the verified client certificate. Supply a signed compact `at+jwt` with `kid`, ES256 or RS256, exact `iss`, a single `aud` equal to the network origin, nonempty `sub`, `amr` containing `mfa`, and `cnf["x5t#S256"]` set to the unpadded base64url SHA-256 of the DER leaf ([RFC 8705](https://www.rfc-editor.org/rfc/rfc8705)). Require `auth_time` less than 300 seconds ago, `auth_time <= iat <= now < exp` and a token lifetime of at most 300 seconds.
- Add `"admin_token_file": "admin.jwt"` to each management or publisher configuration. A separate trusted client handles login and atomically refreshes that private file beside the configuration. Restrict it to the account running nagiori (Unix mode `0600`). The CLI rereads it for each management request. Never put tokens in the browser, logs or command arguments. A token can be reused with its bound certificate while valid. The certificate's existing role determines access.

## Track configuration and rehearse recovery (G05)

Add `"report_status": true` to a node's [sync configuration](sync.md) to enable reports. After local validation and acceptance, the node sends the exact quoted snapshot ETag in `snapshot_etag` to `POST /v1/applied`. Pending permission increases produce no report. Repeats with the same certificate and ETag preserve the first timestamp. A lease renewal makes an old report stale even at the same generation. Disabling the certificate removes its report. Missing reports mean unknown status. Reports cannot prove a live tunnel or extend a lease.

From the private `control/` copy, use consistent, quiescent SQLite copies of a scoped database. The tool opens them read-only. A trusted full Wrangler SQL export is also supported. For the independent Worker binding, quarantine procedure and expired leases, follow [network recovery](recovery.md). Record a trusted reference **before** an incident, protect it independently against replacement and check the restored copy while isolated.

```sh
node tools/recovery.js record ./trusted.sqlite ./alpha-owner-public.json ./checkpoint.json
node tools/recovery.js check ./restored.sqlite ./alpha-owner-public.json ./checkpoint.json
```

Expect exit code zero only for an exact match with a valid signed snapshot and current lease. The tool checks owner keys, membership, generation, ETag, schema, identity, clients, roles, MFA flag, audit, enrollment, queued notices and reports. Legitimate later changes also cause mismatches. It cannot detect changes made after the reference if both copies lack them. It performs no repair. Reconcile the latest generation, revocations, consumed invitations, replay histories and external policies with independent records before reopening. Follow [sync recovery](sync.md) for node state.

## Local verification

Run from the source root on Linux with Node.js 24, OpenSSL and Python 3. The last command also needs Python Playwright and Chromium.

```sh
cargo build --locked --features vendored-openssl
(cd control && npm ci --ignore-scripts && npm test)
python3 -B -u tests/organizations.py target/debug/nagiori
python3 -B -u tests/management_mfa.py target/debug/nagiori
python3 -B -u tests/organizations_ui.py target/debug/nagiori
```

T16 and T17 remain partial. Local tests cover matching names in two organizations, role changes and retirement, a test issuer, reports and offline recovery comparisons. Verify real Cloudflare mTLS metadata and routing, WebSocket hibernation, the production identity provider and live D1 recovery separately.
