# Quarantine and recover a network (G05, T17)

**English** · [日本語](recovery.ja.md)

Use this procedure for [organization mode](organizations.md) with the matching Worker and D1 schema. **Keep the network isolated until every independent check succeeds.** The tool can compare a restore with an exact checkpoint and prepare a new database marker. It cannot reconstruct missing decisions, revoke existing VPN leases, repair an untrusted host or perform Cloudflare Time Travel.

## Rehearse without a Cloudflare account

Use a private source checkout on Linux with Node.js 24.22 or later in the 24.x series. The lockfile pins Wrangler 4.173.1. The rehearsal uses synthetic credentials and local D1 databases in a private temporary directory and removes them when it exits.

```sh
umask 077
cd control
npm ci --include=dev --ignore-scripts
npm test
npm run test:d1
```

Expect exit 0 and four `PASS` lines. The test exports a database and records an independent checkpoint. Two fresh imports simulate a reactivated certificate and a lost record of a spent invitation. Both must fail before any recovery plan is created. A third import must match the checkpoint, accept a new seal and pass a second export check. The final test renews an expired lease across multiple SQL statements. Keep only the status lines with the tested revision. Live Time Travel remains untested. Node tests additionally cover stale copies, missing decisions, wrong networks, blocked WebSocket notifications, rejection of unsafe SQL and independent operation of a second network.

## 1. Preserve a trusted checkpoint

Reapply [schema.sql](../control/schema.sql) before upgrading **all** Workers, even single-network installations. Leave `recovery_seal` empty until the first controlled rehearsal. The server reads this table on each request. A database with a seal needs a matching external pin. A legacy single-network Worker cannot use these bindings.

Use a consistent, independently verified capture of the exact database revision you intend to recover. Pause writes while capturing it. Preserve the D1 bookmark and time separately. Use a complete [Wrangler D1 export](https://developers.cloudflare.com/d1/best-practices/import-export-data/) named `trusted.sql` or a quiescent SQLite copy including all committed data. Never copy the main file alone during WAL writes. Run from the private `control/` directory.

```sh
node tools/recovery.js record trusted.sql alpha-owner-public.json checkpoint.json
node tools/recovery.js check trusted.sql alpha-owner-public.json checkpoint.json
```

Only the current signed v3 snapshot and an unexpired lease can create a checkpoint. The CLI checks both signatures, owner pins, membership and the ETag, then records the network identity, lease, audit position, MFA state, seal and hashes of the schema and scoped tables. SQL input must be a trusted UTF-8 full export up to 64 MiB. It loads into restricted in-memory SQLite. Unsupported commands or schema differences stop the process. A raw database opens read-only. Old version 1 checkpoints support `check` only against pre-seal copies.

Store the checkpoint, owner public keys and current Worker bindings independently of D1, with access controls and tamper protection. The checkpoint has no built-in signature. Keep all dumps, plans, database identifiers and recovery evidence out of logs and Git. A checkpoint only covers its capture time. Keep separate records of later approvals, revocations, consumed invitations, audit events and replay history.

## 2. Quarantine before any restore

1. For binding `DB_ALPHA` set the **Worker** variable `RECOVERY_DB_ALPHA` to the literal string `quarantine`. Keep all other network settings intact. Wait for every active deployment to use it, drain requests and check that a valid client receives HTTP 503 without data. Verify a second network still works. If uncertain, isolate the affected host at the edge.
2. The Worker blocks that network's API requests, skips scheduled cleanup and closes existing notification sockets when rechecked. Account for pending requests and delayed alarms. Peers can continue forwarding under existing signed leases. Use separate containment for lost devices.
3. Preserve the incident state before a controlled [D1 restoration](https://developers.cloudflare.com/d1/reference/time-travel/). Confirm the UUID, hostname, issuer, generation floor, owner and recovery point against independent evidence. Capture the restored database as `restored.sql` while still isolated. Never record this unverified restore as the trusted checkpoint.

## 3. Prepare one change

For a live lease, require an exact match before proceeding.

```sh
node tools/recovery.js check restored.sql alpha-owner-public.json checkpoint.json
node tools/recovery.js prepare restored.sql alpha-owner-public.json checkpoint.json plan
```

**Expired lease only.** The ordinary check rejects expiry. If the same manifest is still authorized and valid, have the trusted renewal authority issue a fresh signed snapshot. Keep signing keys on the renewal host.

```sh
nagiori renew --state renew --manifest manifest.json --ttl 3600 --out renewed.json
```

Transfer only the signed snapshot securely. Use this command in place of both live-lease commands.

```sh
node tools/recovery.js prepare restored.sql alpha-owner-public.json checkpoint.json plan renewed.json
```

This path verifies the expired original at its signed issue time against the exact trusted checkpoint. It requires a currently valid, strictly newer lease for the same generation and manifest hash. Stop if the manifest expired, credentials were compromised or a later membership decision exists. Reconcile the latest authorized network separately. Never change a timestamp by hand.

## 4. Apply while isolated and verify a new export

`prepare` creates a new private directory with `plan.json` and a scoped one-use `apply.sql`. Check the reviewed database, identity, checkpoint and file integrity again. A fresh random 32-byte marker and any approved renewal are committed together. Treat failed imports as incomplete. Setup objects may remain after a failure. Recreate the isolated rehearsal from a clean verified copy.

The commands below **modify only a local rehearsal database**. Use the same Wrangler configuration and default storage from which `restored.sql` was exported. For a separate remote procedure, apply only the reviewed SQL through authorized D1 tooling, then obtain a fresh export of that same database. Never mix local and remote evidence.

```sh
cfg=generated/wrangler.toml
npx wrangler@4.173.1 d1 execute DB_ALPHA --config "$cfg" --local --file plan/apply.sql
npx wrangler@4.173.1 d1 export DB_ALPHA --config "$cfg" --local --output after.sql
node tools/recovery.js confirm after.sql alpha-owner-public.json checkpoint.json plan
node tools/recovery.js check after.sql alpha-owner-public.json plan/next-checkpoint.json
```

Only a verified second copy produces `plan/binding.txt` and `plan/next-checkpoint.json`. Any unrelated change, including reporting or queue cleanup, requires investigation. On success independently reconcile **every change since capture**. Verify CA revocations, MFA, the latest authorized generation, pending decisions and both node replay history files. Follow [sync recovery](sync.md#upgrade-and-recovery) for lost local state. Resolve discrepancies before reopening.

Replace `quarantine` with the exact single-line contents of `binding.txt` in the same Worker binding. Keep the new checkpoint independently protected. Check a permitted read, denial for a retired certificate, the audit log, a new sync and optional device reports. Confirm WebSocket recovery and polling fallback. Keep times, hashes, decisions and redacted results with the incident record.

## 5. Advance protection after normal changes

On a **known-good operating database** capture a new consistent `current.sql` after sensitive changes such as credential retirement. Validate the operational history independently. Use the most recent protected checkpoint.

```sh
node tools/recovery.js advance current.sql alpha-owner-public.json plan/next-checkpoint.json updated
```

This writes a new binding and checkpoint without modifying D1. Install the new binding and retain the new checkpoint. The command rejects changed scope or seal, reduced generation or audit position, conflicting same-generation identity, or weaker pinned MFA. Never use `advance` to accept a mismatched restore.

The Worker compares the seal and minimum generation, manifest hash and lease issue time for that generation, audit position and MFA requirement. It cannot detect every change after the last pin, a rewritten history with a matching counter or compromise of both D1 and the Worker. Exact comparisons and trusted independent records remain necessary. T17 still requires a real controlled restore and verification on the remaining devices.
