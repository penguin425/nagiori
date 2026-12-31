// Offline G05 recovery ceremony. Never connect to D1, modify a source,
// shorten the reference or automatically unquarantine a network.
import { randomBytes } from "node:crypto";
import { lstatSync, mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { check, fields, hex, sha256 } from "../src/validation.js";
import { inspect, json, ownerFrom, text, verifyBody } from "./recovery-data.js";

const save = (file, data) => writeFileSync(file, data, { mode: 0o600, flag: "wx" });
const saveJSON = (file, value) => save(file, JSON.stringify(value, null, 2) + "\n");
const quote = value => "'" + value.replaceAll("'", "''") + "'";

function compare(actual, expected) {
  fields(expected, Object.keys(actual));
  fields(expected.hashes, Object.keys(actual.hashes));
  const differences = Object.keys(actual).filter(k => k !== "hashes" && actual[k] !== expected[k]);
  for (const key of Object.keys(actual.hashes)) {
    if (actual.hashes[key] !== expected.hashes[key]) differences.push(key);
  }
  if (differences.length) console.error("Reconcile before reopening service", differences.join(", "));
  check(!differences.length);
}

// D1 imports do not support explicit transaction statements. An INSTEAD OF
// trigger commits the seal and any verified same-manifest renewal together.
// Split the signed bytes below D1's statement limit. Never interpolate JSON
// into executable SQL or depend on Wrangler preserving its whitespace.
function sql(old, next, body) {
  const lines = ["-- Keep this network quarantined through the independent confirmation."];
  const id = next.seal.slice(0, 16);
  const stage = "recovery_payload_" + id, view = "recovery_apply_" + id;
  if (body) {
    lines.push(`CREATE TABLE ${stage}(id INTEGER PRIMARY KEY, part BLOB NOT NULL) STRICT;`);
    for (let i = 0; i < body.length; i += 32768) {
      const part = body.subarray(i, i + 32768).toString("hex");
      lines.push(`INSERT INTO ${stage} VALUES(${i},X'${part}');`);
    }
  }
  const previous = old.seal === null ? "NULL" : quote(old.seal);
  lines.push(`CREATE VIEW ${view} AS SELECT 1 AS singleton;`,
    `CREATE TRIGGER recovery_commit_${id} INSTEAD OF INSERT ON ${view} BEGIN`,
    `  SELECT RAISE(ABORT,'wrong recovery target') WHERE NOT EXISTS (`,
    `    SELECT 1 FROM tenant_identity t JOIN verified_snapshots s`,
    `      ON s.authority=t.authority AND s.network=t.network AND s.version=3`,
    `    WHERE t.singleton=1 AND t.organization=${quote(old.organization)} AND t.network=${quote(old.network)}`,
    `      AND t.origin=${quote(old.origin)} AND t.issuer_ski=${quote(old.issuer_ski)}`,
    `      AND t.authority=${quote(old.authority)} AND s.generation=${old.generation}`,
    `      AND s.manifest_hash=${quote(old.manifest_hash)} AND s.etag=${quote(old.etag)}`,
    `      AND s.lease_issued=${old.lease_issued} AND s.lease_expires=${old.lease_expires}`,
    `      AND (SELECT seal FROM recovery_seal WHERE singleton=1) IS ${previous}`,
    `      AND (SELECT coalesce(max(id),0) FROM management_audit)=${old.audit_id}`,
    `      AND EXISTS(SELECT 1 FROM admin_mfa WHERE singleton=1)=${Number(old.mfa)}`,
    `      AND unixepoch()>=${next.lease_issued} AND unixepoch()<${next.lease_expires});`);
  if (body) {
    lines.push(`  UPDATE verified_snapshots SET etag=${quote(next.etag)},`,
      `    lease_issued=${next.lease_issued},lease_expires=${next.lease_expires},`,
      `    body=(SELECT group_concat(part,'') FROM (SELECT part FROM ${stage} ORDER BY id))`,
      `    WHERE network=${quote(old.network)};`);
  }
  lines.push(`  INSERT INTO recovery_seal VALUES(1,${quote(next.seal)})`,
    "    ON CONFLICT(singleton) DO UPDATE SET seal=excluded.seal;",
    "END;", `INSERT INTO ${view} VALUES(1);`, `DROP VIEW ${view};`);
  if (body) lines.push(`DROP TABLE ${stage};`);
  return lines.join("\n") + "\n";
}

async function prepare(old, owner, checkpoint, dir, replacement) {
  compare(old, checkpoint);
  const next = { ...old, seal: randomBytes(32).toString("hex") };
  let body;
  if (replacement) {
    const raw = text(replacement, 1024 * 1024);
    const lease = await verifyBody(raw, old, owner);
    check(lease.generation === old.generation && lease.manifest_hash === old.manifest_hash
      && lease.lease_issued > old.lease_issued);
    Object.assign(next, { lease_issued: lease.lease_issued, lease_expires: lease.lease_expires, etag: lease.etag });
    body = Buffer.from(raw);
  }
  const plan = {
    checkpoint: await sha256(JSON.stringify(checkpoint)),
    seal: next.seal, lease_issued: next.lease_issued, lease_expires: next.lease_expires, etag: next.etag,
  };
  mkdirSync(dir, { mode: 0o700 });
  saveJSON(join(dir, "plan.json"), plan);
  save(join(dir, "apply.sql"), sql(old, next, body));
  console.log("Prepared a one-use SQL file. Keep the network quarantined and check a fresh export after applying it.");
}

async function confirm(actual, checkpoint, dir) {
  check(lstatSync(dir).isDirectory());
  const plan = json(join(dir, "plan.json"));
  fields(plan, ["checkpoint", "seal", "lease_issued", "lease_expires", "etag"]);
  check(plan.checkpoint === await sha256(JSON.stringify(checkpoint)));
  check(hex(plan.seal, 64) && plan.seal !== checkpoint.seal);
  // A changed ETag is legitimate only for a strictly newer, independently
  // verified lease on the same manifest after the old lease expired.
  const expected = { ...checkpoint, seal: plan.seal };
  if (plan.etag !== checkpoint.etag) {
    check(checkpoint.lease_expires <= Math.floor(Date.now() / 1000) && plan.lease_issued > checkpoint.lease_issued);
    Object.assign(expected, { lease_issued: plan.lease_issued, lease_expires: plan.lease_expires, etag: plan.etag });
  }
  check(plan.lease_issued === expected.lease_issued && plan.lease_expires === expected.lease_expires);
  compare(actual, expected);
  issue(actual, dir);
  console.log("Confirmed the sealed copy. Reconcile all later events independently before activating binding.txt.");
}

// After normal, independently verified operations, raise the external floors
// without changing D1. Never use this to bless an untrusted restore.
function advance(actual, prior, dir) {
  fields(prior, Object.keys(actual));
  fields(prior.hashes, Object.keys(actual.hashes));
  check(hex(actual.seal, 64) && ["version", "organization", "network", "origin", "authority", "issuer_ski", "seal"]
    .every(k => actual[k] === prior[k]));
  check(actual.hashes.schema === prior.hashes.schema && (!prior.mfa || actual.mfa));
  check(Number.isSafeInteger(prior.audit_id) && actual.audit_id >= prior.audit_id);
  check(actual.generation > prior.generation || (actual.generation === prior.generation
    && actual.manifest_hash === prior.manifest_hash && actual.lease_issued >= prior.lease_issued
    && (actual.lease_issued !== prior.lease_issued || actual.etag === prior.etag)));
  if (actual.audit_id === prior.audit_id) {
    check(actual.etag === prior.etag && ["management_audit", "clients", "administrators"]
      .every(k => actual.hashes[k] === prior.hashes[k]));
  }
  mkdirSync(dir, { mode: 0o700 });
  issue(actual, dir);
  console.log("Prepared updated floors. Verify the audit history and preserve the new checkpoint independently.");
}

function issue(actual, dir) {
  const { organization, network, origin, authority, issuer_ski, generation, manifest_hash,
    lease_issued, audit_id, seal, mfa } = actual;
  const binding = { version: 1, organization, network, origin, authority, issuer_ski,
    generation, manifest_hash, lease_issued, audit_id, seal, mfa };
  saveJSON(join(dir, "next-checkpoint.json"), actual);
  save(join(dir, "binding.txt"), JSON.stringify(binding));
}

try {
  const [action, path, keyFile, file, dir, renewal, ...rest] = process.argv.slice(2);
  check(["record", "check", "prepare", "confirm", "advance"].includes(action) && file && !rest.length);
  check(["prepare", "confirm", "advance"].includes(action) === Boolean(dir));
  check(!renewal || action === "prepare");
  const owner = await ownerFrom(keyFile);
  const actual = await inspect(path, owner, Boolean(renewal));
  check(actual.version === 2 || action === "check");
  if (action === "record") {
    saveJSON(file, actual);
    console.log("Recorded offline recovery checkpoint. Verify scope and generation independently.");
  } else if (action === "check") {
    compare(actual, json(file));
    console.log("Signed snapshot and recorded tables match the independent checkpoint.");
  } else if (action === "advance") {
    advance(actual, json(file), dir);
  } else if (action === "prepare") {
    await prepare(actual, owner, json(file), dir, renewal);
  } else {
    await confirm(actual, json(file), dir);
  }
} catch {
  console.error("Recovery check failed. Keep the service isolated.");
  console.error("Usage: node tools/recovery.js <record|check|prepare|confirm|advance> <copy.sqlite|export.sql> <owner-public.json> <checkpoint.json> [plan-dir [renewed-snapshot.json]]");
  process.exitCode = 1;
}
