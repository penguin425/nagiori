// T17. A restore must satisfy an independent Worker pin before serving any
// API call, notifying a hibernated socket or pruning scoped replay records.
import assert from "node:assert/strict";
import { createHash, randomBytes } from "node:crypto";
import { readFileSync } from "node:fs";
import { DatabaseSync } from "node:sqlite";
import test from "node:test";
import { resolveTenant, scheduledTenants } from "../src/tenants.js";
import worker, { NetworkEvents } from "../src/ws.js";
import { d1 } from "./d1.js";
import { fixture, ownerPin, signLease } from "./fixtures.js";

const schema = readFileSync(new URL("../schema.sql", import.meta.url), "utf8");
const hash = s => createHash("sha256").update(s).digest("hex");
const alpha = { organization: "alpha", network: "lab", origin: "https://alpha.invalid",
  database: "DB_ALPHA", issuer_ski: "a".repeat(40), min_generation: 1, owner_keys: ownerPin };
const beta = { ...alpha, organization: "beta", origin: "https://beta.invalid",
  database: "DB_BETA", issuer_ski: "b".repeat(40), owner_keys: Buffer.alloc(2624, 42).toString("base64") };

function setup(t, copy) {
  const env = { TENANTS: JSON.stringify([alpha, beta]),
    EVENTS: { idFromName: name => ({ name, equals: other => name === other.name }) } };
  const { document } = copy ?? fixture(3);
  const { generation, manifest_hash, issued, expires } = document.lease;
  function database(route) {
    const sql = new DatabaseSync(":memory:");
    t.after(() => sql.close());
    sql.exec(schema);
    const authority = hash(route.owner_keys);
    sql.prepare("INSERT INTO tenant_identity VALUES(1,?,?,?,?,?)")
      .run(route.organization, route.network, route.origin, authority, route.issuer_ski);
    sql.prepare("INSERT INTO clients VALUES(?,'node','server',1),(?,'publisher',NULL,1)")
      .run(hash("node"), hash("publisher"));
    sql.prepare("INSERT INTO administrators VALUES(?,'administrator',1)").run(hash("admin"));
    sql.exec("INSERT INTO verified_notices VALUES('lab',1,'hash','admin','server','old',0,'{}')");
    env[route.database] = d1(sql);
    return sql;
  }
  const sql = database(alpha), other = database(beta);
  const body = JSON.stringify(document);
  sql.prepare(`INSERT INTO verified_snapshots VALUES(?,'lab',3,?,?,?,?,?,'["admin","server"]',?)`)
    .run(hash(ownerPin), generation, manifest_hash, issued, expires, '"' + hash(body) + '"', body);
  sql.prepare(`INSERT INTO management_audit VALUES
    (7,'alpha','lab',?,unixepoch(),?,'publisher','snapshot.publish',?)`)
    .run(hash(ownerPin), hash("publisher"), String(generation));
  const pin = { version: 1, organization: alpha.organization, network: alpha.network, origin: alpha.origin,
    issuer_ski: alpha.issuer_ski, authority: hash(ownerPin), generation, manifest_hash,
    lease_issued: issued, audit_id: 7, mfa: false, seal: copy?.pin.seal ?? randomBytes(32).toString("hex") };
  sql.prepare("INSERT INTO recovery_seal VALUES(1,?)").run(pin.seal);
  env.RECOVERY_DB_ALPHA = JSON.stringify(pin);
  function request(name = "node", path = "snapshot", data) {
    const req = new Request(alpha.origin + "/v1/" + path, {
      method: data ? "POST" : "GET", body: JSON.stringify(data),
      headers: { "If-None-Match": '"unknown"', "X-Recovery": "open" },
    });
    req.cf = { tlsClientAuth: { certVerified: "SUCCESS", certPresented: "1", certRevoked: "0",
      certIssuerSKI: alpha.issuer_ski, certFingerprintSHA256: hash(name) } };
    return req;
  }
  const call = (...args) => worker.fetch(request(...args), env, { waitUntil() {} });
  return { env, sql, other, pin, request, call, document };
}

async function denied(response) {
  const r = await response;
  assert.equal(r.status, 503);
  assert.equal(r.headers.has("etag"), false);
  assert.equal(r.headers.get("cache-control"), "private, no-store");
  assert.equal(await r.text(), "");
}

test("G05 quarantine blocks every role and bypasses the isolated D1 during the cron sweep", async t => {
  const { env, sql, other, call, document } = setup(t);
  assert.equal((await call()).status, 200);
  assert.equal((await call("admin", "admin")).status, 200);
  const accesses = t.mock.method(env.DB_ALPHA, "prepare");
  env.RECOVERY_DB_ALPHA = "quarantine";
  for (const path of ["snapshot", "sync", "events", "me", "joins/id", "admin"]) {
    await denied(call("admin", path));
  }
  for (const path of ["joins", "disable", "role", "retire", "reject", "requests", "enroll", "applied"]) {
    await denied(call("admin", path, {}));
  }
  await denied(call("publisher", "publish", document));
  await denied(call());
  await worker.scheduled({}, env);
  assert.equal(accesses.mock.callCount(), 0);
  const count = db => db.prepare("SELECT count(*) n FROM verified_notices").get().n;
  assert.equal(count(sql), 1);
  assert.equal(count(other), 0);
  env.RECOVERY_DB_BETA = "quarantine";
  assert.deepEqual(await scheduledTenants(env), []);
});

test("G05 misplaced, malformed, partial and obsolete seals cannot open the service", async t => {
  const { env, sql, pin, call } = setup(t);
  const valid = env.RECOVERY_DB_ALPHA;
  for (const change of [
    { extra: true }, { version: 2 }, { network: "other" }, { organization: "beta" },
    { origin: beta.origin }, { authority: hash(beta.owner_keys) }, { issuer_ski: beta.issuer_ski },
    { seal: hash("previous") }, { seal: undefined }, { mfa: 0 }, { generation: 0 },
    { lease_issued: -1 }, { audit_id: 1.5 }, { manifest_hash: "invalid" },
  ]) {
    env.RECOVERY_DB_ALPHA = JSON.stringify({ ...pin, ...change });
    await denied(call());
  }
  for (const value of [null, false, "", "quarantine ", valid + " ".repeat(5120),
    valid.replace('"version":', '"version":2,"version":')]) {
    env.RECOVERY_DB_ALPHA = value;
    await denied(call());
  }
  delete env.RECOVERY_DB_ALPHA;
  await denied(call());
  sql.exec("DELETE FROM recovery_seal");
  assert.equal((await call()).status, 200);
  env.RECOVERY_DB_ALPH = "quarantine";
  await denied(call());
  delete env.RECOVERY_DB_ALPH;
  env.RECOVERY_DB_ALPHA = valid;
  await denied(call());
  await assert.rejects(worker.scheduled({}, env), { status: 503 });
});

test("G05 scoped audit, generation, lease and MFA floors stop stale copies before reading credentials", async t => {
  const { env, sql, pin, request, call } = setup(t);
  assert.equal((await resolveTenant(env, request())).MIN_GENERATION, pin.generation);
  for (const operation of [
    "DELETE FROM verified_snapshots", "UPDATE verified_snapshots SET generation=2",
    "UPDATE verified_snapshots SET lease_issued=lease_issued-1",
    "UPDATE verified_snapshots SET manifest_hash='other'",
    "UPDATE verified_snapshots SET authority='other'",
    "UPDATE management_audit SET id=6", "UPDATE management_audit SET organization='beta'",
    "DELETE FROM management_audit", "DELETE FROM recovery_seal",
  ]) {
    sql.exec("BEGIN; " + operation);
    await denied(call("admin", "admin"));
    await denied(call());
    await assert.rejects(scheduledTenants(env), { status: 503 });
    sql.exec("ROLLBACK");
  }
  env.RECOVERY_DB_ALPHA = JSON.stringify({ ...pin, mfa: true });
  await denied(call());
  sql.exec("INSERT INTO admin_mfa VALUES(1)");
  assert.equal((await call()).status, 200);
  // Until the separate provider binding is configured, management stays closed.
  await denied(call("admin", "admin"));
});

test("G05 a pinned network can renew expired leases, advance and disable credentials", async t => {
  const { sql, call, document } = setup(t);
  sql.exec("UPDATE verified_snapshots SET lease_expires=unixepoch()-1");
  document.lease.issued++;
  signLease(document.lease);
  assert.equal((await call("publisher", "publish", document)).status, 204);
  assert.equal((await call()).status, 200);
  const next = fixture(4).document;
  assert.equal((await call("publisher", "publish", next)).status, 204);
  const { network, generation, manifest_hash } = next.lease;
  assert.equal((await call("admin", "disable", { network, generation, manifest_hash, node: "server" })).status, 204);
  assert.equal((await call()).status, 403);
  assert.equal((await call("admin", "admin")).status, 200);
});

test("G05 restoring a pre-retirement database fails even with an identical signed lease", async t => {
  const current = setup(t), old = setup(t, current);
  const { env, sql, pin, call } = current;
  const { network, generation, manifest_hash } = pin;
  for (const db of [sql, old.sql]) {
    db.prepare("INSERT INTO administrators VALUES(?,'operator',1)").run(hash("operator"));
  }
  assert.equal((await old.call("operator", "admin")).status, 200);
  assert.equal((await old.call()).status, 200);
  assert.equal((await call("admin", "retire", {
    network, generation, manifest_hash, fingerprint: hash("operator"), previous: "operator",
  })).status, 204);
  assert.equal((await call("admin", "disable", { network, generation, manifest_hash, node: "server" })).status, 204);
  env.RECOVERY_DB_ALPHA = JSON.stringify({ ...pin, audit_id: pin.audit_id + 2 });
  assert.equal((await call()).status, 403);
  assert.equal((await call("operator", "admin")).status, 403);
  env.DB_ALPHA = old.env.DB_ALPHA;
  await denied(call());
  await denied(call("operator", "admin"));
});

test("G05 hibernated sockets close without a hint after quarantine or seal rollback", async t => {
  const { env, sql, request } = setup(t);
  const { scope } = await resolveTenant(env, request());
  const id = env.EVENTS.idFromName(scope.hub);
  let closed, hints = 0;
  const ws = { close(code) { closed = code; }, send() { hints++; },
    deserializeAttachment: () => ({ node: "server", fingerprint: hash("node"),
      deadline: Date.now() + 60000, scope: scope.hub }) };
  const wake = () => new NetworkEvents({ id, getWebSockets: () => [ws] }, env);
  const hint = () => wake().fetch(new Request("https://internal/sync", { method: "POST" }));
  await hint();
  assert.equal(hints, 1);
  sql.exec("DELETE FROM recovery_seal");
  await hint();
  assert.equal(closed, 1008);
  closed = undefined;
  env.RECOVERY_DB_ALPHA = "quarantine";
  await wake().alarm();
  assert.equal(closed, 1008);
  assert.equal(hints, 1);
});

test("G05 legacy mode cannot hide a seal by clearing the tenant identity", async t => {
  const { env, sql, request } = setup(t);
  const legacy = { DB: env.DB_ALPHA, NETWORK_ID: "lab", MIN_GENERATION: 1, OWNER_KEYS: ownerPin };
  sql.exec("DELETE FROM tenant_identity");
  await assert.rejects(resolveTenant(legacy, request()), { status: 503 });
  sql.exec("DELETE FROM recovery_seal");
  assert.equal((await resolveTenant(legacy, request())).scope, null);
  legacy.RECOVERY_DB_ALPHA = "quarantine";
  await assert.rejects(resolveTenant(legacy, request()), { status: 503 });
});
