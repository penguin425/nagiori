// T16. Each import derives independent owner, renewal and device keys.
// The two networks deliberately use the same IDs, addresses and request IDs.
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { DatabaseSync } from "node:sqlite";
import test from "node:test";
import worker from "../src/worker.js";
import { d1 } from "./d1.js";
import * as north from "./fixtures.js?north";
import * as south from "./fixtures.js?south";

const hash = text => createHash("sha256").update(text).digest("hex");
const request_id = "8".repeat(32);

async function setup(t) {
  const env = {};
  const routes = [];
  function tenant(organization, fixtures, issuer) {
    const sql = new DatabaseSync(":memory:");
    t.after(() => sql.close());
    sql.exec(readFileSync(new URL("../schema.sql", import.meta.url), "utf8"));
    const origin = "https://" + organization + ".invalid";
    const authority = hash(fixtures.ownerPin);
    const database = "DB_" + organization.toUpperCase();
    const db = env[database] = d1(sql);
    routes.push({ organization, network: "lab", origin, database, owner_keys: fixtures.ownerPin,
      min_generation: 1, issuer_ski: issuer });
    sql.prepare(`INSERT INTO tenant_identity(singleton,organization,network,origin,authority,issuer_ski)
      VALUES(1,?,'lab',?,?,?)`).run(organization, origin, authority, issuer);
    const cert = name => hash(organization + "/" + name);
    for (const name of ["admin", "server"]) {
      sql.prepare("INSERT INTO clients(fingerprint,role,node_id) VALUES (?,'node',?)").run(cert(name), name);
    }
    sql.prepare("INSERT INTO clients(fingerprint,role) VALUES (?,'publisher')").run(cert("publisher"));
    for (const role of ["administrator", "operator", "viewer"]) {
      sql.prepare("INSERT INTO administrators(fingerprint,role) VALUES (?,?)").run(cert(role), role);
    }
    const { document, item } = fixtures.pathFixture(2, () => {});
    const { network, generation, manifest_hash } = document.lease;
    const base = { network, generation, manifest_hash };
    const join = fixtures.joinFixture(document, cert("tablet"), { invite: { origin }, request_id });
    async function call(name, path, data, { headers, ca = issuer, fingerprint = cert(name) } = {}) {
      const req = new Request(origin + "/v1/" + path, {
        method: data === undefined ? "GET" : "POST", body: JSON.stringify(data), headers,
      });
      req.cf = { tlsClientAuth: {
        certVerified: "SUCCESS", certPresented: "1", certRevoked: "0",
        certIssuerSKI: ca, certFingerprintSHA256: fingerprint,
        certNotAfter: new Date(Date.now() + 60000).toUTCString(),
      } };
      return worker.fetch(req, env, { waitUntil() {} });
    }
    async function summary(name = "administrator") {
      const result = await call(name, "admin");
      assert.equal(result.status, 200);
      assert.equal(result.headers.get("cache-control"), "private, no-store");
      return result.json();
    }
    return { call, summary, cert, issuer, authority, sql, db, base, document, item, join, fixtures };
  }
  const a = tenant("north", north, "a".repeat(40));
  const b = tenant("south", south, "b".repeat(40));
  env.TENANTS = JSON.stringify(routes);
  for (const s of [a, b]) assert.equal((await s.call("publisher", "publish", s.document)).status, 204);
  return { a, b };
}

test("G04 host, issuer, device and owner must agree before conditional reads or writes", async t => {
  const { a, b } = await setup(t);
  const tag = (await a.call("admin", "snapshot")).headers.get("etag");
  for (const route of ["snapshot", "sync", "events", "admin", "me"]) {
    // Even a valid local leaf identifier cannot authorize the wrong issuer.
    const headers = { "If-None-Match": tag, "X-Organization": "north", "X-Network": "lab",
      "Cf-Cert-Issuer-SKI": a.issuer };
    const r = await a.call("admin", route, undefined, { ca: b.issuer, headers });
    assert.equal(r.status, 403);
    assert.equal(r.headers.has("etag"), false);
    assert.equal(await r.text(), "");
  }
  assert.equal((await b.call("admin", "snapshot", undefined, { fingerprint: a.cert("admin") })).status, 403);
  const read = await b.call("admin", "snapshot", undefined, { headers: { "If-None-Match": tag } });
  assert.equal(read.status, 200);
  assert.notEqual(read.headers.get("etag"), tag);
  assert.equal((await read.json()).lease.manifest_hash, b.base.manifest_hash);
  assert.notEqual(a.base.manifest_hash, b.base.manifest_hash);
  assert.equal((await b.call("publisher", "publish", a.document)).status, 403);
  assert.equal((await b.summary()).manifest_hash, b.base.manifest_hash);
  assert.equal((await b.call("publisher", "publish", b.document, { ca: a.issuer })).status, 403);
});

test("G04 equal notice IDs, quotas, conditional inbox reads and revocations are independent", async t => {
  const { a, b } = await setup(t);
  const sync = (s, headers) => s.call("server", "sync", undefined, { headers });
  const untouched = (await sync(b)).headers.get("etag");
  for (let n = 0; n < 5; n++) {
    const item = a.fixtures.signNotice({ ...a.item, id: String(n).repeat(32) });
    assert.equal((await a.call("admin", "requests", item)).status, n < 4 ? 204 : 429);
  }
  assert.equal((await sync(b, { "If-None-Match": untouched })).status, 304);
  assert.equal((await b.call("admin", "requests", a.item)).status, 409);
  assert.equal((await b.call("admin", "requests", b.item)).status, 204);
  assert.equal((await (await sync(a)).json()).requests.length, 4);
  assert.deepEqual((await (await sync(b)).json()).requests, [b.item]);
  assert.equal((await a.call("operator", "disable", { ...b.base, node: "admin" })).status, 409);
  assert.equal((await a.call("operator", "disable", { ...a.base, node: "admin" })).status, 204);
  assert.equal((await a.call("admin", "snapshot")).status, 403);
  assert.equal((await b.call("admin", "snapshot")).status, 200);
  assert.deepEqual((await (await sync(a)).json()).requests, []);
  assert.deepEqual((await (await sync(b)).json()).requests, [b.item]);
  assert.ok((await a.summary()).audit.some(e => e.action === "device.disable" && e.actor === a.cert("operator")));
  assert.ok(!(await b.summary()).audit.some(e => e.action === "device.disable"));
});

test("G04 overlapping enrollment IDs can be rejected and activated independently", async t => {
  const { a, b } = await setup(t);
  assert.equal((await b.call("tablet", "joins", a.join.submission)).status, 403);
  for (const s of [a, b]) {
    assert.equal((await s.call("tablet", "joins", s.join.submission)).status, 204);
    assert.equal((await s.call("tablet", "snapshot")).status, 403);
    assert.equal((await s.call("tablet", "admin")).status, 403);
    const pending = await s.summary("viewer");
    assert.equal(pending.pending[0].fingerprint, s.join.fingerprint);
    assert.equal((await s.call("viewer", "joins/" + request_id)).status, 403);
    assert.equal((await s.call("viewer", "reject", { request_id })).status, 403);
    const app = await s.call("operator", "joins/" + request_id);
    assert.equal(app.status, 200);
    assert.equal((await app.json()).certificate, s.cert("tablet"));
    const overlap = { ...s.base, fingerprint: s.cert("tablet"), previous: null, role: "viewer" };
    assert.equal((await s.call("administrator", "role", overlap)).status, 409);
  }
  assert.equal((await a.call("operator", "reject", { request_id })).status, 204);
  assert.equal((await (await a.call("tablet", "me")).json()).status, "rejected");
  assert.equal((await (await b.call("tablet", "me")).json()).status, "pending");
  const next = b.join.snapshot();
  const grant = b.join.approval(next);
  assert.equal((await b.call("publisher", "publish", next)).status, 204);
  assert.equal((await b.call("operator", "reject", { request_id })).status, 409);
  for (const role of ["viewer", "operator", "administrator"]) {
    assert.equal((await b.call(role, "enroll", grant)).status, 403);
  }
  assert.equal((await b.call("publisher", "enroll", grant)).status, 204);
  assert.equal((await b.call("tablet", "snapshot")).status, 200);
  assert.equal((await a.call("tablet", "snapshot")).status, 403);
  assert.ok((await a.summary()).audit.some(e => e.action === "application.reject"));
  assert.ok((await b.summary()).audit.some(e => e.action === "application.approve"));
});

test("G04 least privilege, guarded role transitions and permanent retirement", async t => {
  const { a, b } = await setup(t);
  const create = { ...a.base, fingerprint: a.cert("new"), previous: null, role: "viewer" };
  for (const name of ["publisher", "administrator", "operator", "viewer"]) {
    const data = await a.summary(name);
    assert.equal(data.organization, "north");
    assert.equal(data.authority, a.authority);
    assert.equal(data.actor, a.cert(name));
    assert.equal(data.role, name);
    if (name === "operator" || name === "viewer") {
      assert.deepEqual(data.admins, []);
      assert.deepEqual(data.audit, []);
    } else {
      assert.equal(data.admins.length, 3);
      assert.ok(data.audit.some(e => e.action === "snapshot.publish"));
    }
    if (name !== "administrator") assert.equal((await a.call(name, "role", create)).status, 403);
    if (name !== "publisher") assert.equal((await a.call(name, "publish", a.document)).status, 403);
    for (const path of ["snapshot", "sync", "events"]) assert.equal((await a.call(name, path)).status, 403);
  }
  const role = patch => a.call("administrator", "role", { ...create, ...patch });
  assert.equal((await a.call("viewer", "disable", { ...a.base, node: "server" })).status, 403);
  assert.equal((await role({ role: "publisher" })).status, 400);
  assert.equal((await role({ fingerprint: a.cert("administrator"), previous: "administrator" })).status, 403);
  for (const name of ["publisher", "server"]) assert.equal((await role({ fingerprint: a.cert(name) })).status, 409);
  assert.equal((await role({ ...b.base })).status, 409);
  assert.equal((await role({ generation: 1 })).status, 409);
  const grants = await Promise.all([role({}), role({})]);
  assert.deepEqual(grants.map(r => r.status).sort(), [204, 409]);
  assert.equal((await a.summary("new")).role, "viewer");
  assert.equal((await role({ previous: "operator", role: "administrator" })).status, 409);
  assert.equal((await role({ previous: "viewer", role: "operator" })).status, 204);
  assert.equal((await a.summary("new")).role, "operator");
  assert.equal((await b.call("new", "admin")).status, 403);
  const retire = { ...a.base, fingerprint: create.fingerprint, previous: "operator" };
  assert.equal((await a.call("new", "retire", retire)).status, 403);
  assert.equal((await a.call("administrator", "retire", retire)).status, 204);
  assert.equal((await a.call("new", "admin")).status, 403);
  assert.equal((await role({})).status, 409);
  assert.equal((await role({ previous: "operator" })).status, 409);
  const audit = (await a.summary()).audit;
  assert.deepEqual(audit.map(e => e.action).reverse(), [
    "snapshot.publish", "role.grant.viewer", "role.change.operator", "role.retire",
  ]);
  assert.ok(audit.every(e => typeof e.created === "number" && !("certificate" in e)));
  const records = a.sql.prepare("SELECT organization,network,authority FROM management_audit").all();
  assert.ok(records.every(r => r.organization === "north" && r.network === "lab" && r.authority === a.authority));
  assert.equal((await b.summary()).audit.length, 1);
});

test("G04 management writes recheck the actor and roll back when auditing fails", async t => {
  const { a } = await setup(t);
  const change = { ...a.base, fingerprint: a.cert("new"), previous: null, role: "viewer" };
  const batch = a.db.batch;
  a.db.batch = queries => {
    a.sql.exec("UPDATE administrators SET active=0 WHERE role='administrator'");
    return batch(queries);
  };
  const denied = await a.call("administrator", "role", change);
  assert.ok([403, 409].includes(denied.status));
  assert.equal((await a.call("new", "admin")).status, 403);
  a.db.batch = batch;
  a.sql.exec(`CREATE TRIGGER reject_audit BEFORE INSERT ON management_audit
    BEGIN SELECT RAISE(ABORT, 'audit store unavailable'); END;`);
  assert.equal((await a.call("operator", "disable", { ...a.base, node: "server" })).status, 503);
  assert.equal((await a.call("server", "snapshot")).status, 200);
});

test("G04 limits roles and history independently and never reassigns a retired certificate", async t => {
  const { a, b } = await setup(t);
  const insert = a.sql.prepare("INSERT INTO administrators(fingerprint,role) VALUES (?,'viewer')");
  for (let i = 3; i < 64; i++) insert.run(a.cert("viewer-" + i));
  function grant(s) {
    return s.call("administrator", "role", { ...s.base, fingerprint: s.cert("new"), role: "viewer", previous: null });
  }
  assert.equal((await grant(a)).status, 409);
  assert.equal((await grant(b)).status, 204);
  const retire = { ...a.base, fingerprint: a.cert("viewer"), previous: "viewer" };
  assert.equal((await a.call("administrator", "retire", retire)).status, 204);
  assert.equal((await grant(a)).status, 204);
  const origin = "https://north.invalid";
  const join = a.fixtures.joinFixture(a.document, retire.fingerprint, { invite: { origin } });
  assert.equal((await a.call("viewer", "joins", join.submission)).status, 409);
  assert.equal((await a.call("viewer", "me")).status, 403);
  // An organization can fill its own history without affecting its neighbor.
  a.sql.prepare(`WITH RECURSIVE n(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM n WHERE i<4097)
    INSERT INTO management_audit(organization,network,authority,created,actor,role,action,target)
    SELECT 'north','lab',?,unixepoch(),?,'operator','device.disable','server' FROM n`)
    .run(a.authority, a.cert("operator"));
  assert.equal(a.sql.prepare("SELECT count(*) AS n FROM management_audit").get().n, 4096);
  assert.equal((await a.summary()).audit.length, 64);
  assert.equal((await b.summary()).audit.length, 2);
});

const tag = async s => (await s.call("server", "snapshot")).headers.get("etag");
const receipts = async s => (await s.summary("viewer")).receipts;

test("G05 only authenticated members can acknowledge the exact scoped snapshot once", async t => {
  const { a, b } = await setup(t);
  const receipt = { snapshot_etag: await tag(a) };
  const applied = (extra = {}) => a.call("server", "applied", { ...receipt, ...extra });
  for (const name of ["viewer", "operator", "administrator", "publisher", "tablet"]) {
    assert.equal((await a.call(name, "applied", receipt)).status, 403);
  }
  assert.equal((await a.call("server", "applied", receipt, { ca: b.issuer })).status, 403);
  assert.equal((await b.call("server", "applied", receipt)).status, 409);
  assert.equal((await applied({ node: "admin" })).status, 400);
  assert.equal((await applied({ snapshot_etag: "W/" + receipt.snapshot_etag })).status, 400);
  assert.deepEqual(await receipts(a), []);
  assert.equal((await applied()).status, 204);
  const [record] = await receipts(a);
  assert.equal(record.node, "server");
  assert.ok(Number.isSafeInteger(record.reported));
  assert.deepEqual(record, { node: "server", generation: 2, reported: record.reported,
    lease_expires: a.document.lease.expires, current: true });
  // Age only the fixture timestamp to make inadvertent refreshes observable
  // without a wall-clock sleep.
  a.sql.exec("UPDATE device_receipts SET reported=reported-1");
  assert.equal((await applied()).status, 204);
  assert.deepEqual(await receipts(a), [{ ...record, reported: record.reported - 1 }]);
  assert.deepEqual(await receipts(b), []);

  const renewal = structuredClone(a.document);
  renewal.lease.issued++;
  renewal.lease.expires++;
  a.fixtures.signLease(renewal.lease);
  assert.equal((await a.call("publisher", "publish", renewal)).status, 204);
  assert.equal((await applied()).status, 409);
  assert.deepEqual(await receipts(a), [{ ...record, reported: record.reported - 1, current: false }]);
  const current = { snapshot_etag: await tag(a) };
  assert.equal((await applied(current)).status, 204);
  const [updated] = await receipts(a);
  assert.equal(updated.lease_expires, renewal.lease.expires);
  assert.equal(updated.current, true);
  a.sql.exec("UPDATE verified_snapshots SET lease_expires=unixepoch()");
  assert.equal((await applied(current)).status, 409);
});

test("G05 a rolling certificate change preserves only the last active device report", async t => {
  const { a } = await setup(t);
  const latest = { snapshot_etag: await tag(a) };
  assert.equal((await a.call("server", "applied", latest)).status, 204);
  // During a rolling credential rotation both leaves can be active. A report
  // from the new leaf must survive retirement of the old one.
  const register = a.sql.prepare("INSERT INTO clients(fingerprint,role,node_id) VALUES (?,'node','server')");
  register.run(a.cert("overlap"));
  assert.equal((await a.call("overlap", "applied", latest)).status, 204);
  a.sql.prepare("UPDATE clients SET active=0 WHERE fingerprint=?").run(a.cert("server"));
  const [overlap] = await receipts(a);
  assert.equal(overlap?.current, true);
  assert.equal((await a.call("server", "applied", latest)).status, 403);
  assert.equal((await a.call("operator", "disable", { ...a.base, node: "server" })).status, 204);
  assert.deepEqual(await receipts(a), []);
  // A replacement certificate must be able to report the same signed lease
  // after the original credential was retired and its report disappeared.
  register.run(a.cert("rotated"));
  const report = () => a.call("rotated", "applied", latest);
  assert.equal((await report()).status, 204);
  const [replacement] = await receipts(a);
  assert.equal(replacement?.current, true);
  assert.equal(replacement.node, "server");
  assert.equal((await report()).status, 204);
  assert.deepEqual(await receipts(a), [replacement]);
  assert.equal((await a.call("overlap", "applied", latest)).status, 403);
});
