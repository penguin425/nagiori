// T16: use identical network names, node IDs and synthetic leaf digests.
// Only the verified issuer, authority, origin and D1 pin differ.
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { DatabaseSync } from "node:sqlite";
import test from "node:test";
import { eventTenant, resolveTenant, scheduledTenants, validateRoutes } from "../src/tenants.js";
import worker, { NetworkEvents } from "../src/ws.js";
import { d1 } from "./d1.js";

const schema = readFileSync(new URL("../schema.sql", import.meta.url), "utf8");
const fingerprint = "c".repeat(64);
const pin = n => Buffer.alloc(2624, n).toString("base64");
const digest = text => createHash("sha256").update(text).digest("hex");
const alpha = { organization: "alpha", network: "lab", origin: "https://alpha.invalid",
  database: "DB_ALPHA", owner_keys: pin(1), min_generation: 1, issuer_ski: "a1".repeat(20) };
const beta = { organization: "beta", network: "lab", origin: "https://beta.invalid:8443",
  database: "DB_BETA", owner_keys: pin(2), min_generation: 1, issuer_ski: "b2".repeat(20) };
const registry = (...rows) => JSON.stringify(rows, null, 2);

function setup(t) {
  const env = {
    TENANTS: registry(alpha, beta),
    EVENTS: { idFromName: name => ({ name, equals: other => name === other.name }) },
  };
  const databases = [];
  for (const route of [alpha, beta]) {
    const sql = new DatabaseSync(":memory:");
    t.after(() => sql.close());
    sql.exec(schema);
    const authority = digest(route.owner_keys);
    sql.prepare("INSERT INTO tenant_identity VALUES(1,?,?,?,?,?)")
      .run(route.organization, route.network, route.origin, authority, route.issuer_ski);
    sql.prepare("INSERT INTO clients(fingerprint,role,node_id) VALUES (?,'node','server')").run(fingerprint);
    sql.prepare(`INSERT INTO verified_snapshots(network,authority,version,generation,manifest_hash,
      lease_issued,lease_expires,etag,members,body)
      VALUES('lab',?,3,1,'hash',unixepoch(),unixepoch()+600,'tag','["server"]','{}')`).run(authority);
    env[route.database] = d1(sql);
    databases.push(sql);
  }
  return { env, databases };
}

function request({ origin, issuer_ski }, path = "snapshot", headers = {}) {
  const req = new Request(origin + "/v1/" + path, { headers: {
    ...headers,
    "X-Organization": "alpha", "X-Forwarded-Host": "alpha.invalid", "CF-Cert-Issuer-SKI": alpha.issuer_ski,
  } });
  req.cf = { tlsClientAuth: {
    certIssuerSKI: issuer_ski, certFingerprintSHA256: fingerprint, certRevoked: "0",
    certPresented: "1", certVerified: "SUCCESS", certNotAfter: new Date(Date.now() + 600000).toUTCString(),
  } };
  return req;
}

test("G04 route configuration accepts binding references and distinct networks within one organization", () => {
  const second = { ...beta, organization: alpha.organization, network: "other" };
  const env = { TENANTS: registry({ ...alpha, owner_keys: "OWNER_KEYS_A" }, second), OWNER_KEYS_A: pin(1) };
  assert.deepEqual(validateRoutes(env), [alpha, second]);
  delete env.OWNER_KEYS_A;
  assert.throws(() => validateRoutes(env), { status: 503 });
});

test("G04 invalid and ambiguous registries never fall back to a legacy or partially valid route", async t => {
  const { env } = setup(t);
  const sharedEd = Buffer.from(pin(2), "base64");
  sharedEd.fill(1, 0, 32);
  for (const change of [
    { origin: alpha.origin }, { database: alpha.database }, { organization: alpha.organization },
    { issuer_ski: alpha.issuer_ski }, { owner_keys: alpha.owner_keys }, { owner_keys: sharedEd.toString("base64") },
    { owner_keys: "malformed" }, { min_generation: 0 }, { issuer_ski: "a" }, { database: "__proto__" },
    { network: "lab/path" }, { organization: "" }, { other: "unknown" }, { origin: "https://B.invalid" },
    { origin: "http://b.invalid" }, { origin: "https://b.invalid:443" }, { origin: "https://b.invalid/" },
    { origin: "https://b.invalid:0" }, { origin: "https://b.invalid?x" }, { origin: "https://u@b.invalid" },
  ]) {
    assert.throws(() => validateRoutes({ TENANTS: registry(alpha, { ...beta, ...change }) }), { status: 503 });
  }
  for (const TENANTS of ["", "[]", null, "{}", "invalid",
    env.TENANTS.replace('"network":', '"network":"other","network":')]) {
    await assert.rejects(resolveTenant({ ...env, TENANTS }, request(alpha)), { status: 503 });
  }
  for (const changes of [{ DB: env.DB_ALPHA }, { NETWORK_ID: "lab" }, { MIN_GENERATION: 1 },
    { OWNER_KEYS: alpha.owner_keys }, { DB_BETA: undefined }, { DB_BETA: env.DB_ALPHA }]) {
    await assert.rejects(resolveTenant({ ...env, ...changes }, request(alpha)), { status: 503 });
  }
});

test("G04 exact origin and authenticated issuer select one pinned D1 regardless of routing headers", async t => {
  const { env } = setup(t);
  const upper = beta.issuer_ski.toUpperCase().match(/../g).join(":");
  const a = await resolveTenant(env, request(alpha));
  const b = await resolveTenant(env, request({ ...beta, issuer_ski: upper }));
  assert.equal(a.DB, env.DB_ALPHA);
  assert.equal(b.DB, env.DB_BETA);
  assert.equal(b.scope.organization, beta.organization);
  assert.equal(b.scope.authority, digest(beta.owner_keys));
  assert.equal(b.OWNER_KEYS, beta.owner_keys);
  assert.notEqual(a.scope.hub, b.scope.hub);
  assert.equal(b.DB_ALPHA, undefined);
  for (const issuer_ski of [alpha.issuer_ski, null, undefined, "", ":" + upper, upper + ":", upper.slice(1)]) {
    await assert.rejects(resolveTenant(env, request({ ...beta, issuer_ski })), { status: 403 });
  }
  for (const origin of ["https://alpha.invalid.evil", "https://alpha.invalid:444", "http://alpha.invalid"]) {
    await assert.rejects(resolveTenant(env, request({ ...alpha, origin })), { status: 403 });
  }
});

test("G04 scheduled jobs and API reads recheck D1 identity after a binding swap or restore", async t => {
  const { env, databases } = setup(t);
  const [a, b] = await scheduledTenants(env);
  assert.equal(a.DB, env.DB_ALPHA);
  assert.equal(b.DB, env.DB_BETA);
  const swapped = { ...env, DB_ALPHA: env.DB_BETA, DB_BETA: env.DB_ALPHA };
  await assert.rejects(resolveTenant(swapped, request(alpha)), { status: 503 });
  await assert.rejects(scheduledTenants(swapped), { status: 503 });
  for (const key of ["organization", "network", "origin", "authority", "issuer_ski"]) {
    databases[0].exec("BEGIN");
    databases[0].prepare("UPDATE tenant_identity SET " + key + "=?")
      .run(key === "authority" ? digest(beta.owner_keys) : key === "issuer_ski" ? beta.issuer_ski : "other");
    await assert.rejects(resolveTenant(env, request(alpha)), { status: 503 });
    databases[0].exec("ROLLBACK");
  }
  databases[0].exec("DELETE FROM tenant_identity");
  await assert.rejects(resolveTenant(env, request(alpha)), { status: 503 });
  await assert.rejects(scheduledTenants(env), { status: 503 });
  assert.equal((await resolveTenant(env, request(beta))).DB, env.DB_BETA);
});

test("G04 a scoped D1 cannot serve a legacy worker, cron or WebSocket", async t => {
  const { env, databases } = setup(t);
  const legacy = { DB: env.DB_ALPHA, OWNER_KEYS: alpha.owner_keys, NETWORK_ID: "lab", MIN_GENERATION: 1 };
  await assert.rejects(resolveTenant(legacy, request(alpha)), { status: 503 });
  await assert.rejects(scheduledTenants(legacy), { status: 503 });
  await assert.rejects(eventTenant(legacy), { status: 503 });
  databases[0].exec("DELETE FROM tenant_identity");
  assert.equal((await resolveTenant(legacy, request(alpha))).scope, null);
  databases[0].exec("DROP TABLE tenant_identity");
  await assert.rejects(resolveTenant(legacy, request(alpha)));
});

test("G04 the cron sweep validates all bindings before deleting expired rows", async t => {
  const { env, databases } = setup(t);
  for (const sql of databases) {
    sql.exec(`INSERT INTO verified_notices VALUES
      ('lab',1,'hash','admin','server','old',0,'{}'),
      ('lab',1,'hash','admin','server','live',unixepoch()+300,'{}'),
      ('other',1,'hash','admin','server','unrelated',0,'{}')`);
  }
  const rows = () => databases.map(sql => sql.prepare("SELECT id FROM verified_notices ORDER BY id").all()
    .map(row => row.id));
  const original = rows();
  await assert.rejects(worker.scheduled({}, { ...env, DB_BETA: d1(databases[0]) }), { status: 503 });
  assert.deepEqual(rows(), original);
  await worker.scheduled({}, env);
  assert.deepEqual(rows(), [["live", "unrelated"], ["live", "unrelated"]]);
});

test("G04 the Worker routes upgrades to different hubs even with identical node and network IDs", async t => {
  const { env } = setup(t);
  const [a, b] = await scheduledTenants(env);
  const connections = [];
  env.EVENTS.get = id => ({
    fetch(url, { headers }) {
      connections.push([id.name, headers["X-Node"]]);
      return new Response(null, { status: 204 });
    },
  });
  const connect = tenant => worker.fetch(request(tenant, "events",
    { Upgrade: "websocket", "X-Scope": b.scope.hub, "X-Node": "other" }), env, {});
  assert.equal((await connect(alpha)).status, 204);
  assert.equal((await connect(beta)).status, 204);
  assert.equal((await connect({ ...alpha, issuer_ski: beta.issuer_ski })).status, 403);
  assert.deepEqual(connections, [[a.scope.hub, "server"], [b.scope.hub, "server"]]);
});

class Peer {
  messages = [];
  serializeAttachment(value) { this.data = value; }
  deserializeAttachment() { return this.data; }
  close(code) { this.closed = code; }
  send(message) { this.messages.push(message); }
}

test("G04 hibernating WebSockets recover scope from the object ID and reject foreign attachments", async t => {
  const { env, databases } = setup(t);
  const [a, b] = await scheduledTenants(env);
  const id = env.EVENTS.idFromName(a.scope.hub);
  const peers = [];
  const ctx = { id, storage: { getAlarm: () => null, setAlarm() {} },
    getWebSockets: () => peers.filter(p => !p.closed), acceptWebSocket: ws => peers.push(ws) };
  const wake = () => new NetworkEvents(ctx, env);
  const hint = () => wake().fetch(new Request("https://internal/sync", { method: "POST" }));
  const HTTP = globalThis.Response;
  globalThis.Response = class extends HTTP {
    constructor(body, init) {
      if (init.status === 101) return init;
      super(body, init);
    }
  };
  globalThis.WebSocketPair = class { client = {}; server = new Peer(); };
  t.after(() => {
    globalThis.Response = HTTP;
    delete globalThis.WebSocketPair;
  });
  const connect = () => wake().fetch(new Request("https://internal/connect", { headers: {
    Upgrade: "websocket", "X-Node": "server", "X-Fingerprint": fingerprint,
    "X-Session-Deadline": String(Date.now() + 100000), "X-Scope": b.scope.hub,
  } }));
  assert.equal((await connect()).status, 101);
  assert.equal(peers[0].data.scope, a.scope.hub);
  for (const scope of [undefined, b.scope.hub]) {
    const socket = new Peer();
    socket.data = { ...peers[0].data, scope };
    peers.push(socket);
  }
  await hint();
  assert.deepEqual(peers.map(p => p.messages), [["sync"], [], []]);
  assert.deepEqual(peers.map(p => p.closed), [undefined, 1008, 1008]);
  databases[1].exec("UPDATE clients SET active=0");
  await wake().alarm();
  assert.equal(peers[0].closed, undefined);
  databases[0].exec("UPDATE clients SET active=0");
  await wake().alarm();
  assert.equal(peers[0].closed, 1008);
  databases[0].exec("UPDATE clients SET active=1");
  assert.equal((await connect()).status, 101);
  env.TENANTS = registry(beta);
  await hint();
  assert.equal(peers.at(-1).closed, 1008);
  assert.deepEqual(peers.at(-1).messages, []);
  assert.equal((await connect()).status, 503);
  env.TENANTS = registry(alpha, beta);
  await assert.rejects(eventTenant(env, { equals: () => true }), { status: 503 });
});
