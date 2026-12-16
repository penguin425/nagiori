// Node 24, with a lightweight D1 adapter over the built-in SQLite engine.
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { DatabaseSync } from "node:sqlite";
import test from "node:test";

import worker from "../src/worker.js";
import { NetworkEvents } from "../src/ws.js";

const admin = "a".repeat(64), server = "b".repeat(64), publisher = "c".repeat(64);
const hash = text => createHash("sha256").update(text).digest("hex");
const now = () => Math.floor(Date.now() / 1000);

function setup(t) {
  const sql = new DatabaseSync(":memory:");
  t.after(() => sql.close());
  sql.exec(readFileSync(new URL("../schema.sql", import.meta.url), "utf8"));
  sql.prepare("INSERT INTO clients(fingerprint,role,node_id) VALUES (?,'node','admin'),(?,'node','server'),(?,'publisher',NULL)")
    .run(admin, server, publisher);
  const DB = {
    prepare(query) {
      const stmt = sql.prepare(query);
      return {
        all: () => ({ results: stmt.all() }),
        bind(...args) {
          if (query.includes("?1")) {
            args = [Object.fromEntries(args.map((arg, i) => [i + 1, arg]))];
          }
          return {
            first: () => stmt.get(...args),
            run: () => stmt.run(...args),
            all: () => ({ results: stmt.all(...args) }),
            execute: () => stmt.columns().length ? { results: stmt.all(...args) } : { meta: stmt.run(...args) },
          };
        },
      };
    },
    batch(commands) {
      sql.exec("BEGIN");
      try {
        const results = commands.map(c => c.execute());
        sql.exec("COMMIT");
        return results;
      } catch (error) {
        sql.exec("ROLLBACK");
        throw error;
      }
    },
  };
  const env = { DB, NETWORK_ID: "lab" };
  function call(cert, route, body, headers, tls = {}) {
    const req = new Request("https://example.invalid/v1/" + route, {
      method: body === undefined ? "GET" : "POST", headers, body,
    });
    req.cf = { tlsClientAuth: {
      certVerified: "SUCCESS", certPresented: "1", certRevoked: "0",
      certFingerprintSHA256: cert, ...tls,
    } };
    return worker.fetch(req, env, { waitUntil() {} });
  }
  return {
    call, sql, env,
    publish: obj => call(publisher, "publish", JSON.stringify(obj)),
    send: item => call(admin, "requests", JSON.stringify(item)),
  };
}

function fixture(generation = 2, ids = ["admin", "server"]) {
  const issued = now() - 60, expires = issued + 3600;
  const signature = "d".repeat(128), pq_signature = "e".repeat(9254);
  const common = { version: 3, network: "lab", generation, issued, expires, signature, pq_signature };
  const renew_pub = "2".repeat(64), renew_pq = "3".repeat(5184);
  const payload = JSON.stringify({ network: { nodes: ids.map(id => ({ id })) } });
  const manifest = { ...common, renew_pub, renew_pq, payload };
  const manifest_hash = hash(JSON.stringify(["mesh-vpn/manifest/ed25519+ml-dsa-87",
    3, "lab", generation, issued, expires, renew_pub, renew_pq, payload]));
  const lease = { ...common, manifest_hash, issued: issued + 10, expires: expires - 1800 };
  const item = {
    network: "lab", generation, manifest_hash, sender: "admin", recipient: "server",
    protocol: "tcp", port: 22, id: "0".repeat(32), issued, expires: issued + 180,
    signature, pq_signature,
  };
  return { document: { manifest, lease }, item };
}

test("HTTPS and verified, active certificates only; header cannot override identity", async t => {
  const { call } = setup(t);
  const spoof = { "X-Test-Cert": admin, "CF-Cert-Verified": "SUCCESS" };
  for (const protocol of ["http:", "https:"]) {
    const req = new Request(protocol + "//localhost/v1/snapshot", { headers: spoof });
    assert.equal((await worker.fetch(req)).status, 403);
  }
  for (const tls of [{ certRevoked: "1" }, { certVerified: "FAILED" }, { certPresented: "0" }]) {
    assert.equal((await call(admin, "snapshot", undefined, spoof, tls)).status, 403);
  }
  assert.equal((await call("d".repeat(64), "snapshot", undefined, spoof)).status, 403);
  assert.equal((await call("AA:".repeat(31) + "AA", "snapshot")).status, 404);
  assert.equal((await call(admin, "publish", "{}")).status, 403);
  assert.equal((await call(publisher, "snapshot")).status, 403);
  assert.equal((await call(publisher, "requests", "{}")).status, 403);
  assert.equal((await call(admin, "events")).status, 404);
});

test("raw bytes, strong ETag and authentication before conditional reads", async t => {
  const { call, sql } = setup(t);
  const raw = JSON.stringify(fixture().document, null, 2) + "\n";
  const etag = '"' + hash(raw) + '"';
  assert.equal((await call(publisher, "publish", raw)).status, 204);
  assert.equal((await call(publisher, "publish", raw)).status, 204);
  const read = await call(admin, "snapshot");
  assert.equal(await read.text(), raw);
  assert.equal(read.headers.get("etag"), etag);
  assert.match(read.headers.get("cache-control"), /no-store/);
  const conditional = () => call(admin, "snapshot", undefined, { "If-None-Match": etag });
  assert.equal((await conditional()).status, 304);
  sql.exec("UPDATE clients SET active=0 WHERE node_id='admin'");
  assert.equal((await conditional()).status, 403);
});

test("D1 rejects generation rollback, manifest forks and stale or conflicting leases", async t => {
  const { publish } = setup(t);
  const { document: doc } = fixture();
  assert.equal((await publish(doc)).status, 204);
  assert.equal((await publish(fixture(1).document)).status, 409);
  const fork = structuredClone(doc);
  fork.manifest.payload = fixture(2, ["admin", "other"]).document.manifest.payload;
  assert.equal((await publish(fork)).status, 400);
  const m = fork.manifest;
  fork.lease.manifest_hash = hash(JSON.stringify(["mesh-vpn/manifest/ed25519+ml-dsa-87",
    3, "lab", 2, m.issued, m.expires, m.renew_pub, m.renew_pq, m.payload]));
  assert.equal((await publish(fork)).status, 409);
  doc.lease.expires += 1;
  assert.equal((await publish(doc)).status, 409);
  doc.lease.issued += 1;
  assert.equal((await publish(doc)).status, 204);
  doc.lease.issued -= 2;
  assert.equal((await publish(doc)).status, 409);
  assert.equal((await publish(fixture(3).document)).status, 204);
});

test("untrusted ingress is bounded in bytes, including unannounced streams", async t => {
  const { call } = setup(t);
  for (const [cert, route, limit] of [[publisher, "publish", 1048576], [admin, "requests", 16384]]) {
    assert.equal((await call(cert, route, "é".repeat(limit / 2 + 1))).status, 413);
    assert.equal((await call(cert, route, "{}")).status, 400);
    assert.equal((await call(cert, route, "{")).status, 400);
    assert.equal((await call(cert, route, new Uint8Array([0xff]))).status, 400);
  }
});

test("requests are restricted to enrolled parties, fresh v3 snapshot and valid fields", async t => {
  const { publish, call, send, sql } = setup(t);
  const { document, item } = fixture();
  assert.equal((await send(item)).status, 409);
  assert.equal((await publish(document)).status, 204);
  for (const change of [
    { expires: item.issued + 181 }, { expires: now() }, { protocol: "any" }, { port: 0 },
    { port: 65536 }, { port: 1.5 }, { signature: "abc" }, { pq_signature: "abc" }, { extra: true },
  ]) assert.equal((await send({ ...item, ...change })).status, 400);
  for (const change of [
    { network: "other" }, { sender: "other" }, { recipient: "admin" }, { recipient: "missing" },
  ]) assert.equal((await send({ ...item, ...change })).status, 403);
  assert.equal((await send({ ...item, generation: 1 })).status, 409);
  assert.equal((await send({ ...item, manifest_hash: admin })).status, 409);
  assert.equal((await send(item)).status, 204);
  sql.exec("UPDATE clients SET active=0 WHERE node_id='server'");
  assert.equal((await send(item)).status, 403);
  assert.equal((await call(server, "sync")).status, 403);
});

test("bounded queue deduplicates, isolates recipients and retires expired or superseded items", async t => {
  const { publish, call, send, sql } = setup(t);
  const { document, item } = fixture();
  await publish(document);
  const read = async cert => (await (await call(cert, "sync")).json()).requests;
  for (let i = 0; i < 16; i++) {
    assert.equal((await send({ ...item, id: i.toString(16).repeat(32) })).status, 204);
  }
  assert.equal((await send(item)).status, 204);
  assert.equal((await send({ ...item, port: 443 })).status, 409);
  const extra = { ...item, id: "01".repeat(16) };
  assert.equal((await send(extra)).status, 429);
  assert.equal((await read(server)).length, 16);
  assert.deepEqual(await read(admin), []);
  sql.prepare("UPDATE notices SET expires=0 WHERE id=?").run(item.id);
  assert.equal((await read(server)).length, 15);
  assert.equal((await send(extra)).status, 204);
  sql.exec("UPDATE clients SET active=0 WHERE node_id='admin'");
  assert.deepEqual(await read(server), []);
  sql.exec("UPDATE clients SET active=1 WHERE node_id='admin'");
  await publish(fixture(3).document);
  assert.deepEqual(await read(server), []);
});

test("hibernating sockets receive only sync and are rechecked before delivery", async t => {
  const { sql, env, publish } = setup(t);
  assert.equal((await publish(fixture().document)).status, 204);
  const actions = [];
  function peer(node, fingerprint) {
    return {
      deserializeAttachment: () => ({ node, fingerprint }),
      send: text => actions.push([node, text]),
      close: code => actions.push([node, code]),
    };
  }
  const sockets = [peer("server", server), peer("admin", admin)];
  const events = new NetworkEvents({
    getWebSockets: tag => sockets.filter(s => !tag || s.deserializeAttachment().node === tag),
  }, env);
  const sync = headers => events.fetch(new Request("https://internal/sync", { method: "POST", headers }));
  await sync({ "X-Recipient": "server" });
  sql.exec("UPDATE clients SET active=0 WHERE node_id='server'");
  await sync();
  assert.deepEqual(actions, [["server", "sync"], ["server", 1008], ["admin", "sync"]]);
  sql.exec("UPDATE clients SET active=1 WHERE node_id='server'");
  assert.equal((await publish(fixture(3, ["other", "server"]).document)).status, 204);
  await sync();
  assert.deepEqual(actions.slice(-2), [["server", "sync"], ["admin", 1008]]);
});

test("one conditional sync tracks snapshot, request, expiry, and certificate revocations", async t => {
  const { sql, call, send, publish } = setup(t);
  const { document, item } = fixture();
  const poll = etag => call(server, "sync", undefined, etag ? { "If-None-Match": etag } : {});
  assert.equal((await poll()).status, 404);
  assert.equal((await call(server, "requests")).status, 404);
  assert.equal((await call(publisher, "sync")).status, 403);
  const legacy = structuredClone(document);
  legacy.manifest.version = legacy.lease.version = 1;
  assert.equal((await publish(legacy)).status, 400);
  assert.equal((await publish(document)).status, 204);
  const initial = await poll();
  const base = initial.headers.get("etag");
  const snapshot_etag = '"' + hash(JSON.stringify(document)) + '"';
  assert.deepEqual(await initial.json(), { snapshot_etag, requests: [] });
  assert.equal((await poll(base)).status, 304);
  assert.equal((await send(item)).status, 204);
  const changed = await poll(base);
  assert.equal(changed.status, 200);
  const raw = await changed.text();
  const etag = '"' + hash(raw) + '"';
  assert.equal(changed.headers.get("etag"), etag);
  assert.deepEqual(JSON.parse(raw), { snapshot_etag, requests: [item] });
  assert.equal((await poll(etag)).status, 304);
  sql.exec("UPDATE clients SET active=0 WHERE node_id='admin'");
  assert.equal((await poll(etag)).headers.get("etag"), base);
  sql.exec("UPDATE clients SET active=1 WHERE node_id='admin'");
  sql.exec("UPDATE notices SET expires=0");
  assert.equal((await poll(etag)).headers.get("etag"), base);
  assert.equal((await publish(fixture(3).document)).status, 204);
  const newer = await poll(base);
  assert.equal(newer.status, 200);
  sql.exec("UPDATE clients SET active=0 WHERE node_id='server'");
  assert.equal((await poll(newer.headers.get("etag"))).status, 403);
});

test("publication requires 2 to 64 unique, valid node IDs", async t => {
  const { publish } = setup(t);
  const ids = Array.from({ length: 65 }, (_, i) => "n" + i);
  for (const invalid of [[], ["admin"], ids, ["same", "same"], ["bad/id", "ok"], [1, "ok"]]) {
    assert.equal((await publish(fixture(1, invalid).document)).status, 400);
  }
  assert.equal((await publish(fixture(1, ids.slice(0, 64)).document)).status, 204);
});

test("removing a member denies conditional reads, sockets and requests despite an active cert", async t => {
  const { call, send, publish, env, sql } = setup(t);
  env.EVENTS = {};
  assert.equal((await publish(fixture().document)).status, 204);
  const newer = fixture(3, ["admin", "other"]);
  assert.equal((await publish(newer.document)).status, 204);
  for (const route of ["sync", "snapshot"]) {
    const current = await call(admin, route);
    assert.equal(current.status, 200);
    const headers = { "If-None-Match": current.headers.get("etag") };
    assert.equal((await call(server, route, undefined, headers)).status, 403);
    assert.equal((await call(admin, route, undefined, headers)).status, 304);
  }
  assert.equal((await call(server, "events", undefined, { Upgrade: "websocket" })).status, 403);
  assert.equal((await send(newer.item)).status, 403);
  const reverse = { ...newer.item, sender: "server", recipient: "admin" };
  assert.equal((await call(server, "requests", JSON.stringify(reverse))).status, 403);
  assert.equal(sql.prepare("SELECT count(*) AS n FROM notices").get().n, 0);
});

test("polling is read-only, hourly cleanup deletes only expired notices", async t => {
  const { call, send, publish, env, sql } = setup(t);
  const { document, item } = fixture();
  assert.equal((await publish(document)).status, 204);
  assert.equal((await send(item)).status, 204);
  assert.equal((await send({ ...item, id: "2".repeat(32) })).status, 204);
  sql.prepare("UPDATE notices SET expires=0 WHERE id=?").run(item.id);
  const rows = () => sql.prepare("SELECT count(*) AS n FROM notices").get().n;
  assert.equal((await (await call(server, "sync")).json()).requests.length, 1);
  assert.equal(rows(), 2);
  await worker.scheduled({}, env);
  assert.equal(rows(), 1);
});
