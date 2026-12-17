// Node 24, with a lightweight D1 adapter over the built-in SQLite engine.
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { DatabaseSync } from "node:sqlite";
import test from "node:test";

import { fixture, ownerPin, signLease, signNotice } from "./fixtures.js";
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
  const env = { DB, NETWORK_ID: "lab", OWNER_KEYS: ownerPin, MIN_GENERATION: 1 };
  function call(cert, route, body, headers, tls = {}) {
    const req = new Request("https://example.invalid/v1/" + route, {
      method: body === undefined ? "GET" : "POST", headers, body,
    });
    req.cf = { tlsClientAuth: {
      certVerified: "SUCCESS", certPresented: "1", certRevoked: "0",
      certFingerprintSHA256: cert, certNotAfter: new Date(Date.now() + 3600000).toUTCString(), ...tls,
    } };
    return worker.fetch(req, env, { waitUntil() {} });
  }
  return {
    call, sql, env,
    publish: obj => call(publisher, "publish", JSON.stringify(obj)),
    send: item => call(admin, "requests", JSON.stringify(item)),
  };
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
  assert.equal((await publish(fixture(2, ["admin", "other"]).document)).status, 409);
  doc.lease.expires += 1;
  signLease(doc.lease);
  assert.equal((await publish(doc)).status, 409);
  doc.lease.issued += 1;
  signLease(doc.lease);
  assert.equal((await publish(doc)).status, 204);
  doc.lease.issued -= 2;
  signLease(doc.lease);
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
  for (let i = 0; i < 4; i++) {
    assert.equal((await send(i ? signNotice({ ...item, id: i.toString(16).repeat(32) }) : item)).status, 204);
  }
  assert.equal((await send(item)).status, 204);
  assert.equal((await send(signNotice({ ...item, port: 443 }))).status, 409);
  const extra = signNotice({ ...item, id: "01".repeat(16) });
  assert.equal((await send(extra)).status, 429);
  assert.equal((await read(server)).length, 4);
  assert.deepEqual(await read(admin), []);
  sql.prepare("UPDATE verified_notices SET expires=0 WHERE id=?").run(item.id);
  assert.equal((await read(server)).length, 3);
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
      deserializeAttachment: () => ({ node, fingerprint, deadline: Date.now()+60000 }),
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
  sql.exec("UPDATE verified_notices SET expires=0");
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
  assert.equal(sql.prepare("SELECT count(*) AS n FROM verified_notices").get().n, 0);
});

test("polling is read-only, hourly cleanup deletes only expired notices", async t => {
  const { call, send, publish, env, sql } = setup(t);
  const { document, item } = fixture();
  assert.equal((await publish(document)).status, 204);
  assert.equal((await send(item)).status, 204);
  assert.equal((await send(signNotice({ ...item, id: "2".repeat(32) }))).status, 204);
  sql.prepare("UPDATE verified_notices SET expires=0 WHERE id=?").run(item.id);
  const rows = () => sql.prepare("SELECT count(*) AS n FROM verified_notices").get().n;
  assert.equal((await (await call(server, "sync")).json()).requests.length, 1);
  assert.equal(rows(), 2);
  await worker.scheduled({}, env);
  assert.equal(rows(), 1);
});

function alter(hex) {
  return (hex[0] === "0" ? "1" : "0") + hex.slice(1);
}

test("both signatures on both documents are required before changing any state", async t => {
  const { publish, call, send } = setup(t);
  const { document, item } = fixture();
  assert.equal((await publish(document)).status, 204);
  assert.equal((await send(item)).status, 204);
  const next = fixture(4).document;
  for (const part of ["manifest", "lease"]) {
    for (const proof of ["signature", "pq_signature"]) {
      const invalid = structuredClone(next);
      invalid[part][proof] = alter(invalid[part][proof]);
      assert.equal((await publish(invalid)).status, 403);
    }
  }
  const raw = JSON.stringify(next);
  for (const changed of ['"version":3,"version":3', '"version":3.0']) {
    assert.equal((await call(publisher, "publish", raw.replace('"version":3', changed))).status, 400);
  }
  assert.deepEqual(await (await call(server, "snapshot")).json(), document);
  assert.deepEqual((await (await call(server, "sync")).json()).requests, [item]);
  assert.equal((await publish(fixture(3).document)).status, 204);
});

test("legacy data is ignored and the independent owner and generation govern every read", async t => {
  const { env, sql, publish, call } = setup(t);
  sql.exec("CREATE TABLE snapshots(network TEXT, generation INTEGER); INSERT INTO snapshots VALUES('lab', 10)");
  const { document } = fixture();
  assert.equal((await call(admin, "snapshot")).status, 404);
  for (const pin of [undefined, "", "!".repeat(3500)]) {
    env.OWNER_KEYS = pin;
    assert.equal((await publish(document)).status, 503);
  }
  env.OWNER_KEYS = ownerPin;
  assert.equal((await publish(document)).status, 204);
  const headers = { "If-None-Match": (await call(admin, "snapshot")).headers.get("etag") };
  env.OWNER_KEYS = Buffer.alloc(2624, 1).toString("base64");
  assert.equal((await publish(document)).status, 403);
  assert.equal((await call(admin, "snapshot", undefined, headers)).status, 403);
  env.OWNER_KEYS = ownerPin;
  env.MIN_GENERATION = 0;
  assert.equal((await call(admin, "sync")).status, 503);
  env.MIN_GENERATION = 3;
  assert.equal((await call(admin, "snapshot", undefined, headers)).status, 403);
  assert.equal((await call(admin, "sync")).status, 403);
  assert.equal((await publish(document)).status, 409);
  const current = fixture(3).document;
  assert.equal((await publish(current)).status, 204);
  assert.equal((await call(admin, "sync")).status, 200);
  sql.exec("UPDATE verified_snapshots SET network='another'");
  assert.equal((await publish(current)).status, 409);
  assert.equal((await call(admin, "sync")).status, 404);
});

test("only a request authenticated by the enrolled sender consumes capacity", async t => {
  const { publish, call, send, sql } = setup(t);
  const { document, item } = fixture(2, ["admin", "server", "other"]);
  const other = "d".repeat(64);
  sql.prepare("INSERT INTO clients(fingerprint,role,node_id) VALUES (?,'node','other')").run(other);
  assert.equal((await publish(document)).status, 204);
  const second = signNotice({ ...item, sender: "other" });
  for (const proof of ["signature", "pq_signature"]) {
    assert.equal((await send({ ...item, [proof]: alter(item[proof]) })).status, 403);
    assert.equal((await send({ ...item, [proof]: second[proof] })).status, 403);
  }
  assert.equal(sql.prepare("SELECT count(*) AS n FROM verified_notices").get().n, 0);
  for (let i = 0; i <= 4; i++) {
    const signed = signNotice({ ...item, id: String(i).repeat(32) });
    assert.equal((await send(signed)).status, i === 4 ? 429 : 204);
  }
  assert.equal((await call(other, "requests", JSON.stringify(second))).status, 204);
  const { requests } = await (await call(server, "sync")).json();
  assert.equal(requests.length, 5);
  assert.deepEqual(requests.find(n => n.sender === "other"), second);
});

test("same-generation renewal retains only requests within the signed lease", async t => {
  const { publish, send, call } = setup(t);
  const { document, item } = fixture();
  assert.equal((await publish(document)).status, 204);
  const short = signNotice({ ...item, id: "1".repeat(32), expires: now() + 30 });
  assert.equal((await send(item)).status, 204);
  assert.equal((await send(short)).status, 204);
  document.lease.expires = short.expires;
  document.lease.issued++;
  signLease(document.lease);
  assert.equal((await publish(document)).status, 204);
  assert.equal((await send(item)).status, 400);
  assert.deepEqual((await (await call(server, "sync")).json()).requests, [short]);
});

test("only edge certificate data can set the WebSocket identity and deadline", async t => {
  const { publish, call, env } = setup(t);
  assert.equal((await publish(fixture().document)).status, 204);
  const connections = [];
  env.EVENTS = {
    idFromName: id => id,
    get: () => ({ fetch: async (_, { headers }) => {
      connections.push(headers);
      return new Response(null, { status: 204 });
    } }),
  };
  const forged = {
    Upgrade: "websocket", "X-Node": "server", "X-Fingerprint": server,
    "X-Session-Deadline": String(Date.now() + 3600000),
  };
  for (const certNotAfter of ["", new Date(0).toUTCString()]) {
    assert.equal((await call(admin, "events", undefined, forged, { certNotAfter })).status, 403);
  }
  const certNotAfter = new Date(Date.now() + 45000).toUTCString();
  assert.equal((await call(admin, "events", undefined, forged, { certNotAfter })).status, 204);
  assert.deepEqual(connections, [{
    Upgrade: "websocket", "X-Node": "admin", "X-Fingerprint": admin,
    "X-Session-Deadline": String(Date.parse(certNotAfter)),
  }]);
});

test("the first matching signed ACL rule controls admission, with default deny", async t => {
  const { publish, send, sql } = setup(t);
  const deny = { id: "deny", action: "deny", src: "group:admin", dst: "*", protocol: "tcp", port: 22 };
  const allow = { id: "allow", action: "allow", src: "*", dst: "group:server", protocol: "any" };
  const policy = rules => fixture(2, ["admin", "server"], rules);
  for (const rule of [{ ...deny, port: null }, { ...deny, dst: "group:absent" },
    { ...deny, action: "unknown" }, { ...deny, protocol: "any" }]) {
    assert.equal((await publish(policy([rule, allow]).document)).status, 400);
  }
  const { document, item } = policy([deny, allow]);
  assert.equal((await publish(document)).status, 204);
  assert.equal((await send(item)).status, 403);
  assert.equal(sql.prepare("SELECT count(*) AS n FROM verified_notices").get().n, 0);
  assert.equal((await send(signNotice({ ...item, protocol: "udp" }))).status, 204);
  const next = fixture(3, ["admin", "server"], [{ ...deny, action: "allow" }]);
  assert.equal((await publish(next.document)).status, 204);
  assert.equal((await send(signNotice({ ...next.item, port: 443 }))).status, 403);
  assert.equal((await send(next.item)).status, 204);
});

test("concurrent admissions respect recipient and network-wide sender limits", async t => {
  const { publish, call, send, sql } = setup(t);
  const others = ["d", "e", "f", "1"];
  for (const id of others) {
    sql.prepare("INSERT INTO clients(fingerprint,role,node_id) VALUES (?,'node',?)").run(id.repeat(64), id);
  }
  const { document, item } = fixture(2, ["admin", "server", ...others]);
  assert.equal((await publish(document)).status, 204);
  const requests = [];
  for (const [index, recipient] of ["server", ...others].entries()) {
    for (let i = 0; i < 4; i++) {
      const id = (4 * index + i).toString(16).padStart(32, "0");
      requests.push(send(signNotice({ ...item, recipient, id })));
    }
  }
  const result = await Promise.all(requests);
  assert.equal(result.filter(r => r.status === 204).length, 16);
  assert.equal(result.filter(r => r.status === 429).length, 4);
  const initial = (await (await call(server, "sync")).json()).requests.length;
  const incoming = [];
  for (const sender of others) {
    for (let i = 0; i < 4; i++) {
      const notice = signNotice({ ...item, sender, id: String(i).repeat(32) });
      incoming.push(call(sender.repeat(64), "requests", JSON.stringify(notice)));
    }
  }
  const received = await Promise.all(incoming);
  assert.equal(received.filter(r => r.status === 204).length, 16 - initial);
  assert.equal(received.filter(r => r.status === 429).length, initial);
  assert.equal((await (await call(server, "sync")).json()).requests.length, 16);
});
