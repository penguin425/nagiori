// Node 24, with a lightweight D1 adapter over the built-in SQLite engine.
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { DatabaseSync } from "node:sqlite";
import test from "node:test";

import { d1 } from "./d1.js";
import { fixture, joinFixture, ownerPin, pathFixture, peerRelayFixture, signLease, signNotice } from "./fixtures.js";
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
  const DB = d1(sql);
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
  // Simulate an operator mistakenly restoring a retired certificate.
  sql.prepare("UPDATE clients SET active=1 WHERE fingerprint=?").run(server);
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

test("signed path policies keep the v3 envelope, exact snapshot and request binding", async t => {
  const { call, publish, send } = setup(t);
  let generation = 2;
  for (const mode of ["direct-only", "relay-only", "relay-allowed", "adaptive"]) {
    const { document, item } = pathFixture(generation++, config => {
      config.path_policy = mode;
      if (mode === "direct-only") {
        delete config.relay;
        config.network.mtu = 1380;
      }
    }, config => JSON.stringify(config, null, 2));
    const tampered = structuredClone(document);
    tampered.manifest.payload = tampered.manifest.payload.replace(mode, "other");
    assert.equal((await publish(tampered)).status, 400);
    assert.equal((await publish(document)).status, 204);
    assert.equal(await (await call(admin, "snapshot")).text(), JSON.stringify(document));
    assert.equal((await send(item)).status, 204);
  }
});

test("the signed relay limit applies only to paths using a relay", async t => {
  const { publish } = setup(t);
  const ids = Array.from({ length: 17 }, (_, i) => "node" + i);
  const relayed = pathFixture(2, () => {}, JSON.stringify, ids);
  assert.equal((await publish(relayed.document)).status, 400);
  const direct = pathFixture(2, config => {
    config.path_policy = "direct-only";
    delete config.relay;
  }, JSON.stringify, ids);
  assert.equal((await publish(direct.document)).status, 204);
});

test("invalid signed path policies cannot advance the publication checkpoint", async t => {
  const { publish, call } = setup(t);
  const prior = fixture(1).document;
  assert.equal((await publish(prior)).status, 204);
  for (const change of [
    { payload_version: 3 }, { payload_version: 5 }, { payload_version: null },
    { payload_version: undefined }, { path_policy: undefined }, { path_policy: null },
    { path_policy: "auto" }, { path_policy: "direct-only" }, { relay: null },
    { relay: undefined }, { rekey_seconds: 4 }, { rekey_seconds: 3601 }, { rekey_seconds: 6.5 },
    { extra: true },
  ]) {
    const bad = pathFixture(99, config => Object.assign(config, change));
    assert.equal((await publish(bad.document)).status, 400, JSON.stringify(change));
  }
  for (const relay of ["", "::1", "127.1:80", "192.0.2.1:0", "192.0.2.1:65536",
    "192.00.2.1:1", "300.0.2.1:1", "192.0.2.2:51100", "10.250.0.7:80", "192.0.2.255:1",
    "169.254.1.2:80", "192.0.0.1:1", "192.88.99.1:1", "198.19.0.1:1", "224.0.0.1:1"]) {
    const bad = pathFixture(99, config => { config.relay = relay; });
    assert.equal((await publish(bad.document)).status, 400, relay);
  }
  for (const update of [
    config => { config.network.mtu = 1281; },
    config => { delete config.network.nodes[0].endpoint; },
    config => { config.network.nodes[0].endpoint = config.network.nodes[1].endpoint; },
  ]) assert.equal((await publish(pathFixture(99, update).document)).status, 400);
  for (const replacement of ['"payload_version":4.0', '"payload_version":4,"payload_version":4',
    '"path_policy":"direct-only","payload_version":4']) {
    const bad = pathFixture(99, () => {}, config =>
      JSON.stringify(config).replace('"payload_version":4', replacement));
    assert.equal((await publish(bad.document)).status, 400);
  }
  assert.deepEqual(await (await call(server, "snapshot")).json(), prior);
  assert.equal((await publish(fixture(2).document)).status, 204);
});

test("signed peer relay scopes the host and quota to the current network", async t => {
  const { publish, call, send } = setup(t);
  for (const [generation, mode, limit] of [[2, "relay-allowed", 8192], [3, "adaptive", 16777216]]) {
    const { document, item } = peerRelayFixture(generation, config => {
      config.path_policy = mode;
      config.peer_relay.bytes_per_second = limit;
    });
    const altered = structuredClone(document);
    altered.manifest.payload = altered.manifest.payload.replace('"node":"admin"', '"node":"server"');
    assert.equal((await publish(altered)).status, 400);
    assert.equal((await publish(document)).status, 204);
    assert.deepEqual(await (await call(server, "snapshot")).json(), document);
    assert.equal((await send(item)).status, 204);
  }
});

test("invalid peer relay authorizations cannot advance the checkpoint", async t => {
  const { publish, call } = setup(t);
  const prior = pathFixture(1, () => {}).document;
  assert.equal((await publish(prior)).status, 204);
  for (const change of [
    { payload_version: 4 }, { payload_version: 6 }, { payload_version: "5" },
    { payload_version: undefined, path_policy: undefined },
    { path_policy: "relay-only" }, { path_policy: "direct-only", relay: undefined },
    { path_policy: undefined }, { relay: undefined }, { relay: "10.250.0.7:52200" },
    { peer_relay: undefined }, { peer_relay: null }, { peer_relay: "admin" },
    { peer_relay: { node: "admin" } }, { peer_relay: { bytes_per_second: 8192 } },
    { peer_relay: { node: "admin", bytes_per_second: 8192, extra: true } },
    { peer_relay: { node: "other", bytes_per_second: 8192 } },
    { peer_relay: { node: ["admin"], bytes_per_second: 8192 } },
  ]) {
    const bad = peerRelayFixture(99, config => Object.assign(config, change));
    assert.equal((await publish(bad.document)).status, 400, JSON.stringify(change));
  }
  for (const limit of [0, 8191, 16777217, 8192.5, "8192", true, null]) {
    const bad = peerRelayFixture(99, c => { c.peer_relay.bytes_per_second = limit; });
    assert.equal((await publish(bad.document)).status, 400, JSON.stringify(limit));
  }
  for (const size of [2, 17]) {
    const ids = ["admin", "server", ...Array.from({ length: size - 2 }, (_, i) => "member" + i)];
    const bad = peerRelayFixture(99, undefined, undefined, ids);
    assert.equal((await publish(bad.document)).status, 400);
  }
  for (const replacement of ['"node":"server","node":"admin"', '"node":"admin","bytes_per_second":8192']) {
    const bad = peerRelayFixture(99, undefined, c => JSON.stringify(c).replace('"node":"admin"', replacement));
    assert.equal((await publish(bad.document)).status, 400);
  }
  assert.deepEqual(await (await call(server, "snapshot")).json(), prior);
  assert.equal((await publish(peerRelayFixture(2).document)).status, 204);
});

const applicant = "d".repeat(64), another = "e".repeat(64);

async function enrollment(t) {
  const db = setup(t);
  const base = pathFixture(2, () => {}).document;
  assert.equal((await db.publish(base)).status, 204);
  const f = joinFixture(base, applicant);
  const { application } = f.submission;
  const { request_id } = application;
  const submit = (body = f.submission, cert = applicant) => db.call(cert, "joins", JSON.stringify(body));
  const enroll = (approval, cert = publisher) => db.call(cert, "enroll", JSON.stringify(approval));
  const reject = (cert = publisher) => db.call(cert, "reject", JSON.stringify({ request_id }));
  const read = (cert = publisher) => db.call(cert, "joins/" + request_id);
  return { ...db, ...f, base, application, request_id, submit, enroll, reject, read };
}

test("G01 consumes an invitation once across concurrent applications and stores no bearer token", async t => {
  const { base, call, sql, submit, submission } = await enrollment(t);
  const rival = joinFixture(base, another, { token: submission.token }).submission;
  // Same invitation, different request IDs, traffic keys and mTLS proofs.
  rival.application.invite = submission.application.invite;
  const outcomes = await Promise.all([submit(), submit(rival, another)]);
  assert.deepEqual(outcomes.map(r => r.status).sort(), [204, 409]);
  const [winner, loser] = outcomes[0].status === 204 ? [submission, rival] : [rival, submission];
  const { certificate, request_id, invite } = winner.application;
  const records = sql.prepare("SELECT * FROM enrollment_requests").all();
  assert.equal(records.length, 1);
  assert.equal(records[0].digest, invite.digest);
  assert.ok(!JSON.stringify(records).includes(submission.token));
  assert.deepEqual(await (await call(certificate, "me")).json(), { request_id, status: "pending" });
  assert.equal((await call(loser.application.certificate, "me")).status, 403);
  assert.equal((await submit(winner, certificate)).status, 409);
  for (const cert of [admin, certificate]) {
    assert.equal((await call(cert, "joins/" + request_id)).status, 403);
  }
  const details = await call(publisher, "joins/" + request_id);
  assert.equal(details.headers.get("cache-control"), "private, no-store");
  assert.deepEqual(await details.json(), winner.application);
  assert.equal(sql.prepare("SELECT count(*) AS n FROM clients").get().n, 3);
});

test("G01 validates authority, live generation, bearer, both signatures and mTLS before consumption", async t => {
  const { base, env, sql, submit, call, application, submission } = await enrollment(t);
  for (const field of ["signature", "pq_signature"]) {
    for (const part of ["application", "invite"]) {
      const body = structuredClone(submission);
      const target = part === "application" ? body.application : body.application.invite;
      target[field] = alter(target[field]);
      assert.equal((await submit(body)).status, 403);
    }
  }
  for (const field of ["public_key", "request_id"]) {
    const changed = { ...application, [field]: alter(application[field]) };
    assert.equal((await submit({ ...submission, application: changed })).status, 403);
  }
  assert.equal((await submit({ ...submission, token: alter(submission.token) })).status, 403);
  assert.equal((await submit({ ...submission, extra: true })).status, 400);
  assert.equal((await submit(joinFixture(base, applicant, { public_key: "0".repeat(64) }).submission)).status, 400);
  assert.equal((await call(applicant, "joins", "x".repeat(32769))).status, 413);
  assert.equal((await submit(submission, another)).status, 403);
  assert.equal((await call(applicant, "joins", JSON.stringify(submission),
    { "CF-Cert-Verified": "SUCCESS" }, { certRevoked: "1" })).status, 403);
  for (const cert of [admin, publisher]) {
    assert.equal((await submit(joinFixture(base, cert).submission, cert)).status, 409);
  }
  sql.exec("UPDATE clients SET active=0 WHERE node_id='admin'");
  assert.equal((await submit(joinFixture(base, admin).submission, admin)).status, 409);
  const time = now();
  for (const [invite, status] of [
    [{ network: "elsewhere" }, 403], [{ origin: "https://elsewhere.invalid" }, 403],
    [{ generation: 1 }, 409], [{ manifest_hash: alter(base.lease.manifest_hash) }, 409],
    [{ issued: time - 610, expires: time - 10 }, 400], [{ issued: time + 60, expires: time + 660 }, 400],
    [{ issued: time - 1, expires: time + 600 }, 400], [{ node: "server" }, 409],
  ]) assert.equal((await submit(joinFixture(base, applicant, { invite }).submission)).status, status);
  env.OWNER_KEYS = Buffer.alloc(2624, 1).toString("base64");
  assert.equal((await submit()).status, 403);
  env.OWNER_KEYS = ownerPin;
  env.MIN_GENERATION = 3;
  assert.equal((await submit()).status, 409);
  env.MIN_GENERATION = 1;
  assert.equal(sql.prepare("SELECT count(*) AS n FROM enrollment_requests").get().n, 0);
  assert.equal((await submit()).status, 204);
});

test("G01 pending nodes have no access until separate owner approval and publication", async t => {
  const { call, publish, submit, read, snapshot, approval, enroll, reject, request_id, fingerprint } = await enrollment(t);
  const next = snapshot();
  const consent = approval(next);
  assert.equal((await submit()).status, 204);
  assert.equal((await enroll(consent)).status, 409);
  assert.equal((await publish(next)).status, 204);
  for (const route of ["sync", "snapshot", "events"]) {
    const result = await call(applicant, route, undefined, { Upgrade: "websocket" });
    assert.equal(result.status, 403);
    assert.equal(await result.text(), "");
  }
  assert.equal((await call(applicant, "requests", "{}")).status, 403);
  assert.equal((await call(applicant, "publish", JSON.stringify(next))).status, 403);
  assert.equal((await reject(applicant)).status, 403);
  for (const cert of [applicant, admin]) assert.equal((await enroll(consent, cert)).status, 403);
  for (const field of ["signature", "pq_signature"]) {
    assert.equal((await enroll({ ...consent, [field]: alter(consent[field]) })).status, 403);
  }
  for (const change of [
    { request_id: alter(request_id) }, { fingerprint: alter(fingerprint) },
    { manifest_hash: alter(consent.manifest_hash) },
  ]) assert.equal((await enroll(approval(next, change))).status, 409);
  assert.deepEqual(await (await call(applicant, "me")).json(), { request_id, status: "pending" });
  assert.equal((await enroll(consent)).status, 204);
  assert.deepEqual(await (await call(applicant, "me")).json(), { request_id, status: "approved" });
  assert.deepEqual(await (await call(applicant, "snapshot")).json(), next);
  assert.equal((await call(applicant, "sync")).status, 200);
  assert.equal((await enroll(consent)).status, 409);
  assert.equal((await reject()).status, 409);
  assert.equal((await read()).status, 404);
});

test("G01 rejection burns the token and prevents stale approval", async t => {
  const { base, call, publish, submit, read, snapshot, approval, enroll, reject, submission, request_id } = await enrollment(t);
  assert.equal((await submit()).status, 204);
  assert.equal((await reject(admin)).status, 403);
  assert.equal((await reject()).status, 204);
  assert.equal((await read()).status, 404);
  assert.deepEqual(await (await call(applicant, "me")).json(), { request_id, status: "rejected" });
  const retry = joinFixture(base, another, { token: submission.token }).submission;
  assert.equal((await submit(retry, another)).status, 409);
  const fresh = joinFixture(base, applicant).submission;
  assert.equal((await submit(fresh)).status, 204);
  assert.deepEqual(await (await call(applicant, "me")).json(),
    { request_id: fresh.application.request_id, status: "pending" });
  const next = snapshot();
  assert.equal((await publish(next)).status, 204);
  assert.equal((await enroll(approval(next))).status, 409);
  assert.equal((await call(applicant, "snapshot")).status, 403);
});

test("G01 approval is bound to both device keys and never reactivates revoked certificates", async t => {
  const { base, sql, call, publish, submit, snapshot, approval, enroll } = await enrollment(t);
  const replacement = joinFixture(base, another, { invite: { node: "replacement" } }).submission.application;
  assert.equal((await submit()).status, 204);
  let generation = 3;
  for (const field of ["public_key", "auth_key"]) {
    const mismatch = snapshot(generation++, { [field]: replacement[field] });
    assert.equal((await publish(mismatch)).status, 204);
    assert.equal((await enroll(approval(mismatch))).status, 409);
  }
  const valid = snapshot(generation++);
  assert.equal((await publish(valid)).status, 204);
  assert.equal((await enroll(approval(valid))).status, 204);
  assert.equal((await publish(snapshot(generation++))).status, 204);
  assert.equal((await call(applicant, "snapshot")).status, 200);
  assert.equal((await publish(snapshot(generation++, { public_key: replacement.public_key }))).status, 204);
  assert.equal(sql.prepare("SELECT active FROM clients WHERE fingerprint=?").get(applicant).active, 0);
  assert.equal((await call(applicant, "me")).status, 403);
  const restored = snapshot(generation++);
  assert.equal((await publish(restored)).status, 204);
  assert.equal((await enroll(approval(restored))).status, 409);
  assert.equal((await call(applicant, "snapshot")).status, 403);
});

test("G01 pending records expire without enabling a client and cleanup keeps live requests", async t => {
  const { call, sql, env, base, submit, read, reject, request_id, snapshot, publish, approval, enroll }
    = await enrollment(t);
  assert.equal((await submit()).status, 204);
  const second = joinFixture(base, another, { invite: { node: "office" } }).submission;
  assert.equal((await submit(second, another)).status, 204);
  sql.prepare("UPDATE enrollment_requests SET submitted=unixepoch()-86400 WHERE request_id=?").run(request_id);
  assert.equal((await call(applicant, "me")).status, 403);
  assert.equal((await read()).status, 404);
  assert.equal((await reject()).status, 409);
  const next = snapshot();
  assert.equal((await publish(next)).status, 204);
  assert.equal((await enroll(approval(next))).status, 409);
  await worker.scheduled({}, env);
  const records = sql.prepare("SELECT request_id FROM enrollment_requests").all();
  assert.deepEqual(records.map(row => row.request_id), [second.application.request_id]);
  assert.equal((await call(applicant, "snapshot")).status, 403);
});

test("G01 approval and rejection compete for a single pending decision", async t => {
  const { call, sql, publish, submit, snapshot, approval, enroll, reject, request_id } = await enrollment(t);
  assert.equal((await submit()).status, 204);
  const next = snapshot();
  assert.equal((await publish(next)).status, 204);
  const consent = approval(next);
  const [yes, no] = await Promise.all([enroll(consent), reject()]);
  assert.deepEqual([yes.status, no.status].sort(), [204, 409]);
  const approved = yes.status === 204;
  const clients = sql.prepare("SELECT count(*) AS n FROM clients WHERE fingerprint=?").get(applicant);
  assert.equal(clients.n, Number(approved));
  assert.deepEqual(await (await call(applicant, "me")).json(),
    { request_id, status: approved ? "approved" : "rejected" });
  assert.equal((await call(applicant, "snapshot")).status, approved ? 200 : 403);
  assert.equal((await enroll(consent)).status, 409);
  assert.equal((await reject()).status, 409);
});

test("G01 removal retires an approved certificate even if the same identity returns", async t => {
  const { call, publish, submit, snapshot, approval, enroll } = await enrollment(t);
  assert.equal((await submit()).status, 204);
  const initial = snapshot();
  assert.equal((await publish(initial)).status, 204);
  assert.equal((await enroll(approval(initial))).status, 204);
  assert.equal((await call(applicant, "snapshot")).status, 200);
  assert.equal((await publish(pathFixture(4, () => {}).document)).status, 204);
  assert.equal((await publish(snapshot(5))).status, 204);
  assert.equal((await call(applicant, "snapshot")).status, 403);
  assert.equal((await call(applicant, "sync")).status, 403);
  assert.equal((await call(applicant, "me")).status, 403);
});

function disableRequest({ lease: { network, generation, manifest_hash } }, node) {
  return { network, generation, manifest_hash, node };
}

test("G03 only publishers can see scoped pending proofs and per-member client counts", async t => {
  const { base, sql, call, publish, submit, request_id, fingerprint, snapshot, reject } = await enrollment(t);
  assert.equal((await submit()).status, 204);
  for (const cert of [admin, applicant, another]) {
    assert.equal((await call(cert, "admin")).status, 403);
    assert.equal((await call(cert, "disable", JSON.stringify(disableRequest(base, "admin")))).status, 403);
  }
  const headers = { Origin: "https://example.invalid" };
  assert.equal((await call(publisher, "admin", undefined, headers)).status, 403);
  assert.equal((await call(publisher, "disable", "{}", headers)).status, 403);
  assert.equal((await call(publisher, "admin", undefined, {}, { certRevoked: "1" })).status, 403);
  sql.prepare("INSERT INTO clients VALUES (?,'node','server',0), (?,'node','future',1)")
    .run(another, "f".repeat(64));
  const { submitted } = sql.prepare("SELECT submitted FROM enrollment_requests").get();
  const { network, generation, manifest_hash, expires } = base.lease;
  const response = await call(publisher, "admin");
  assert.equal(response.status, 200);
  assert.equal(response.headers.get("Cache-Control"), "private, no-store");
  const summary = await response.json();
  assert.deepEqual(summary, {
    network, generation, manifest_hash, lease_expires: expires,
    credentials: [{ node: "admin", active: 1, disabled: 0 }, { node: "server", active: 1, disabled: 1 }],
    pending: [{ request_id, node: "tablet", generation, submitted, expires: submitted + 86400, fingerprint }],
  });
  const read = async () => (await call(publisher, "admin")).json();
  for (const change of ["authority='other'", "network='other'", "origin='https://elsewhere.invalid'",
    "submitted=unixepoch()-86400", "submitted=unixepoch()+60"]) {
    sql.exec("SAVEPOINT changed");
    sql.exec("UPDATE enrollment_requests SET " + change);
    assert.deepEqual((await read()).pending, []);
    sql.exec("ROLLBACK TO changed; RELEASE changed");
  }
  // Publishers still need to see pending decisions after the signed change.
  assert.equal((await publish(snapshot())).status, 204);
  assert.deepEqual((await read()).pending, summary.pending);
  assert.deepEqual((await read()).credentials.at(-1), { node: "tablet", active: 0, disabled: 0 });
  assert.equal((await reject()).status, 204);
  assert.deepEqual((await read()).pending, []);
  sql.exec("UPDATE clients SET active=0 WHERE role='publisher'");
  assert.equal((await call(publisher, "admin")).status, 403);
  assert.equal((await call(publisher, "disable", "{}")).status, 403);
});

test("G03 disabling access requires the exact live publication and rechecks the publisher at commit", async t => {
  const { call, sql, env, publish } = setup(t);
  const base = fixture().document;
  const target = disableRequest(base, "server");
  const disable = (fields = {}) => call(publisher, "disable", JSON.stringify({ ...target, ...fields }));
  const unavailable = async () => {
    assert.equal((await call(publisher, "admin")).status, 409);
    assert.equal((await disable()).status, 409);
  };
  await unavailable();
  assert.equal((await publish(base)).status, 204);
  sql.prepare("INSERT INTO clients VALUES (?,'node','future',1)").run(another);
  for (const malformed of [{ generation: 0 }, { node: "../server" }, { manifest_hash: "x" }, { extra: "" }]) {
    assert.equal((await disable(malformed)).status, 400);
  }
  assert.equal((await call(publisher, "disable", "x".repeat(1025))).status, 413);
  assert.equal((await disable({ network: "other" })).status, 403);
  for (const stale of [{ node: "future" }, { manifest_hash: "0".repeat(64) }, { generation: 1 }]) {
    assert.equal((await disable(stale)).status, 409);
  }
  env.MIN_GENERATION = 3;
  await unavailable();
  env.MIN_GENERATION = 1;
  for (const change of ["authority='other'", "network='other'", "lease_expires=unixepoch()",
    "lease_issued=unixepoch()+60", "version=2"]) {
    const field = change.split("=")[0];
    const before = sql.prepare("SELECT " + field + " FROM verified_snapshots").get()[field];
    sql.exec("UPDATE verified_snapshots SET " + change);
    await unavailable();
    sql.prepare("UPDATE verified_snapshots SET " + field + "=?").run(before);
  }
  const batch = env.DB.batch;
  env.DB.batch = queries => {
    sql.exec("UPDATE clients SET active=0 WHERE role='publisher'");
    return batch(queries);
  };
  assert.equal((await disable()).status, 409);
  assert.equal(sql.prepare("SELECT count(*) AS n FROM clients WHERE role='node' AND active=1").get().n, 3);
});

test("G03 disables all client certificates once without touching pending decisions or other nodes", async t => {
  const { base, call, submit, sql, env, read } = await enrollment(t);
  assert.equal((await submit()).status, 204);
  sql.prepare("INSERT INTO clients VALUES (?,'node','server',1)").run(another);
  const hints = [];
  env.EVENTS = {
    idFromName: network => network,
    get: () => ({ fetch(_, options) { hints.push(options.headers["X-Recipient"]); } }),
  };
  const disable = () => call(publisher, "disable", JSON.stringify(disableRequest(base, "server")));
  const results = await Promise.all([disable(), disable()]);
  assert.deepEqual(results.map(r => r.status).sort(), [204, 409]);
  assert.deepEqual(hints, ["server"]);
  for (const cert of [server, another]) {
    assert.equal((await call(cert, "sync")).status, 403);
    assert.equal((await call(cert, "events", undefined, { Upgrade: "websocket" })).status, 403);
  }
  assert.equal((await call(admin, "sync")).status, 200);
  assert.equal((await read()).status, 200);
  const summary = await (await call(publisher, "admin")).json();
  assert.deepEqual(summary.credentials.at(-1), { node: "server", active: 0, disabled: 2 });
});

test("G03 a disabled approved enrollment cannot be reactivated by replay", async t => {
  const { call, submit, snapshot, publish, enroll, approval } = await enrollment(t);
  assert.equal((await submit()).status, 204);
  const next = snapshot();
  const grant = approval(next);
  assert.equal((await publish(next)).status, 204);
  assert.equal((await enroll(grant)).status, 204);
  assert.equal((await call(publisher, "disable", JSON.stringify(disableRequest(next, "tablet")))).status, 204);
  assert.equal((await publish(next)).status, 204);
  assert.equal((await enroll(grant)).status, 409);
  assert.equal((await call(applicant, "me")).status, 403);
  assert.equal((await call(applicant, "sync")).status, 403);
});

test("G03 only an accepted removal retires manually provisioned access, even after re-addition", async t => {
  const { call, sql, publish } = setup(t);
  sql.prepare("INSERT INTO clients VALUES (?,'node','server',1), (?,'node','future',1)").run(applicant, another);
  assert.equal((await publish(fixture().document)).status, 204);
  assert.equal((await publish(fixture(2, ["admin", "other"]).document)).status, 409);
  assert.equal((await call(server, "sync")).status, 200);
  assert.equal((await publish(fixture(3, ["admin", "other"]).document)).status, 204);
  assert.equal((await publish(fixture(4, ["admin", "server", "future"]).document)).status, 204);
  for (const cert of [applicant, server]) assert.equal((await call(cert, "sync")).status, 403);
  for (const cert of [admin, another]) assert.equal((await call(cert, "sync")).status, 200);
});
