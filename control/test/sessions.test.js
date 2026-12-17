import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { DatabaseSync } from "node:sqlite";
import test from "node:test";

import { authority } from "../src/authority.js";
import { sessionDeadline } from "../src/session.js";
import { NetworkEvents } from "../src/ws.js";

const fingerprint = "a".repeat(64);

test("WebSocket deadline is the earlier of certificate expiry and five minutes", t => {
  const now = Date.UTC(2026, 11, 2, 12);
  t.mock.method(Date, "now", () => now);
  assert.equal(sessionDeadline("Dec 2 12:00:01 2026 GMT"), now + 1000);
  assert.equal(sessionDeadline("Dec  2 12:00:02 2026 GMT"), now + 2000);
  assert.equal(sessionDeadline("Dec 02 12:00:03 2026 GMT"), now + 3000);
  assert.equal(sessionDeadline(new Date(now + 4000).toUTCString()), now + 4000);
  assert.equal(sessionDeadline("Dec 22 19:39:00 2026 GMT"), now + 300_000);
  for (const input of [undefined, null, "", 1, "bad", "Dec 02 12:00:00 2026 GMT",
    "Dec 01 12:00:00 2026 GMT", "Feb 30 12:00:00 2027 GMT", "Dec 02 12:00:10 2026"]) {
    assert.equal(sessionDeadline(input), 0);
  }
});

async function setup(t) {
  let now = Date.now();
  t.mock.method(Date, "now", () => now);
  const sql = new DatabaseSync(":memory:");
  t.after(() => sql.close());
  sql.exec(readFileSync(new URL("../schema.sql", import.meta.url), "utf8"));
  sql.prepare("INSERT INTO clients(fingerprint,role,node_id) VALUES (?,'node','admin')").run(fingerprint);
  const DB = {
    prepare: query => ({
      bind: (...args) => ({ all: () => ({ results: sql.prepare(query).all(...args) }) }),
    }),
  };
  const env = { DB, NETWORK_ID: "lab", OWNER_KEYS: Buffer.alloc(2624, 1).toString("base64"), MIN_GENERATION: 1 };
  const { id } = await authority(env);
  sql.prepare(`INSERT INTO verified_snapshots(network,authority,version,generation,manifest_hash,
               lease_issued,lease_expires,etag,members,body)
    VALUES('lab',?,3,1,'hash',unixepoch(),unixepoch()+3600,'tag','["admin"]','{}')`).run(id);
  const peers = [];
  let alarm = null;
  const ctx = {
    storage: {
      getAlarm: () => alarm,
      setAlarm: time => { alarm = time; },
    },
    getWebSockets: () => peers.filter(p => !p.closed),
    acceptWebSocket: socket => peers.push(socket),
  };
  // Construct a new instance on every event to exercise hibernation.
  const wake = () => new NetworkEvents(ctx, env);
  const connect = deadline => wake().fetch(new Request("https://internal/connect", {
    headers: {
      Upgrade: "websocket", "X-Fingerprint": fingerprint, "X-Node": "admin",
      "X-Session-Deadline": String(deadline),
    },
  }));
  return {
    env, sql, ctx, peers, connect, advance: ms => { now += ms; },
    tick: () => { alarm = null; return wake().alarm(); },
    hint: () => wake().fetch(new Request("https://internal/sync", { method: "POST" })),
  };
}

class Peer {
  messages = [];
  constructor(deadline) { this.attachment = { node: "admin", fingerprint, deadline }; }
  serializeAttachment(value) { this.attachment = value; }
  deserializeAttachment() { return this.attachment; }
  send(text) { this.messages.push(text); }
  close(code) { this.closed = code; }
}

test("an idle session has an alarm and an earlier expiry cannot be postponed", async t => {
  const { ctx, peers, connect, tick, advance } = await setup(t);
  // Node's HTTP Response does not implement the Workers WebSocket upgrade.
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

  const now = Date.now();
  assert.equal((await connect(now + 5000)).status, 101);
  assert.equal(peers[0].attachment.deadline, now + 5000);
  assert.equal((await connect(now + 120_000)).status, 101);
  assert.equal(ctx.storage.getAlarm(), now + 5000);
  advance(5000);
  await tick();
  assert.equal(peers[0].closed, 1008);
  assert.equal(ctx.storage.getAlarm(), now + 65_000);
  advance(60_000);
  await tick();
  assert.equal(ctx.storage.getAlarm(), now + 120_000);
  advance(55_000);
  await tick();
  assert.equal(peers[1].closed, 1008);
  assert.equal(ctx.storage.getAlarm(), null);
  assert.deepEqual(peers.map(p => p.messages), [[], []]);
});

test("late alarms, expired and unreadable attachments never permit a hint", async t => {
  const { peers, connect, hint, advance } = await setup(t);
  const now = Date.now();
  for (const deadline of [undefined, now, now + 300_001]) {
    assert.equal((await connect(deadline)).status, 403);
    peers.push(new Peer(deadline));
  }
  const broken = new Peer(now + 1000);
  broken.deserializeAttachment = () => { throw new Error("unreadable"); };
  peers.push(broken, new Peer(now + 1000), new Peer(now + 2000));
  // A malformed future deadline must be rejected before the clock advances.
  await hint();
  advance(1000);
  await hint();
  assert.deepEqual(peers.map(p => p.closed), [1008, 1008, 1008, 1008, 1008, undefined]);
  assert.deepEqual(peers.map(p => p.messages), [[], [], [], [], ["sync"], ["sync", "sync"]]);
});

test("idle connections recheck the certificate, membership and lease", async t => {
  for (const update of [
    "UPDATE clients SET active=0",
    "UPDATE verified_snapshots SET members='[]'",
    "UPDATE verified_snapshots SET lease_expires=unixepoch()",
    "UPDATE verified_snapshots SET lease_issued=unixepoch()+60",
  ]) {
    const { sql, peers, tick, connect } = await setup(t);
    const deadline = Date.now() + 30_000;
    peers.push(new Peer(deadline));
    sql.exec(update);
    await tick();
    assert.equal(peers[0].closed, 1008);
    assert.equal((await connect(deadline)).status, 403);
  }
});

test("only the configured authority, network and generation may emit hints", async t => {
  for (const change of [
    { MIN_GENERATION: 2 }, { NETWORK_ID: "other" },
    { OWNER_KEYS: Buffer.alloc(2624, 2).toString("base64") }, { OWNER_KEYS: "" },
  ]) {
    const { env, peers, hint, connect } = await setup(t);
    const deadline = Date.now() + 30_000;
    peers.push(new Peer(deadline));
    Object.assign(env, change);
    await hint();
    assert.equal(peers[0].closed, 1008);
    assert.deepEqual(peers[0].messages, []);
    assert.ok([403, 503].includes((await connect(deadline)).status));
  }
});

test("D1 and alarm failures close affected sockets without delivering hints", async t => {
  const { ctx, peers, tick, connect, sql, hint } = await setup(t);
  const deadline = Date.now() + 10_000;
  ctx.storage.setAlarm = () => { throw new Error("unavailable"); };
  assert.equal((await connect(deadline)).status, 503);
  peers.push(new Peer(deadline));
  await tick();
  assert.equal(peers[0].closed, 1008);

  sql.exec("DROP TABLE clients");
  peers.push(new Peer(deadline));
  await hint();
  assert.equal(peers[1].closed, 1008);
  assert.deepEqual(peers[1].messages, []);
  assert.equal((await connect(deadline)).status, 503);
});
