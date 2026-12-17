// Use a disposable copy of control/ and a fresh local D1 with a*64 = admin,
// b*64 = server, c*64 = publisher. Run `node test/smoke.js --fixture > fixture.json`.
// Set OWNER_KEYS to the fixture's ownerPin and MIN_GENERATION to 2 in the copy
// of wrangler.local.toml. Start Wrangler on loopback and run
// `node test/smoke.js fixture.json [port]` within two minutes. The fixture
// includes the public pin and signed data. All private keys stay in memory.
import assert from "node:assert/strict";
import { readFileSync, writeFileSync } from "node:fs";
import { once } from "node:events";
import { createHash } from "node:crypto";

if (process.argv[2] === "--fixture") {
  const { fixture, ownerPin } = await import("./fixtures.js");
  writeFileSync(1, JSON.stringify({ ownerPin, ...fixture() }) + "\n");
  process.exit(0);
}

const { document, item } = JSON.parse(readFileSync(process.argv[2], "utf8"));
assert.ok(item.expires > Date.now() / 1000, "generate a fresh smoke fixture");
const snapshot = JSON.stringify(document);
const origin = "http://127.0.0.1:" + Number(process.argv[3] || 8788);
const headers = id => ({ "X-Test-Cert": id.repeat(64) });
const get = (id, path, extra) => fetch(origin + "/v1/" + path, {
  headers: { ...headers(id), ...extra }, signal: AbortSignal.timeout(5000),
});
const post = (id, path, body) => fetch(origin + "/v1/" + path, {
  method: "POST", headers: { ...headers(id), "Content-Type": "application/json" },
  body, signal: AbortSignal.timeout(5000),
});
const event = (ws, name) => once(ws, name, { signal: AbortSignal.timeout(5000) });
const connect = id => new WebSocket(origin.replace("http:", "ws:") + "/v1/events", {
  headers: headers(id),
});

assert.equal((await get("d", "snapshot")).status, 403);
assert.equal((await get("a", "snapshot")).status, 404);
assert.equal((await post("c", "publish", snapshot)).status, 204);
const admin = connect("a"), server = connect("b");
try {
  await Promise.all([event(admin, "open"), event(server, "open")]);
  const config = await get("b", "snapshot");
  assert.equal(config.status, 200);
  assert.equal(await config.text(), snapshot);
  const etag = '"' + createHash("sha256").update(snapshot).digest("hex") + '"';
  assert.equal(config.headers.get("ETag"), etag);
  assert.equal((await get("a", "snapshot", { "If-None-Match": etag })).status, 304);
  const delivery = event(server, "message");
  assert.equal((await post("a", "requests", JSON.stringify(item))).status, 204);
  assert.equal((await delivery)[0].data, "sync");
  const sync = await get("b", "sync");
  const report = await sync.text();
  assert.deepEqual(JSON.parse(report), { snapshot_etag: etag, requests: [item] });
  const syncTag = '"' + createHash("sha256").update(report).digest("hex") + '"';
  assert.equal(sync.headers.get("ETag"), syncTag);
  assert.equal((await get("b", "sync", { "If-None-Match": syncTag })).status, 304);
  assert.deepEqual(await (await get("a", "sync")).json(), { snapshot_etag: etag, requests: [] });
  console.log("Local Wrangler passed D1, signed publication, ETags, WebSocket and signed request checks");
} finally {
  admin.close();
  server.close();
}
