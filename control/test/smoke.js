// Exercise an empty localhost wrangler.local.toml instance with test clients
// a*64 = admin, b*64 = server, c*64 = publisher, and a fresh v3 lab snapshot.
// Usage: node test/smoke.js path/to/snapshot.json [port]
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { once } from "node:events";
import { createHash, randomBytes } from "node:crypto";

const snapshot = readFileSync(process.argv[2], "utf8");
const { lease } = JSON.parse(snapshot);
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
  const issued = Math.floor(Date.now() / 1000);
  // A structural fixture. The Worker must not be relied on to verify signatures.
  const item = {
    network: lease.network, generation: lease.generation, manifest_hash: lease.manifest_hash,
    sender: "admin", recipient: "server", protocol: "tcp", port: 22,
    id: randomBytes(16).toString("hex"), issued, expires: issued + 60,
    signature: "1".repeat(128), pq_signature: "2".repeat(9254),
  };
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
  console.log("Local Wrangler: D1, signed snapshot, ETag, WebSocket and request routing OK");
} finally {
  admin.close();
  server.close();
}
