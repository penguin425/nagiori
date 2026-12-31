import { requireMfa } from "./mfa.js";
import { applied } from "./receipts.js";
import { canOperate, canView, changeRole, principal } from "./roles.js";
import { resolveTenant, scheduledTenants } from "./tenants.js";
import { authority } from "./authority.js";
import { admin, disable, enroll, pending, pruneApplications, reject, status, submit } from "./enrollment.js";
import { sessionDeadline } from "./session.js";
import { check, hex, Invalid, notice, readJson, sha256, snapshot, verifyNotice } from "./validation.js";
import { publish, queue, readSnapshot, sync } from "./store.js";

function reply(status, body = null, headers = {}) {
  return new Response(body, {
    status,
    headers: {
      "Cache-Control": "private, no-store",
      "X-Content-Type-Options": "nosniff",
      "Content-Type": "application/json",
      ...headers,
    },
  });
}

function fingerprintOf(value) {
  check(typeof value === "string", 403);
  const lower = value.toLowerCase();
  if (/^(?:[a-f0-9]{2}:){31}[a-f0-9]{2}$/.test(lower)) return lower.replaceAll(":", "");
  check(hex(lower, 64), 403);
  return lower;
}

function hub(env) {
  return env.EVENTS.get(env.EVENTS.idFromName(env.scope?.hub ?? env.NETWORK_ID));
}

async function hint(env, recipient) {
  // Lost hints are recovered by conditional polling. Never fail a committed
  // publication because the optional Durable Object is unavailable.
  if (!env.EVENTS) return;
  try {
    await hub(env).fetch("https://internal/sync", {
      method: "POST",
      headers: recipient ? { "X-Recipient": recipient } : {},
    });
  } catch {
    // A notification contains no payload and has no delivery guarantee.
  }
}

export async function dispatch(request, bindings, ctx, certificate, notAfter) {
  try {
    const fingerprint = fingerprintOf(certificate);
    check(!request.headers.has("Origin"), 403);
    const env = await resolveTenant(bindings, request);
    const { DB: db, NETWORK_ID: network, scope } = env;
    check(typeof network === "string" && network.length > 0, 503);
    const owner = await authority(env);
    const url = new URL(request.url);
    const route = request.method + " " + url.pathname;
    check(!url.search, 404);
    // A CA-verified applicant may submit an invitation or see its own
    // status. All membership endpoints still require a registered client.
    if (route === "POST /v1/joins") {
      const { data } = await readJson(request, 32 * 1024);
      await submit(db, network, url.origin, owner, fingerprint, data);
      return reply(204);
    }
    if (route === "GET /v1/me") {
      const row = await status(db, network, url.origin, owner, fingerprint);
      return reply(200, JSON.stringify(row));
    }
    const condition = request.headers.get("If-None-Match") ?? "";
    if (route === "GET /v1/snapshot") {
      const row = await readSnapshot(db, network, fingerprint, owner, condition);
      return reply(row.body === null ? 304 : 200, row.body, { ETag: row.etag });
    }
    if (route === "GET /v1/sync") {
      const text = await sync(db, network, fingerprint, owner);
      const etag = '"' + await sha256(text) + '"';
      if (condition === etag) return reply(304, null, { ETag: etag });
      return reply(200, text, { ETag: etag });
    }
    if (route === "GET /v1/events") {
      const member = await readSnapshot(db, network, fingerprint, owner);
      check(env.EVENTS, 404);
      check(request.headers.get("Upgrade")?.toLowerCase() === "websocket", 426);
      const deadline = sessionDeadline(notAfter);
      check(deadline, 403);
      return await hub(env).fetch("https://internal/connect", {
        headers: {
          Upgrade: "websocket", "X-Node": member.node_id, "X-Fingerprint": fingerprint,
          "X-Session-Deadline": String(deadline),
        },
      });
    }
    const client = await principal(db, fingerprint, scope);
    const { role } = client;
    if (canView(role)) await requireMfa(request, env, fingerprint);
    if (route === "GET /v1/admin") {
      check(canView(role), 403);
      const summary = await admin(db, network, url.origin, owner, fingerprint, role, scope);
      return reply(200, JSON.stringify(summary));
    }
    if (route === "POST /v1/role" || route === "POST /v1/retire") {
      check(scope && role === "administrator", 403);
      const { data } = await readJson(request, 1024);
      await changeRole(db, network, owner, fingerprint, data, route === "POST /v1/retire");
      return reply(204);
    }
    if (route === "POST /v1/disable") {
      check(canOperate(role), 403);
      const { data } = await readJson(request, 1024);
      await disable(db, network, owner, fingerprint, data, role);
      ctx.waitUntil(hint(env, data.node));
      return reply(204);
    }
    if (route.startsWith("GET /v1/joins/")) {
      check(canOperate(role), 403);
      const id = url.pathname.slice("/v1/joins/".length);
      const row = await pending(db, network, url.origin, owner, fingerprint, id, role);
      check(row, 404);
      return reply(200, row.application);
    }
    if (route === "POST /v1/reject") {
      check(canOperate(role), 403);
      const { data } = await readJson(request, 1024);
      await reject(db, network, url.origin, owner, fingerprint, data, role, scope);
      return reply(204);
    }
    if (route === "POST /v1/enroll") {
      check(role === "publisher", 403);
      const { data } = await readJson(request, 12 * 1024);
      await enroll(db, network, url.origin, owner, fingerprint, data);
      return reply(204);
    }
    if (route === "POST /v1/publish") {
      check(client.role === "publisher", 403);
      const { text, data } = await readJson(request, 1024 * 1024);
      const members = await snapshot(data, network, Math.floor(Date.now() / 1000), owner);
      const etag = '"' + await sha256(text) + '"';
      if (await publish(db, fingerprint, data.lease, etag, members, text, owner)) ctx.waitUntil(hint(env));
      return reply(204);
    }
    check(client.role === "node" && client.node_id, 403);
    if (scope && route === "POST /v1/applied") {
      const { data } = await readJson(request, 256);
      await applied(db, network, owner, fingerprint, data);
      return reply(204);
    }
    check(route === "POST /v1/requests", 404);
    const { data } = await readJson(request, 16 * 1024);
    notice(data, network, client.node_id, Math.floor(Date.now() / 1000));
    const active = await readSnapshot(db, network, fingerprint, owner, "", 409);
    check(active.node_id === data.sender, 403);
    verifyNotice(data, active.body);
    if (await queue(db, fingerprint, data, active.etag, owner)) ctx.waitUntil(hint(env, data.recipient));
    return reply(204);
  } catch (error) {
    return reply(error instanceof Invalid ? error.status : 503);
  }
}

export default {
  async scheduled(_event, env) {
    const tenants = await scheduledTenants(env);
    await Promise.all(tenants.map(({ DB, NETWORK_ID }) => DB.batch([
      DB.prepare("DELETE FROM verified_notices WHERE network=? AND expires<=unixepoch()")
        .bind(NETWORK_ID),
      pruneApplications(DB, NETWORK_ID),
    ])));
  },

  fetch(request, env, ctx) {
    // Never accept client-provided HTTP headers as a substitute for mTLS.
    const auth = request.cf?.tlsClientAuth;
    if (new URL(request.url).protocol !== "https:" || auth?.certVerified !== "SUCCESS"
        || auth.certPresented !== "1" || auth.certRevoked !== "0") {
      return reply(403);
    }
    return dispatch(request, env, ctx, auth.certFingerprintSHA256, auth.certNotAfter);
  },
};
