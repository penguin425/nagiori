import { authority } from "./authority.js";
import { eventTenant } from "./tenants.js";
import { validDeadline } from "./session.js";
export { default } from "./worker.js";

const RECHECK_MS = 60_000;

function authorizedUntil({ members, hub }, { node, fingerprint, deadline, scope }) {
  if (scope !== hub) return 0;
  const member = members.get(fingerprint);
  if (!member || member.node_id !== node || !validDeadline(deadline)) return 0;
  const expires = Math.min(deadline, member.lease_expires * 1000);
  return validDeadline(expires) ? expires : 0;
}

function disconnect(ws) {
  try {
    ws.close(1008, "disconnected");
  } catch {
    // A closed socket must not interfere with the other nodes.
  }
}

// Private Durable Object. Only the authenticated Worker can call these
// routes. Persist the identity and the original deadline across hibernation.
export class NetworkEvents {
  constructor(ctx, env) {
    this.ctx = ctx;
    this.env = env;
  }

  async members() {
    const env = await eventTenant(this.env, this.ctx.id);
    const { id, floor } = await authority(env);
    const { results } = await env.DB.prepare(`
      SELECT c.fingerprint, c.node_id, s.lease_expires FROM verified_snapshots s JOIN clients c
        ON c.node_id IN (SELECT value FROM json_each(s.members))
      WHERE s.authority=? AND s.generation>=? AND s.network=? AND s.version=3
        AND s.lease_issued<=unixepoch() AND s.lease_expires>unixepoch()
        AND c.role='node' AND c.active=1`
    ).bind(id, floor, env.NETWORK_ID).all();
    return { members: new Map(results.map(row => [row.fingerprint, row])), hub: env.scope?.hub };
  }

  // Keep the earliest check across connections. The alarm is for idle
  // cleanup only. A delayed alarm must never extend permission to send.
  async schedule(deadline) {
    const storage = this.ctx.storage;
    const scheduled = await storage.getAlarm();
    const next = Math.min(deadline, Date.now() + RECHECK_MS);
    if (scheduled === null || next < scheduled) await storage.setAlarm(next);
  }

  async connect(request) {
    const node = request.headers.get("X-Node");
    const fingerprint = request.headers.get("X-Fingerprint");
    const deadline = Number(request.headers.get("X-Session-Deadline"));
    if (!node || !fingerprint || !validDeadline(deadline) || request.headers.get("Upgrade") !== "websocket") {
      return new Response(null, { status: 403 });
    }
    const active = await this.members();
    const session = { node, fingerprint, deadline, scope: active.hub };
    const expires = authorizedUntil(active, session);
    if (!expires) return new Response(null, { status: 403 });
    await this.schedule(expires);
    if (!validDeadline(expires)) return new Response(null, { status: 403 });
    if (this.ctx.getWebSockets(node).length >= 2 || this.ctx.getWebSockets().length >= 512) {
      return new Response(null, { status: 429 });
    }
    const [client, server] = Object.values(new WebSocketPair());
    this.ctx.acceptWebSocket(server, [node]);
    server.serializeAttachment(session);
    return new Response(null, { status: 101, webSocket: client });
  }

  async recheck(peers, notify) {
    if (!peers.length) return;
    try {
      const active = await this.members();
      let next = Infinity;
      for (const ws of peers) {
        try {
          const expires = authorizedUntil(active, ws.deserializeAttachment());
          if (!expires) {
            disconnect(ws);
            continue;
          }
          if (notify) ws.send("sync");
          next = Math.min(next, expires);
        } catch {
          // Includes legacy attachments with no usable identity.
          disconnect(ws);
        }
      }
      if (!notify && next !== Infinity) await this.schedule(next);
    } catch {
      // Loss of the optional channel is safe. The node keeps polling.
      for (const ws of peers) disconnect(ws);
    }
  }

  async alarm() {
    await this.recheck(this.ctx.getWebSockets(), false);
  }

  async fetch(request) {
    const path = new URL(request.url).pathname;
    if (request.method === "GET" && path === "/connect") {
      try {
        return await this.connect(request);
      } catch {
        return new Response(null, { status: 503 });
      }
    }
    if (request.method !== "POST" || path !== "/sync") return new Response(null, { status: 404 });
    const recipient = request.headers.get("X-Recipient");
    const peers = recipient ? this.ctx.getWebSockets(recipient) : this.ctx.getWebSockets();
    await this.recheck(peers, true);
    return new Response(null, { status: 204 });
  }

  webSocketMessage(ws) { ws.close(1008, "receive only"); }
  webSocketClose(ws) { if (ws.readyState !== WebSocket.CLOSED) ws.close(1000); }
  webSocketError(ws) { ws.close(1011, "disconnected"); }
}
