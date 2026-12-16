export { default } from "./worker.js";

// Private Durable Object. Only the authenticated Worker can call these
// routes. Persist the authenticated identity as a hibernating attachment.
export class NetworkEvents {
  constructor(ctx, env) {
    this.ctx = ctx;
    this.db = env.DB;
    this.network = env.NETWORK_ID;
  }

  async fetch(request) {
    const path = new URL(request.url).pathname;
    if (request.method === "GET" && path === "/connect") {
      const node = request.headers.get("X-Node");
      const fingerprint = request.headers.get("X-Fingerprint");
      if (!node || !fingerprint || request.headers.get("Upgrade") !== "websocket") {
        return new Response(null, { status: 403 });
      }
      if (this.ctx.getWebSockets(node).length >= 2 || this.ctx.getWebSockets().length >= 512) {
        return new Response(null, { status: 429 });
      }
      const [client, server] = Object.values(new WebSocketPair());
      this.ctx.acceptWebSocket(server, [node]);
      server.serializeAttachment({ node, fingerprint });
      return new Response(null, { status: 101, webSocket: client });
    }
    if (request.method !== "POST" || path !== "/sync") return new Response(null, { status: 404 });
    const recipient = request.headers.get("X-Recipient");
    const peers = recipient ? this.ctx.getWebSockets(recipient) : this.ctx.getWebSockets();
    if (!peers.length) return new Response(null, { status: 204 });
    const { results } = await this.db.prepare(`
      SELECT c.fingerprint, c.node_id FROM snapshots s JOIN clients c
        ON c.node_id IN (SELECT value FROM json_each(s.members))
      WHERE s.network=? AND c.role='node' AND c.active=1`
    ).bind(this.network).all();
    const active = new Map(results.map(p => [p.fingerprint, p.node_id]));
    for (const ws of peers) {
      try {
        const { node, fingerprint } = ws.deserializeAttachment();
        if (active.get(fingerprint) !== node) ws.close(1008, "disconnected");
        else ws.send("sync");
      } catch {
        // A closed socket must not interfere with the other nodes.
      }
    }
    return new Response(null, { status: 204 });
  }

  webSocketMessage(ws) { ws.close(1008, "receive only"); }
  webSocketClose(ws) { if (ws.readyState !== WebSocket.CLOSED) ws.close(1000); }
  webSocketError(ws) { ws.close(1011, "disconnected"); }
}
