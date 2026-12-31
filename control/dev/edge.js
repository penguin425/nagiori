// Local development only. Authenticate the TLS socket before calling the
// simulator. No request header can select a network or supply an identity.
import { once } from "node:events";
import { readFileSync } from "node:fs";
import { createServer } from "node:https";
import { join } from "node:path";
import { WebSocket, WebSocketServer } from "ws";

const MAX_BODY = 1024 * 1024;

function authenticate(req, host) {
  const headers = req.headersDistinct;
  if (!req.socket.authorized || headers.host?.length !== 1 || headers.host[0] !== host
    || headers.origin || !/^\/v1\/[a-z]+(?:\/[a-f0-9]{32})?$/.test(req.url)) return;
  const cert = req.socket.getPeerX509Certificate();
  if (!cert || !(cert.validToDate.getTime() > Date.now())) return;
  // The disposable CA has no revocation service. D1 still checks whether
  // the verified certificate is active on every authenticated operation.
  return {
    certVerified: "SUCCESS", certPresented: "1", certRevoked: "0",
    certFingerprintSHA256: cert.fingerprint256, certNotAfter: cert.validTo,
  };
}

async function api(req, res, host, forward) {
  res.setHeader("Cache-Control", "private, no-store");
  res.setHeader("Connection", "close");
  const auth = authenticate(req, host);
  if (!auth) return res.writeHead(403).end();
  if (!["GET", "POST"].includes(req.method) || req.headers["content-encoding"] !== undefined
    || req.headers["transfer-encoding"] !== undefined) return res.writeHead(400).end();
  const length = Number(req.headers["content-length"] ?? 0);
  if (length > MAX_BODY) return res.writeHead(413).end();
  if (req.method === "GET" && length) return res.writeHead(400).end();

  const init = { method: req.method, headers: {} };
  for (const name of ["content-type", "if-none-match", "authorization"]) {
    const values = req.headersDistinct[name];
    if (values?.length > 1) return res.writeHead(400).end();
    if (values) init.headers[name] = values[0];
  }
  if (req.method === "POST") {
    if (!length) return res.writeHead(400).end();
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    // Node's HTTP parser enforces the Content-Length framing above.
    init.body = Buffer.concat(chunks);
    if (init.body.length !== length) return res.writeHead(400).end();
  }
  const response = await forward("https://" + host + req.url, init, auth);
  const etag = response.headers.get("etag");
  if (etag) res.setHeader("ETag", etag);
  res.setHeader("Content-Type", "application/json");
  res.setHeader("X-Content-Type-Options", "nosniff");
  if (response.status === 204 || response.status === 304) return res.writeHead(response.status).end();
  const data = Buffer.from(await response.arrayBuffer());
  res.writeHead(response.status, { "Content-Length": data.length }).end(data);
}

async function events(req, socket, head, host, forward, sockets) {
  socket.on("error", () => socket.destroy());
  const deny = status => socket.end(`HTTP/1.1 ${status} Denied\r\nConnection: close\r\nContent-Length: 0\r\n\r\n`);
  const auth = authenticate(req, host);
  if (!auth || req.method !== "GET" || req.url !== "/v1/events"
    || req.headers.upgrade?.toLowerCase() !== "websocket") return deny(403);
  const result = await forward("https://" + host + req.url,
    { method: "GET", headers: { upgrade: "websocket" } }, auth);
  const upstream = result.webSocket;
  if (result.status !== 101 || !upstream) return deny(result.status >= 400 ? result.status : 502);
  let accepted = false;
  const stop = () => {
    try {
      // A disconnect or a rejected handshake can precede the bridge.
      // Miniflare requires accept() even for an immediate close.
      if (!accepted) upstream.accept();
      upstream.close(1000);
    } catch { /* Already disconnected. */ }
  };
  if (socket.destroyed) return stop();
  socket.once("close", stop);
  sockets.handleUpgrade(req, socket, head, client => {
    client.on("error", () => client.terminate());
    client.on("message", () => client.close(1008, "receive only"));
    upstream.addEventListener("error", () => client.terminate());
    upstream.addEventListener("close", ({ code }) => {
      client.close(code === 1000 || code === 1008 ? code : 1011);
    });
    upstream.addEventListener("message", event => {
      if (event.data !== "sync" || client.bufferedAmount > 4096) return client.terminate();
      if (client.readyState === WebSocket.OPEN) client.send("sync");
    });
    upstream.accept();
    accepted = true;
  });
}

export async function openEdge(dir, forward) {
  const read = file => readFileSync(join(dir, file));
  const server = createServer({
    cert: read("edge.pem"), key: read("edge.key"), ca: read("ca.pem"),
    minVersion: "TLSv1.3", maxVersion: "TLSv1.3",
    requestCert: true, rejectUnauthorized: true,
    handshakeTimeout: 5000, headersTimeout: 5000, requestTimeout: 15000,
  });
  const sockets = new WebSocketServer({ noServer: true, maxPayload: 1024, perMessageDeflate: false });
  const connections = new Set();
  server.maxConnections = 64;
  server.on("connection", socket => {
    connections.add(socket);
    socket.once("close", () => connections.delete(socket));
  });
  server.on("request", (req, res) => {
    api(req, res, host, forward).catch(() => {
      if (res.headersSent) res.destroy();
      else res.writeHead(502).end();
    });
  });
  server.on("upgrade", (req, socket, head) => {
    events(req, socket, head, host, forward, sockets).catch(() => socket.destroy());
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const host = "127.0.0.1:" + server.address().port;
  return {
    origin: "https://" + host,
    async close() {
      const closed = new Promise(resolve => server.close(resolve));
      sockets.close();
      for (const socket of connections) socket.destroy();
      await closed;
    },
  };
}
