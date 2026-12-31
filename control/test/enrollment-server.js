// Disposable loopback Worker harness for enrollment and management tests. Derive the
// client identity from the TLS socket, never from a header or request body.
import { createHash, X509Certificate } from "node:crypto";
import { readFileSync, unlinkSync } from "node:fs";
import { createServer } from "node:https";
import { DatabaseSync } from "node:sqlite";
import { Readable } from "node:stream";
import worker from "../src/worker.js";
import { d1 } from "./d1.js";

const sql = new DatabaseSync(":memory:");
sql.exec(readFileSync(new URL("../schema.sql", import.meta.url), "utf8"));
function fingerprint(name) {
  return new X509Certificate(readFileSync(name + ".pem")).fingerprint256.replaceAll(":", "").toLowerCase();
}
sql.prepare("INSERT INTO clients(fingerprint,role) VALUES (?,'publisher')")
  .run(fingerprint("client"));
const ownerKeys = readFileSync("owner-pin.txt", "ascii").trim();
// This server trusts exactly one disposable CA. Its subject key identifier
// comes from that CA at startup, independent of incoming requests.
const issuer = process.argv[2];
let env;
async function provision(origin) {
  if (!issuer) return { NETWORK_ID: "lab", OWNER_KEYS: ownerKeys, MIN_GENERATION: 1, DB: d1(sql) };
  const route = { organization: "demo", network: "lab", origin, database: "DB_ONE",
    owner_keys: ownerKeys, min_generation: 1, issuer_ski: issuer };
  const authority = createHash("sha256").update(ownerKeys).digest("hex");
  sql.prepare(`INSERT INTO tenant_identity(singleton,organization,network,origin,authority,issuer_ski)
    VALUES(1,?,?,?,?,?)`).run(route.organization, route.network, origin, authority, issuer);
  for (const [name, role] of [["admin", "administrator"], ["operator", "operator"], ["viewer", "viewer"]]) {
    sql.prepare("INSERT INTO administrators(fingerprint,role) VALUES (?,?)").run(fingerprint(name), role);
  }
  sql.prepare("INSERT INTO clients(fingerprint,role,node_id) VALUES (?,'node','laptop')").run(fingerprint("laptop"));
  const bindings = { TENANTS: JSON.stringify([route]), DB_ONE: d1(sql) };
  if (process.argv[3] === "--mfa") {
    const { mfaTokens } = await import("./mfa-tokens.js");
    sql.prepare("INSERT INTO admin_mfa(singleton) VALUES(1)").run();
    bindings.MFA_DB_ONE = await mfaTokens(origin, fingerprint);
  }
  return bindings;
}

// Consume each local fault marker atomically, before invoking the Worker.
const failures = new Map([
  ["/v1/publish", "fail-publish-once"],
  ["/v1/enroll", "fail-enroll-once"],
]);

function failOnce(req) {
  const marker = failures.get(req.url);
  if (req.method !== "POST" || !marker) return false;
  try {
    unlinkSync(marker);
    return true;
  } catch (error) {
    if (error.code !== "ENOENT") throw error;
    return false;
  }
}

const server = createServer({
  cert: readFileSync("server.pem"), key: readFileSync("server.key"), ca: readFileSync("ca.pem"),
  minVersion: "TLSv1.3", requestCert: true, rejectUnauthorized: true,
}, async (req, res) => {
  try {
    const cert = req.socket.getPeerX509Certificate();
    if (!req.socket.authorized || !cert) return res.writeHead(403).end();
    if (failOnce(req)) {
      for await (const _ of req) { /* Drain the upload before replying. */ }
      return res.writeHead(503, { "content-length": 0 }).end();
    }
    const origin = "https://127.0.0.1:" + server.address().port;
    const request = new Request(origin + req.url, {
      method: req.method, headers: req.headers,
      ...(req.method === "POST" && { body: Readable.toWeb(req), duplex: "half" }),
    });
    request.cf = { tlsClientAuth: {
      certVerified: "SUCCESS", certPresented: "1", certRevoked: "0",
      certFingerprintSHA256: cert.fingerprint256, certNotAfter: cert.validTo, certIssuerSKI: issuer,
    } };
    const result = await worker.fetch(request, env, { waitUntil() {} });
    const body = Buffer.from(await result.arrayBuffer());
    const headers = Object.fromEntries(result.headers);
    if (result.status !== 204 && result.status !== 304) headers["content-length"] = body.length;
    res.writeHead(result.status, headers).end(body);
  } catch {
    res.writeHead(500).end();
  }
});
server.listen(0, "127.0.0.1", async () => {
  const port = server.address().port;
  env = await provision("https://127.0.0.1:" + port);
  console.log(port);
});
