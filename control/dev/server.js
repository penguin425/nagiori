// A private, volatile Worker and one local organization per make dev.
import { createHash, randomBytes, X509Certificate } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { build, stop as stopBuilder } from "esbuild";
import { convertV4MiniflareOptions, Miniflare } from "miniflare";
import { openEdge } from "./edge.js";

const lab = process.argv[2];
const read = file => readFileSync(join(lab, file), "utf8");
const capability = randomBytes(32).toString("hex");
let edge, simulator;

// Ask SQLite to parse the checked-in schema so multiline DDL and triggers
// stay intact when submitted to D1 as individual prepared statements.
function schema() {
  const scratch = new DatabaseSync(":memory:");
  try {
    scratch.exec(readFileSync(new URL("../schema.sql", import.meta.url), "utf8"));
    return scratch.prepare(`SELECT sql FROM sqlite_schema
      WHERE name NOT GLOB 'sqlite_*' AND sql IS NOT NULL ORDER BY rowid`).all();
  } finally {
    scratch.close();
  }
}

function fingerprint(name) {
  return new X509Certificate(read(name + ".pem")).fingerprint256.replaceAll(":", "").toLowerCase();
}

async function provision(db, route) {
  for (const { sql } of schema()) await db.prepare(sql).run();
  const authority = createHash("sha256").update(route.owner_keys).digest("hex");
  await db.batch([
    db.prepare("INSERT INTO tenant_identity VALUES (1,?,?,?,?,?)")
      .bind(route.organization, route.network, route.origin, authority, route.issuer_ski),
    db.prepare("INSERT INTO clients(fingerprint,role) VALUES (?,'publisher')").bind(fingerprint("publisher")),
    ...["administrator", "operator", "viewer"].map(role =>
      db.prepare("INSERT INTO administrators(fingerprint,role) VALUES (?,?)").bind(fingerprint(role), role)),
    ...["admin", "laptop", "server"].map(name =>
      db.prepare("INSERT INTO clients(fingerprint,role,node_id) VALUES (?,'node',?)").bind(fingerprint(name), name)),
  ]);
}

async function start() {
  const issuer = read("issuer-ski.txt").trim();
  const pin = read("owner-pin.txt").trim();
  const bundle = await build({
    entryPoints: [join(import.meta.dirname, "local.js")], write: false, bundle: true,
    platform: "browser", format: "esm", target: "es2022", logLevel: "silent",
  }).finally(stopBuilder);
  let ready = false;
  edge = await openEdge(lab, (url, init, auth) => {
    if (!ready) return new Response(null, { status: 503 });
    return simulator.dispatchFetch(url, {
      ...init, redirect: "manual",
      cf: { devCapability: capability, tlsClientAuth: { ...auth, certIssuerSKI: issuer } },
    });
  });
  const route = { organization: "demo", network: "lab", origin: edge.origin,
    database: "DB_DEMO", owner_keys: pin, issuer_ski: issuer, min_generation: 1 };
  simulator = new Miniflare(convertV4MiniflareOptions({
    host: "127.0.0.1", port: 0, cf: false, logRequests: false, modules: true,
    compatibilityDate: "2026-02-01", script: bundle.outputFiles[0].text,
    bindings: { TENANTS: JSON.stringify([route]), DEV_CAPABILITY: capability },
    d1Databases: ["DB_DEMO"], durableObjects: { EVENTS: { className: "NetworkEvents", useSQLite: true } },
    d1Persist: false, durableObjectsPersist: false,
  }));
  await simulator.ready;
  await provision(await simulator.getD1Database(route.database), route);
  // Verify the internal listener refuses even plausible local test headers.
  const probe = await simulator.dispatchFetch(edge.origin + "/v1/snapshot", {
    headers: { "X-Test-Cert": fingerprint("laptop") },
    cf: { tlsClientAuth: { certVerified: "SUCCESS", certPresented: "1", certRevoked: "0",
      certIssuerSKI: issuer, certFingerprintSHA256: fingerprint("laptop") } },
  });
  if (probe.status !== 403) throw new Error("unprotected internal listener");
  ready = true;
  console.log(edge.origin);
}

// EOF also stops the simulator if the launcher disappears unexpectedly.
const stop = new Promise(resolve => {
  for (const signal of ["SIGTERM", "SIGINT", "SIGHUP"]) process.once(signal, resolve);
  process.stdin.once("end", resolve).resume();
});
try {
  await start();
  await stop;
} catch (error) {
  console.error("Local Worker failed to start or stopped unexpectedly.", error.name);
  process.exitCode = 1;
} finally {
  await edge?.close();
  await simulator?.dispose();
  process.stdin.unref();
}
