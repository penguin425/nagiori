// Read only a trusted, quiescent copy. A Wrangler SQL export is materialized
// in memory under a restricted authorizer. Never give the dump a filesystem
// database, extension loading, ATTACH, virtual tables or application functions.
import { createHash } from "node:crypto";
import { lstatSync, readFileSync } from "node:fs";
import { DatabaseSync, constants as c } from "node:sqlite";
import { authority } from "../src/authority.js";
import { check, epoch, fields, hex, nodeId, readJson, sha256, snapshot } from "../src/validation.js";

const tables = {
  tenant_identity: "singleton",
  admin_mfa: "singleton",
  clients: "fingerprint",
  administrators: "fingerprint",
  management_audit: "id",
  enrollment_requests: "request_id",
  verified_notices: "network, sender, id",
  device_receipts: "network, node_id",
};

export function text(file, limit = 32768) {
  const stat = lstatSync(file);
  check(stat.isFile() && stat.size > 0 && stat.size <= limit);
  const data = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(readFileSync(file));
  check(!data.includes("\0"));
  return data;
}

export function json(path) {
  const data = text(path);
  const value = JSON.parse(data);
  // Reject duplicate keys and ambiguous number spellings in trusted inputs.
  check(JSON.stringify(value) === data.replace(/("(?:[^"\\]|\\.)*")|[ \t\r\n]+/g, "$1"));
  return value;
}

function open(path) {
  check(lstatSync(path).isFile());
  if (!path.endsWith(".sql")) return new DatabaseSync(path, { readOnly: true, allowExtension: false });
  const db = new DatabaseSync(":memory:", { allowExtension: false });
  try {
    db.enableDefensive(true);
    db.exec("PRAGMA trusted_schema=OFF");
    const allowed = new Set([c.SQLITE_INSERT, c.SQLITE_CREATE_TABLE, c.SQLITE_CREATE_TRIGGER,
      c.SQLITE_CREATE_INDEX, c.SQLITE_REINDEX, c.SQLITE_READ]);
    const functions = new Set(["length", "glob", "json_type", "json_valid", "replace", "char"]);
    db.setAuthorizer((op, a, b, schema, source) => {
      if (source || (schema && schema !== "main")) return c.SQLITE_DENY;
      if (allowed.has(op) || (op === c.SQLITE_UPDATE && a === "sqlite_master")
        || (op === c.SQLITE_DELETE && a === "sqlite_sequence")
        || (op === c.SQLITE_PRAGMA && a === "defer_foreign_keys" && b === "TRUE")
        || (op === c.SQLITE_FUNCTION && functions.has(b))) return c.SQLITE_OK;
      return c.SQLITE_DENY;
    });
    db.exec(text(path, 64 * 1024 * 1024));
    db.setAuthorizer(null);
    return db;
  } catch (error) {
    db.close();
    throw error;
  }
}

function digest(rows) {
  const h = createHash("sha256");
  for (const row of rows) h.update(JSON.stringify(row)).update("\n");
  return h.digest("hex");
}

function schemaHash(db) {
  return digest(db.prepare(`
    SELECT type,name,sql FROM sqlite_schema
    WHERE name NOT GLOB 'sqlite_*' AND name NOT GLOB '_cf_*' ORDER BY type,name`).iterate());
}

function expectedSchema() {
  const db = new DatabaseSync(":memory:");
  try {
    db.exec(readFileSync(new URL("../schema.sql", import.meta.url), "utf8"));
    return schemaHash(db);
  } finally {
    db.close();
  }
}

export async function ownerFrom(file) {
  const keys = json(file);
  fields(keys, ["public_key", "pq_public_key"]);
  check(hex(keys.public_key, 64) && hex(keys.pq_public_key, 5184));
  return authority({
    OWNER_KEYS: Buffer.from(keys.public_key + keys.pq_public_key, "hex").toString("base64"),
    MIN_GENERATION: 1,
  });
}

export async function verifyBody(body, scope, owner, historical = false) {
  const request = new Request(scope.origin, { method: "POST", body });
  const { data } = await readJson(request, 1024 * 1024);
  const now = Math.floor(Date.now() / 1000);
  // Only a replacement authorized by the renewal key may rescue an expired
  // lease. The original must match the independently stored checkpoint.
  check(!historical || (epoch(data.lease?.expires) && data.lease.expires <= now));
  const members = await snapshot(data, scope.network, historical ? data.lease.issued : now, owner);
  const { generation, manifest_hash, issued, expires } = data.lease;
  return { members, generation, manifest_hash, lease_issued: issued,
    lease_expires: expires, etag: '"' + await sha256(body) + '"' };
}

export async function inspect(path, owner, historical = false) {
  const db = open(path);
  try {
    db.exec("PRAGMA trusted_schema=OFF; PRAGMA query_only=ON; BEGIN");
    const one = query => {
      const rows = db.prepare(query).all();
      check(rows.length === 1);
      return rows[0];
    };
    check(one("PRAGMA quick_check(1)").quick_check === "ok");
    for (const name of [...Object.keys(tables), "verified_snapshots"]) {
      check(db.prepare("SELECT 1 FROM sqlite_schema WHERE type='table' AND name=?").get(name));
    }
    const identity = one("SELECT * FROM tenant_identity LIMIT 2");
    const { organization, network, origin, issuer_ski } = identity;
    check(identity.authority === owner.id && nodeId(organization) && nodeId(network) && hex(issuer_ski, 40));
    check(origin === new URL(origin).origin && origin.startsWith("https://"));
    const row = one("SELECT * FROM verified_snapshots LIMIT 2");
    check(row.authority === owner.id && row.network === network && row.version === 3);
    const { members, ...lease } = await verifyBody(row.body, identity, owner, historical);
    check(row.members === members && Object.entries(lease).every(([key, value]) => row[key] === value));
    const hashes = {};
    for (const [name, order] of Object.entries(tables)) {
      hashes[name] = digest(db.prepare(`SELECT * FROM ${name} ORDER BY ${order}`).iterate());
    }
    hashes.schema = schemaHash(db);
    const base = { organization, network, origin, issuer_ski, authority: owner.id, ...lease, hashes };
    // Retain read-only comparison support for pre-seal copies and checkpoints.
    if (!db.prepare("SELECT 1 FROM sqlite_schema WHERE name='recovery_seal'").get()) {
      return { version: 1, ...base };
    }
    check(hashes.schema === expectedSchema());
    const seal = one("SELECT (SELECT seal FROM recovery_seal WHERE singleton=1) AS seal").seal;
    check(seal === null || hex(seal, 64));
    const audit_id = one("SELECT coalesce(max(id),0) AS id FROM management_audit").id;
    check(epoch(audit_id));
    const mfa = one("SELECT EXISTS(SELECT 1 FROM admin_mfa WHERE singleton=1) AS enabled").enabled === 1;
    return { version: 2, ...base, seal, audit_id, mfa };
  } finally {
    db.close();
  }
}
