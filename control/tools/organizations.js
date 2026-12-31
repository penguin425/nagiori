// Offline only. Generate fresh D1 bootstrap scripts and two alternative
// Worker configurations. Keep generated files in place relative to src/.
import { createHash } from "node:crypto";
import { lstatSync, mkdirSync, readFileSync, realpathSync, writeFileSync } from "node:fs";
import { isIP } from "node:net";
import { basename, dirname, join, relative, resolve, sep } from "node:path";
import { validateRoutes } from "../src/tenants.js";
import { fields, hex } from "../src/validation.js";

const control = resolve(import.meta.dirname, "..");
const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const quote = value => "'" + value.replaceAll("'", "''") + "'";

function requireValid(condition) {
  if (!condition) throw new Error();
}

function input(path) {
  const meta = lstatSync(path);
  requireValid(meta.isFile() && meta.size <= 128 * 1024);
  const text = new TextDecoder("utf-8", { fatal: true }).decode(readFileSync(path));
  const value = JSON.parse(text);
  // Reject duplicate keys. Keep whitespace inside path strings intact.
  const compact = text.replace(/("(?:[^"\\]|\\.)*")|[ \t\r\n]+/g, "$1");
  requireValid(JSON.stringify(value) === compact);
  return value;
}

function readRegistry(path) {
  const records = input(path);
  requireValid(Array.isArray(records) && records.length > 0 && records.length <= 16);
  const seen = new Set();
  const pins = {};
  const routes = records.map(row => {
    fields(row, ["organization", "network", "origin", "database", "database_id",
      "owner_keys", "min_generation", "issuer_ski", "administrator", "publisher"]);
    const { database_id, administrator, publisher, ...route } = row;
    requireValid(typeof database_id === "string" && uuid.test(database_id) && /[1-9a-f]/.test(database_id));
    requireValid(hex(administrator, 64) && hex(publisher, 64));
    for (const key of [database_id, administrator, publisher]) {
      requireValid(!seen.has(key));
      seen.add(key);
    }
    const { hostname, port } = new URL(route.origin);
    requireValid(!port && hostname.includes(".") && !hostname.startsWith("[") && !isIP(hostname));
    const owner = input(resolve(dirname(path), route.owner_keys));
    fields(owner, ["public_key", "pq_public_key"]);
    requireValid(hex(owner.public_key, 64) && hex(owner.pq_public_key, 5184));
    route.owner_keys = "OWNER_KEYS_" + route.database.slice(3);
    pins[route.owner_keys] = Buffer.from(owner.public_key + owner.pq_public_key, "hex").toString("base64");
    return route;
  });
  const vars = { TENANTS: JSON.stringify(routes), ...pins };
  // Limit each deployment variable independently, including the pin-free registry.
  requireValid(Object.values(vars).every(value => Buffer.byteLength(value) <= 5 * 1024));
  const verified = validateRoutes(vars);
  return { vars, records: records.map((r, i) => ({ ...r, ...verified[i] })) };
}

function config(out, file, { vars, records }) {
  const template = readFileSync(join(control, file), "utf8");
  const start = template.indexOf("[vars]");
  const end = template.indexOf(file === "wrangler.toml" ? "[triggers]" : "[[durable_objects.bindings]]");
  const main = /^main = "(src\/(?:worker|ws)\.js)"$/m.exec(template);
  requireValid(start > 0 && end > start && main && template.startsWith('name = "nagiori-control"'));
  const entry = relative(out, join(control, main[1])).split(sep).join("/");
  const header = template.slice(0, start)
    .replace('name = "nagiori-control"', 'name = "nagiori-organizations"')
    .replace(main[0], () => "main = " + JSON.stringify(entry));
  return [
    header.trimEnd(), "routes = [",
    ...records.map(r => '  { pattern = "' + new URL(r.origin).hostname + '", custom_domain = true },'),
    "]", "", "[vars]",
    ...Object.entries(vars).map(([key, value]) => key + " = " + JSON.stringify(value)),
    ...records.flatMap(r => ["", "[[d1_databases]]",
      'binding = "' + r.database + '"', 'database_id = "' + r.database_id + '"']),
    "", template.slice(end),
  ].join("\n");
}

// D1 does not accept explicit BEGIN TRANSACTION. A single INSERT into a
// temporary-purpose view invokes all three writes in one SQLite statement.
// Dropping the view also removes its trigger. Never attach a setup trigger to
// a live table, even when a failed import leaves setup objects behind.
function bootstrap(row) {
  const authority = createHash("sha256").update(row.owner_keys).digest("hex");
  const identity = [row.organization, row.network, row.origin, authority, row.issuer_ski];
  const tables = ["tenant_identity", "administrators", "clients", "management_audit",
    "verified_snapshots", "verified_notices", "enrollment_requests", "device_receipts", "admin_mfa",
    "recovery_seal"];
  return [
    "-- Fresh database only. Apply schema.sql first. Verify the target binding and UUID.",
    "-- " + row.database + " " + row.database_id,
    "CREATE VIEW nagiori_bootstrap AS SELECT 1 AS singleton;",
    "CREATE TRIGGER nagiori_initialize INSTEAD OF INSERT ON nagiori_bootstrap BEGIN",
    "  SELECT RAISE(ABORT, 'expected an empty nagiori database') WHERE",
    ...tables.map(t => "    EXISTS (SELECT 1 FROM " + t + ") OR"),
    "    EXISTS (SELECT 1 FROM sqlite_schema WHERE type='table'",
    "      AND name NOT GLOB 'sqlite_*' AND name NOT GLOB '_cf_*'",
    "      AND name NOT IN (" + tables.map(quote).join(",") + "));",
    "  INSERT INTO tenant_identity(singleton,organization,network,origin,authority,issuer_ski)",
    "    VALUES (1," + identity.map(quote).join(",") + ");",
    "  INSERT INTO administrators(fingerprint,role) VALUES (" + quote(row.administrator) + ",'administrator');",
    "  INSERT INTO clients(fingerprint,role) VALUES (" + quote(row.publisher) + ",'publisher');",
    "END;",
    "INSERT INTO nagiori_bootstrap(singleton) VALUES (1);",
    "DROP VIEW nagiori_bootstrap;",
    "",
  ].join("\n");
}

try {
  if (process.argv.length !== 4) throw new Error();
  const registry = readRegistry(resolve(process.argv[2]));
  const destination = resolve(process.argv[3]);
  const out = join(realpathSync(dirname(destination)), basename(destination));
  const files = ["wrangler.toml", "wrangler.ws.toml"].map(file => [file, config(out, file, registry)]);
  for (const row of registry.records) files.push(["bootstrap-" + row.database + ".sql", bootstrap(row)]);
  mkdirSync(out, { mode: 0o700 });
  for (const [name, data] of files) writeFileSync(join(out, name), data, { mode: 0o600, flag: "wx" });
  console.log("Created two alternative Worker configurations and " + registry.records.length + " D1 setup scripts.");
} catch {
  console.error("Usage: node tools/organizations.js <registry.json> <new-output-dir>");
  console.error("Check the registry, public key files, trusted templates and unused output path.");
  process.exitCode = 1;
}
