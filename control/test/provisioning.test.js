// Offline onboarding tests. No Wrangler account, deployed Worker or live D1.
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { DatabaseSync } from "node:sqlite";
import test from "node:test";
import { resolveTenant, validateRoutes } from "../src/tenants.js";
import { d1 } from "./d1.js";

const control = resolve(import.meta.dirname, "..");
const schema = readFileSync(join(control, "schema.sql"), "utf8");
const example = JSON.parse(readFileSync(join(control, "organizations.example.json"), "utf8"));

function setup(t) {
  const dir = mkdtempSync(join(tmpdir(), "nagiori provisioning "));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const out = join(dir, "generated");
  const source = join(dir, "registry.json");
  for (const [i, row] of example.entries()) {
    writeFileSync(join(dir, row.owner_keys), JSON.stringify({
      public_key: Buffer.alloc(32, i + 1).toString("hex"),
      pq_public_key: Buffer.alloc(2592, i + 1).toString("hex"),
    }));
  }
  const generate = (input = example, expected = 0) => {
    writeFileSync(source, typeof input === "string" ? input : JSON.stringify(input, null, 2));
    const result = spawnSync(process.execPath, [join(control, "tools/organizations.js"), source, out],
      { encoding: "utf8" });
    assert.ifError(result.error);
    assert.equal(result.status, expected, result.stderr);
    assert.ok(!result.stderr.includes(example[0].publisher));
  };
  return { generate, dir, out, file: name => readFileSync(join(out, name), "utf8") };
}

function database(t) {
  const db = new DatabaseSync(":memory:");
  t.after(() => db.close());
  db.exec(schema);
  return db;
}

test("G04 provisioning emits two configs, one pin per D1, and fresh scoped identities", async t => {
  const { generate, out, file } = setup(t);
  generate();
  assert.deepEqual(readdirSync(out).sort(),
    ["bootstrap-DB_ALPHA.sql", "bootstrap-DB_BETA.sql", "wrangler.toml", "wrangler.ws.toml"]);
  if (process.platform !== "win32") {
    assert.equal(statSync(out).mode & 0o077, 0);
    for (const f of readdirSync(out)) assert.equal(statSync(join(out, f)).mode & 0o077, 0);
  }
  const env = {};
  for (const [name, entry] of [["wrangler.toml", "worker.js"], ["wrangler.ws.toml", "ws.js"]]) {
    const config = file(name);
    assert.equal(resolve(out, JSON.parse(/^main = (.+)$/m.exec(config)[1])), join(control, "src", entry));
    assert.match(config, /^workers_dev = false$/m);
    assert.match(config, /^preview_urls = false$/m);
    assert.equal(config.includes("NetworkEvents"), entry === "ws.js");
    assert.ok(!/^NETWORK_ID =|^OWNER_KEYS =|^MIN_GENERATION =/m.test(config));
    const assignments = config.matchAll(/^(TENANTS|OWNER_KEYS_\w+) = (.+)$/gm);
    for (const [, key, value] of assignments) env[key] = JSON.parse(value);
    const list = validateRoutes(env);
    assert.equal(list.length, 2);
    for (const [i, row] of example.entries()) {
      assert.ok(config.includes('pattern = "' + new URL(row.origin).hostname + '", custom_domain = true'));
      assert.ok(config.includes('binding = "' + row.database + '"\ndatabase_id = "' + row.database_id + '"'));
      assert.ok(!config.includes(row.administrator) && !config.includes(row.publisher));
      assert.equal(list[i].owner_keys, Buffer.alloc(2624, i + 1).toString("base64"));
    }
  }
  const dbs = example.map(() => database(t));
  for (const [i, row] of example.entries()) {
    const db = dbs[i];
    db.exec(file("bootstrap-" + row.database + ".sql"));
    env[row.database] = d1(db);
    assert.equal(db.prepare("SELECT fingerprint FROM clients WHERE role='publisher'").get().fingerprint, row.publisher);
    assert.equal(db.prepare("SELECT fingerprint FROM administrators WHERE role='administrator'").get().fingerprint,
      row.administrator);
    assert.equal(db.prepare("SELECT count(*) AS n FROM sqlite_schema WHERE name LIKE 'nagiori_%'").get().n, 0);
  }
  for (const row of example) {
    const result = await resolveTenant(env, { url: row.origin, cf: { tlsClientAuth: { certIssuerSKI: row.issuer_ski } } });
    assert.equal(result.DB, env[row.database]);
    assert.equal(result.scope.organization, row.organization);
  }
  const original = file("wrangler.toml");
  generate(example, 1);
  assert.equal(file("wrangler.toml"), original);
});

test("G04 onboarding rejects duplicate credentials, ambiguous input and invalid identifiers before writing", t => {
  const { generate, out, dir } = setup(t);
  const [a, b] = example;
  for (const changes of [
    { origin: a.origin }, { origin: "https://beta.invalid:8443" }, { origin: "https://127.0.0.1" },
    { issuer_ski: a.issuer_ski }, { owner_keys: a.owner_keys }, { administrator: b.publisher },
    { publisher: a.administrator }, { administrator: "not-a-fingerprint" }, { database_id: a.database_id },
    { database_id: "not-a-d1-id" }, { database: "../alpha" }, { network: "x'); DROP TABLE clients; --" },
    { min_generation: 0 }, { extra: "unknown" },
  ]) generate([a, { ...b, ...changes }], 1);
  generate(JSON.stringify(example).replace('"network":', '"network":"hidden","network":'), 1);
  writeFileSync(join(dir, a.owner_keys), JSON.stringify({
    public_key: "00".repeat(32), pq_public_key: "00".repeat(2592), secret: "private material",
  }));
  generate(example, 1);
  assert.ok(!existsSync(out));
});

test("G04 the generated registry fits the per-variable budget independently of the owner pins", t => {
  const { generate, dir, out } = setup(t);
  const registry = Array.from({ length: 16 }, (_, i) => {
    const n = i.toString(16);
    const owner = "pin-" + n + ".json";
    writeFileSync(join(dir, owner), JSON.stringify({
      public_key: Buffer.alloc(32, i + 1).toString("hex"),
      pq_public_key: Buffer.alloc(2592, i + 1).toString("hex"),
    }));
    return { ...example[0], organization: "lab" + n, owner_keys: owner,
      origin: "https://" + n + ".example.com", database: "DB_" + i,
      database_id: n + example[0].database_id.slice(1), issuer_ski: n.repeat(40),
      administrator: "1" + n.repeat(63), publisher: "2" + n.repeat(63) };
  });
  generate(registry.map(r => ({ ...r, origin: r.origin + (".a".repeat(110)) })), 1);
  assert.ok(!existsSync(out));
  generate(registry);
});

test("G04 bootstrap refuses reuse and rolls back all identity writes on the last failing insert", t => {
  const { generate, file } = setup(t);
  generate();
  const a = file("bootstrap-DB_ALPHA.sql"), b = file("bootstrap-DB_BETA.sql");
  for (const prior of [
    a, b,
    "INSERT INTO clients(fingerprint,role,active) VALUES (lower(hex(randomblob(32))),'publisher',0)",
    "INSERT INTO administrators(fingerprint,role) VALUES (lower(hex(randomblob(32))),'viewer')",
    "INSERT INTO verified_snapshots VALUES ('x','lab',3,1,'h',0,0,'t','[]','{}')",
    "INSERT INTO verified_notices VALUES ('lab',1,'h','a','b','n',0,'{}')",
    "INSERT INTO enrollment_requests VALUES ('r','lab','a','o','t','c','n',1,'f','{}',0,'rejected',NULL)",
    "INSERT INTO management_audit VALUES (1,'a','lab','f',0,'op','role','action','member')",
    "INSERT INTO recovery_seal VALUES (1,lower(hex(randomblob(32))))",
    "INSERT INTO device_receipts VALUES ('lab','a','n','c','t',1,0,1)",
    "CREATE TABLE snapshots(network TEXT)",
    "CREATE TABLE other_app(name TEXT)",
    "CREATE TRIGGER unavailable BEFORE INSERT ON clients BEGIN SELECT RAISE(ABORT,'unavailable'); END",
  ]) {
    const sql = database(t);
    sql.exec(prior);
    const identities = () => ["tenant_identity", "clients", "administrators"].map(table =>
      sql.prepare("SELECT * FROM " + table).all());
    const before = identities();
    assert.throws(() => sql.exec(a), /expected an empty nagiori database|unavailable/);
    assert.deepEqual(identities(), before);
  }
});
