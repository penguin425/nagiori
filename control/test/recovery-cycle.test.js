// End-to-end recovery from a trusted independent checkpoint through the
// Worker gate. Use the CLI as a separate process as an operator would.
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import test from "node:test";
import worker from "../src/worker.js";
import { d1 } from "./d1.js";
import { fixture, ownerPin, ownerPublic, signLease } from "./fixtures.js";

const hash = data => createHash("sha256").update(data).digest("hex");
const quote = value => "'" + value.replaceAll("'", "''") + "'";
const checker = join(import.meta.dirname, "../tools/recovery.js");
const schema = readFileSync(new URL("../schema.sql", import.meta.url), "utf8");
const origin = "https://north.invalid";
const issuer = "b".repeat(40);
const client = hash("node");
const authority = hash(ownerPin);

function lab(t) {
  const dir = mkdtempSync(join(tmpdir(), "nagiori-restore-"));
  const file = path => join(dir, path);
  const read = path => readFileSync(file(path), "utf8");
  const put = (path, data) => writeFileSync(file(path), data);
  const sql = new DatabaseSync(file("copy.sqlite"));
  t.after(() => {
    sql.close();
    rmSync(dir, { recursive: true, force: true });
  });
  put("owner.json", JSON.stringify(ownerPublic));
  const { document } = fixture(9);
  const { generation, manifest_hash, issued, expires } = document.lease;
  const body = JSON.stringify(document);
  const inserts = `
    INSERT INTO tenant_identity VALUES(1,'north','lab','${origin}','${authority}','${issuer}');
    INSERT INTO clients VALUES('${client}','node','server',1); INSERT INTO clients VALUES('${hash("lost")}','node','admin',0);
    INSERT INTO verified_snapshots VALUES('${authority}','lab',3,${generation},'${manifest_hash}',
      ${issued},${expires},'"${hash(body)}"','["admin","server"]',${quote(body)});
    INSERT INTO management_audit VALUES(2,'north','lab','${authority}',${issued},'${hash("admin")}',
      'administrator','device.disable','admin');
    INSERT INTO enrollment_requests VALUES(
      'req','lab','${authority}','${origin}','spent','cert','tablet',1,'fp','{}',${issued},'rejected',NULL);
    INSERT INTO admin_mfa VALUES (1);`;
  sql.exec(schema + inserts);
  const objects = sql.prepare("SELECT type,sql FROM sqlite_schema WHERE name NOT GLOB 'sqlite_*' ORDER BY rowid").all();
  const ddl = table => objects.filter(o => (o.type === "table") === table).map(o => o.sql + ";").join("\n");
  // Wrangler exports the table contents before creating triggers and indexes.
  put("export.sql", ["PRAGMA defer_foreign_keys=TRUE;", ddl(true), inserts, ddl(false)].join("\n"));
  const env = { DB_ALPHA: d1(sql), RECOVERY_DB_ALPHA: "quarantine",
    TENANTS: JSON.stringify([{ organization: "north", network: "lab", owner_keys: ownerPin, origin,
      issuer_ski: issuer, min_generation: 1, database: "DB_ALPHA" }]) };
  async function status(cert = client) {
    const request = new Request(origin + "/v1/snapshot");
    request.cf = { tlsClientAuth: { certVerified: "SUCCESS", certPresented: "1",
      certRevoked: "0", certIssuerSKI: issuer, certFingerprintSHA256: cert } };
    return (await worker.fetch(request, env, {})).status;
  }
  function run(action, expected = 0, extra = [], source = "copy.sqlite", checkpoint = "check.json") {
    const result = spawnSync(process.execPath, [checker, action, source, "owner.json", checkpoint, ...extra],
      { cwd: dir, encoding: "utf8", timeout: 15000 });
    assert.ifError(result.error);
    assert.equal(result.status, expected, action + ": " + result.stderr);
    for (const secret of [authority, client, ownerPublic.public_key, "INSERT INTO"]) {
      assert.ok(!(result.stderr + result.stdout).includes(secret));
    }
  }
  return { dir, env, sql, file, read, put, status, run, document };
}

test("G05 quarantine, SQL export, seal, second verification, re-open and rotate", async t => {
  const { env, sql, file, read, status, run } = lab(t);
  run("record", 0, [], "export.sql");
  run("check");
  assert.equal(await status(), 503);
  run("prepare", 0, ["plan"]);
  run("prepare", 1, ["plan"]);
  run("confirm", 1, ["plan"]);
  assert.ok(!existsSync(file("plan/binding.txt")));
  sql.exec(read("plan/apply.sql"));
  assert.equal(await status(), 503);
  delete env.RECOVERY_DB_ALPHA;
  assert.equal(await status(), 503);
  sql.exec("BEGIN");
  assert.throws(() => sql.exec(read("plan/apply.sql")), /wrong recovery target/);
  sql.exec("ROLLBACK");
  run("confirm", 0, ["plan"]);
  run("confirm", 1, ["plan"]);
  run("check", 0, [], "copy.sqlite", "plan/next-checkpoint.json");
  env.RECOVERY_DB_ALPHA = read("plan/binding.txt");
  assert.equal(await status(), 200);
  assert.equal(await status(hash("lost")), 403);
  const pin = JSON.parse(env.RECOVERY_DB_ALPHA);
  assert.equal(pin.mfa, true);
  assert.equal(pin.audit_id, 2);
  run("prepare", 0, ["rotate"], "copy.sqlite", "plan/next-checkpoint.json");
  sql.exec(read("rotate/apply.sql"));
  assert.equal(await status(), 503);
  run("confirm", 0, ["rotate"], "copy.sqlite", "plan/next-checkpoint.json");
  env.RECOVERY_DB_ALPHA = read("rotate/binding.txt");
  assert.equal(await status(), 200);
});

test("G05 missing spent tokens or disabled credentials prevent activation after SQL", t => {
  const { sql, file, read, run } = lab(t);
  run("record");
  run("prepare", 0, ["plan"]);
  sql.exec(read("plan/apply.sql"));
  sql.exec("DELETE FROM enrollment_requests");
  run("confirm", 1, ["plan"]);
  assert.ok(!existsSync(file("plan/binding.txt")));
  run("prepare", 1, ["again"]);
  assert.ok(!existsSync(file("again")));
});

test("G05 apply is scoped, preserves prior seal and rejects altered plans", t => {
  const { sql, file, read, put, run } = lab(t);
  run("record");
  run("prepare", 0, ["plan"]);
  sql.exec("UPDATE tenant_identity SET organization='south'");
  sql.exec("BEGIN");
  assert.throws(() => sql.exec(read("plan/apply.sql")), /wrong recovery target/);
  sql.exec("ROLLBACK");
  assert.equal(sql.prepare("SELECT * FROM recovery_seal").get(), undefined);
  sql.exec("UPDATE tenant_identity SET organization='north'");
  sql.exec(read("plan/apply.sql"));
  const plan = JSON.parse(read("plan/plan.json"));
  put("plan/plan.json", JSON.stringify({ ...plan, checkpoint: hash("other") }));
  run("confirm", 1, ["plan"]);
  assert.ok(!existsSync(file("plan/binding.txt")));
});

test("G05 a captured expired lease requires a new, valid signature on the exact same manifest", async t => {
  const { env, sql, read, put, status, run, document } = lab(t);
  // Capture a checkpoint when the original signed lease was still current.
  const old = structuredClone(document);
  old.lease.expires = document.lease.issued + 5;
  signLease(old.lease);
  const original = JSON.stringify(old);
  sql.prepare("UPDATE verified_snapshots SET lease_expires=?,etag=?,body=?")
    .run(old.lease.expires, '"' + hash(original) + '"', original);
  run("record", 1);
  run("record", 0, [], "export.sql");
  const check = JSON.parse(read("check.json"));
  put("check.json", JSON.stringify({ ...check, lease_expires: old.lease.expires, etag: '"' + hash(original) + '"' }));
  run("check", 1);
  run("prepare", 1, ["plan"]);
  const renewal = () => run("prepare", 1, ["plan", "renewal.json"]);
  put("renewal.json", original);
  renewal();
  put("renewal.json", JSON.stringify(fixture(10).document));
  renewal();
  document.lease.issued++;
  put("renewal.json", JSON.stringify(document));
  renewal();
  signLease(document.lease);
  const renewed = JSON.stringify(document, null, 2) + " ".repeat(102400);
  put("renewal.json", renewed);
  run("prepare", 0, ["plan", "renewal.json"]);
  const command = read("plan/apply.sql");
  assert.ok(command.split("\n").every(line => line.length < 70000));
  sql.exec(command);
  assert.equal(sql.prepare("SELECT body FROM verified_snapshots").get().body, renewed);
  run("confirm", 0, ["plan"]);
  env.RECOVERY_DB_ALPHA = read("plan/binding.txt");
  assert.equal(await status(), 200);
  run("check", 0, [], "copy.sqlite", "plan/next-checkpoint.json");
});

test("G05 SQLite import denies filesystem access, schema changes and untrusted commands", t => {
  const { file, put, read, run } = lab(t);
  const good = read("export.sql");
  for (const extra of [
    "ATTACH DATABASE 'side.sqlite' AS other;",
    "PRAGMA writable_schema=ON;",
    "CREATE VIRTUAL TABLE unsafe USING fts5(body);",
    "CREATE TABLE unexpected(a);",
    "SELECT load_extension('unknown');",
    "VACUUM INTO 'side.sqlite';",
    "DROP TRIGGER retire_removed_members;",
    "\0not SQL",
  ]) {
    put("bad.sql", good + "\n" + extra);
    run("record", 1, [], "bad.sql");
    assert.ok(!existsSync(file("side.sqlite")));
    assert.ok(!existsSync(file("check.json")));
  }
});

test("G05 a trusted live export can raise the audit floor and cannot lower it again", async t => {
  const { env, sql, file, read, run, status } = lab(t);
  run("record");
  run("advance", 1, ["no-seal"]);
  run("prepare", 0, ["plan"]);
  sql.exec(read("plan/apply.sql"));
  run("confirm", 0, ["plan"]);
  env.RECOVERY_DB_ALPHA = read("plan/binding.txt");
  const advance = (dir, code, source = "plan") =>
    run("advance", code, [dir], "copy.sqlite", source + "/next-checkpoint.json");
  sql.exec("UPDATE clients SET active=0");
  advance("unlogged", 1);
  sql.prepare("INSERT INTO management_audit VALUES(3,'north','lab',?,unixepoch(),?,'administrator','device.disable','server')")
    .run(authority, hash("admin"));
  advance("next", 0);
  env.RECOVERY_DB_ALPHA = read("next/binding.txt");
  assert.equal(await status(), 403);
  sql.exec("DELETE FROM management_audit WHERE id=3; UPDATE clients SET active=1 WHERE node_id='server'");
  assert.equal(await status(), 503);
  advance("downgrade", 1, "next");
  assert.ok(!existsSync(file("downgrade")));
  sql.exec("DELETE FROM admin_mfa");
  advance("no-mfa", 1);
});
