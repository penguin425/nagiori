// T17. A stale restore with a valid signed snapshot can still lose a
// revocation, a consumed invitation or a scoped administrator change.
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import test from "node:test";
import { fixture, ownerPublic, ownerPin } from "./fixtures.js";

const hash = text => createHash("sha256").update(text).digest("hex");
const checker = join(import.meta.dirname, "../tools/recovery.js");
const client = "f".repeat(64);
function setup(t) {
  const dir = mkdtempSync(join(tmpdir(), "nagiori-restore-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const path = join(dir, "copy.sqlite");
  const db = new DatabaseSync(path);
  t.after(() => db.close());
  const authority = hash(ownerPin);
  writeFileSync(join(dir, "public.json"), JSON.stringify(ownerPublic));
  db.exec(readFileSync(new URL("../schema.sql", import.meta.url), "utf8"));
  db.prepare("INSERT INTO tenant_identity VALUES(1,'north','lab','https://north.invalid',?,?)")
    .run(authority, "a".repeat(40));
  db.prepare("INSERT INTO clients VALUES(?,'node','server',0)").run(client);
  db.prepare("INSERT INTO administrators VALUES(?,'viewer',1)").run("c".repeat(64));
  db.exec("INSERT INTO admin_mfa VALUES (1)");
  db.prepare(`INSERT INTO enrollment_requests VALUES(
    'spent','lab',?,'https://north.invalid','digest','cert','tablet',1,'fp','{}',unixepoch(),'rejected',NULL)`)
    .run(authority);
  function publish(generation) {
    const { document } = fixture(generation);
    const body = JSON.stringify(document);
    const lease = document.lease;
    db.prepare(`INSERT OR REPLACE INTO verified_snapshots VALUES(?,'lab',3,?,?,?,?,?,'["admin","server"]',?)`)
      .run(authority, generation, lease.manifest_hash, lease.issued, lease.expires, '"' + hash(body) + '"', body);
  }
  publish(3);
  function run(action, status) {
    const before = hash(readFileSync(path));
    const result = spawnSync(process.execPath, [checker, action, path, "public.json", "checkpoint.json"],
      { cwd: dir, encoding: "utf8" });
    assert.ifError(result.error);
    assert.equal(result.status, status, result.stderr);
    assert.equal(hash(readFileSync(path)), before);
    assert.ok(!(result.stderr + result.stdout).includes(client));
    return result.stderr;
  }
  run("record", 0);
  return { db, run, publish };
}

test("G05 offline recovery detects lost revocation, spent invitation, MFA or role and never writes the database", t => {
  const { db, run } = setup(t);
  run("check", 0);
  run("record", 1);
  db.exec("UPDATE clients SET active=1; DELETE FROM enrollment_requests; DELETE FROM admin_mfa; UPDATE administrators SET role='operator'");
  const report = run("check", 1);
  for (const table of ["clients", "enrollment_requests", "admin_mfa", "administrators"]) assert.ok(report.includes(table));
});

test("G05 a valid earlier generation and an inconsistent lease both fail recovery", t => {
  const { db, run, publish } = setup(t);
  publish(2);
  assert.match(run("check", 1), /generation/);
  db.exec("UPDATE verified_snapshots SET lease_expires=lease_expires+1");
  run("check", 1);
  db.exec("UPDATE tenant_identity SET organization='another'; DROP TRIGGER retire_removed_members");
  run("check", 1);
});
