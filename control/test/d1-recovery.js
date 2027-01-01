// T17 rehearsal on Wrangler's local D1 with synthetic data. Run npm run test:d1.
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { fixture, joinFixture, ownerPin, ownerPublic, signLease } from "./fixtures.js";

const hash = data => createHash("sha256").update(data).digest("hex");
const root = resolve(import.meta.dirname, "..");
const wrangler = resolve(process.argv[2] ?? join(root, "node_modules/wrangler/bin/wrangler.js"));
const dir = mkdtempSync(join(tmpdir(), "nagiori-d1-recovery-"));
const file = name => join(dir, name);
const save = (name, data) => writeFileSync(file(name), data, { mode: 0o600, flag: "wx" });
const read = name => readFileSync(file(name), "utf8");
const invoke = (script, ...args) => execFileSync(process.execPath, [script, ...args], {
  cwd: dir, encoding: "utf8", timeout: 60000, stdio: "pipe",
  env: { HOME: dir, XDG_CONFIG_HOME: file("xdg"), PATH: process.env.PATH,
    WRANGLER_SEND_METRICS: "false", WRANGLER_LOG: "error" },
});
const control = (tool, ...args) => invoke(join(root, "tools", tool + ".js"), ...args);
let store = "generated";
// Local export always uses the state directory next to the Wrangler config.
function freshStore(name) {
  mkdirSync(file(name), { mode: 0o700 });
  copyFileSync(file("generated/wrangler.toml"), file(name + "/wrangler.toml"));
  store = name;
}
const local = (action, ...args) => invoke(wrangler, "d1", action, "DB_ALPHA",
  "--local", "--config", file(store + "/wrangler.toml"), ...args);
const execute = name => local("execute", "--file", file(name));
const recover = (action, copy, ...args) => control("recovery", action, copy, "owner.json", "check.json", ...args);

try {
  const { version } = JSON.parse(readFileSync(resolve(wrangler, "../../package.json"), "utf8"));
  assert.equal(version, "4.173.1");
  const route = JSON.parse(readFileSync(join(root, "organizations.example.json"), "utf8"))[0];
  save("owner.json", JSON.stringify(ownerPublic));
  save("registry.json", JSON.stringify([{ ...route, owner_keys: "owner.json" }]));
  control("organizations", "registry.json", "generated");
  local("execute", "--file", join(root, "schema.sql"));
  execute("generated/bootstrap-DB_ALPHA.sql");
  const { document } = fixture(5);
  const lease = document.lease;
  const body = JSON.stringify(document, null, 2);
  const authority = hash(ownerPin);
  const { submission: { application }, fingerprint } = joinFixture(document, hash("applicant"),
    { invite: { origin: route.origin } });
  save("seed.sql", `INSERT INTO verified_snapshots VALUES('${authority}','lab',3,5,
    '${lease.manifest_hash}',${lease.issued},${lease.expires},'"${hash(body)}"','["admin","server"]',
    CAST(X'${Buffer.from(body).toString("hex")}' AS TEXT));
    INSERT INTO clients VALUES('${hash("device")}','node','server',1);
    INSERT INTO clients VALUES('${hash("lost")}','node','admin',0);
    INSERT INTO management_audit VALUES(12,'alpha','lab','${authority}',unixepoch(),
      '${route.administrator}','administrator','device.disable','admin');
    INSERT INTO admin_mfa VALUES(1);
    INSERT INTO enrollment_requests VALUES(
      '${application.request_id}','lab','${authority}','${route.origin}','${application.invite.digest}',
      '${application.certificate}','tablet',5,'${fingerprint}',
      CAST(X'${Buffer.from(JSON.stringify(application)).toString("hex")}' AS TEXT),unixepoch(),'rejected',NULL);`);
  execute("seed.sql");
  local("export", "--output", file("initial.sql"));
  recover("record", "initial.sql");
  // Simulate two independent partial restores. Neither may produce an activation plan.
  for (const [table, statement] of [
    ["clients", `UPDATE clients SET active=1 WHERE fingerprint='${hash("lost")}'`],
    ["enrollment_requests", "DELETE FROM enrollment_requests"],
  ]) {
    freshStore(table);
    execute("initial.sql");
    local("execute", "--command", statement);
    local("export", "--output", file(table + ".sql"));
    assert.throws(() => recover("prepare", table + ".sql", "blocked"), error =>
      error.status === 1 && error.stderr.includes("Reconcile before reopening service " + table));
    assert.equal(existsSync(file("blocked")), false);
    console.log("PASS local D1 blocked stale restore of", table);
  }

  freshStore("restored");
  execute("initial.sql");
  local("export", "--output", file("restored.sql"));
  recover("prepare", "restored.sql", "plan");
  execute("plan/apply.sql");
  local("export", "--output", file("after.sql"));
  recover("confirm", "after.sql", "plan");
  const pin = JSON.parse(read("plan/binding.txt"));
  assert.equal(pin.generation, 5);
  assert.equal(pin.audit_id, 12);
  assert.equal(pin.mfa, true);
  control("recovery", "check", "after.sql", "owner.json", "plan/next-checkpoint.json");
  console.log("PASS local D1 export, restore, prepare, apply, re-export and confirm");

  // Recreate a historical signed lease and its independently captured record.
  const expired = structuredClone(document);
  expired.lease.issued = lease.issued - 1;
  expired.lease.expires = lease.issued + 1;
  signLease(expired.lease);
  const old = JSON.stringify(expired);
  const etag = '"' + hash(old) + '"';
  save("history.sql", `UPDATE verified_snapshots SET lease_issued=${expired.lease.issued},lease_expires=${expired.lease.expires},etag='${etag}',
    body=CAST(X'${Buffer.from(old).toString("hex")}' AS TEXT) WHERE network='lab';`);
  execute("history.sql");
  local("export", "--output", file("expired.sql"));
  const prior = JSON.parse(read("plan/next-checkpoint.json"));
  save("historic.json", JSON.stringify({ ...prior, lease_issued: expired.lease.issued, lease_expires: expired.lease.expires, etag }));
  save("renewed.json", body + " ".repeat(100000));
  control("recovery", "prepare", "expired.sql", "owner.json", "historic.json", "renew", "renewed.json");
  execute("renew/apply.sql");
  local("export", "--output", file("renewed.sql"));
  control("recovery", "confirm", "renewed.sql", "owner.json", "historic.json", "renew");
  assert.notEqual(JSON.parse(read("renew/binding.txt")).seal, pin.seal);
  console.log("PASS local D1 expired lease, verified multi-part replacement and seal rotation");
} catch (error) {
  // Keep the SQL dump, signatures and CLI output private even on failure.
  console.error("Local rehearsal failed at", error.stack?.match(/d1-recovery.js:\d+:\d+/g)?.at(-1));
  process.exitCode = 1;
} finally {
  rmSync(dir, { recursive: true, force: true });
}
