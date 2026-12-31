// G04. Exercise the complete Worker with a disposable local identity provider.
// Only the provider fixture holds a signing key. The Worker gets public pins.
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { DatabaseSync } from "node:sqlite";
import test from "node:test";
import { exportJWK, generateKeyPair, SignJWT } from "jose";
import worker from "../src/worker.js";
import { d1 } from "./d1.js";
import { fixture, ownerPin } from "./fixtures.js";

const origin = "https://control.example.invalid";
const issuer = "https://login.example.invalid";
const ski = "a".repeat(40);
const digest = text => createHash("sha256").update(text).digest("hex");
const now = () => Math.floor(Date.now() / 1000);

async function providerKey(alg, kid) {
  const { privateKey, publicKey } = await generateKeyPair(alg);
  const pin = { ...await exportJWK(publicKey), alg, kid, use: "sig" };
  return { privateKey, pin };
}
const [ec, rsa] = await Promise.all([providerKey("ES256", "ec"), providerKey("RS256", "rsa")]);
const policy = { issuer, jwks: { keys: [ec.pin, rsa.pin] } };

async function bearer(role, claims = {}, key = ec, header = {}) {
  const time = now();
  const payload = {
    sub: "disposable-user", iss: issuer, aud: origin,
    iat: time - 5, auth_time: time - 5, exp: time + 90, amr: ["pwd", "mfa"],
    cnf: { "x5t#S256": Buffer.from(digest(role), "hex").toString("base64url") },
    ...claims,
  };
  const token = await new SignJWT(payload).setProtectedHeader({
    typ: "at+jwt", kid: key.pin.kid, alg: key.pin.alg, ...header,
  }).sign(key.privateKey);
  return "Bearer " + token;
}

async function setup(t) {
  const sql = new DatabaseSync(":memory:");
  t.after(() => sql.close());
  sql.exec(readFileSync(new URL("../schema.sql", import.meta.url), "utf8"));
  sql.prepare(`INSERT INTO tenant_identity(singleton,organization,network,origin,authority,issuer_ski)
    VALUES(1,'demo','lab',?,?,?)`).run(origin, digest(ownerPin), ski);
  sql.exec("INSERT INTO admin_mfa(singleton) VALUES(1)");
  sql.prepare("INSERT INTO clients(fingerprint,role,node_id) VALUES (?,'publisher',NULL),(?,'node','server')")
    .run(digest("publisher"), digest("server"));
  for (const role of ["administrator", "operator", "viewer"]) {
    sql.prepare("INSERT INTO administrators(fingerprint,role) VALUES (?,?)").run(digest(role), role);
  }
  const env = {
    DB_TEST: d1(sql), MFA_DB_TEST: JSON.stringify(policy),
    TENANTS: JSON.stringify([{ organization: "demo", network: "lab", origin, database: "DB_TEST",
      owner_keys: ownerPin, min_generation: 1, issuer_ski: ski }]),
  };
  function call(role, auth, path = "admin", body, tls = {}) {
    const request = new Request(origin + "/v1/" + path, {
      headers: auth ? { Authorization: auth } : {},
      method: body === undefined ? "GET" : "POST", body: JSON.stringify(body),
    });
    request.cf = { tlsClientAuth: {
      certVerified: "SUCCESS", certPresented: "1", certRevoked: "0",
      certIssuerSKI: ski, certFingerprintSHA256: digest(role), ...tls,
    } };
    return worker.fetch(request, env, { waitUntil() {} });
  }
  const { document } = fixture();
  assert.equal((await call("publisher", await bearer("publisher"), "publish", document)).status, 204);
  const { network, generation, manifest_hash } = document.lease;
  return { call, env, sql, document, base: { network, generation, manifest_hash } };
}

test("G04 MFA accepts pinned ES256 and RS256 access tokens and preserves mTLS roles", async t => {
  const { call, sql, document, base } = await setup(t);
  for (const key of [ec, rsa]) {
    for (const role of ["viewer", "operator", "administrator", "publisher"]) {
      const auth = await bearer(role, {}, key);
      const result = await call(role, auth);
      assert.equal(result.status, 200);
      assert.equal((await result.json()).role, role);
      assert.equal((await call(role)).status, 403);
    }
  }
  assert.equal((await call("server", undefined, "snapshot")).status, 200);
  assert.equal((await call("server", await bearer("server"))).status, 403);
  assert.equal((await call("unknown", await bearer("unknown"))).status, 403);
  const publish = await bearer("publisher");
  assert.equal((await call("publisher", undefined, "publish", document)).status, 403);
  assert.equal((await call("publisher", publish, "publish", document)).status, 204);
  const target = { ...base, node: "server" };
  const operator = await bearer("operator");
  assert.equal((await call("operator", operator, "publish", document)).status, 403);
  assert.equal((await call("operator", undefined, "disable", target)).status, 403);
  assert.equal((await call("viewer", await bearer("viewer"), "disable", target)).status, 403);
  assert.equal((await call("operator", operator, "disable", target)).status, 204);
  assert.equal((await call("server", undefined, "snapshot")).status, 403);
  sql.exec("UPDATE administrators SET active=0 WHERE role='operator'");
  assert.equal((await call("operator", operator)).status, 403);
  const audit = JSON.stringify(sql.prepare("SELECT * FROM management_audit").all());
  assert.ok(!audit.includes("disposable-user") && !audit.includes(operator.slice(7)));
});

test("G04 MFA validates token type, signature, key ID, algorithm, issuer and exact origin", async t => {
  const { call, env } = await setup(t);
  const untrusted = await providerKey("ES256", ec.pin.kid);
  const unsupported = await providerKey("PS256", "ps");
  env.MFA_DB_TEST = JSON.stringify({ issuer, jwks: { keys: [...policy.jwks.keys, unsupported.pin] } });
  const role = "administrator";
  assert.equal((await call(role, await bearer(role))).status, 200);
  for (const auth of [
    "Bearer malformed", "Basic ignored", "Bearer " + "x".repeat(8193),
    await bearer(role, {}, untrusted), await bearer(role, {}, unsupported),
    await bearer(role, {}, ec, { kid: "unknown" }), await bearer(role, {}, ec, { kid: undefined }),
    await bearer(role, {}, ec, { typ: "JWT" }), await bearer(role, {}, ec, { typ: undefined }),
    await bearer(role, { iss: issuer + "/other" }), await bearer(role, { aud: origin + "/" }),
    await bearer(role, { aud: [origin, "https://other.invalid"] }),
  ]) {
    const rejection = await call(role, auth);
    assert.equal(rejection.status, 403);
    assert.equal(await rejection.text(), "");
  }
});

test("G04 MFA requires recent authentication, a short lifetime and a matching leaf certificate", async t => {
  const { call, base } = await setup(t);
  const time = now();
  const role = "administrator";
  const update = { ...base, role: "viewer", previous: null, fingerprint: digest("new") };
  for (const claims of [
    { auth_time: time - 310 }, { iat: time - 400, auth_time: time - 400 },
    { auth_time: time, iat: time - 10 }, { iat: time + 90 }, { exp: time - 1 },
    { exp: time + 600 }, { iat: undefined }, { exp: undefined }, { auth_time: undefined },
    { sub: "" }, { amr: "mfa" }, { amr: ["pwd"] }, { amr: undefined },
    { cnf: undefined }, { cnf: {} }, { cnf: { "x5t#S256": digest(role) } },
  ]) {
    assert.equal((await call(role, await bearer(role, claims), "role", update)).status, 403);
  }
  const valid = await bearer(role);
  assert.equal((await call(role, await bearer("operator"), "role", update)).status, 403);
  for (const tls of [{ certRevoked: "1" }, { certVerified: "FAILED" }, { certIssuerSKI: "b".repeat(40) }]) {
    assert.equal((await call(role, valid, "role", update, tls)).status, 403);
  }
  assert.equal((await call(role, valid, "role", update)).status, 204);
  assert.equal((await call("new", await bearer("new"))).status, 200);
});

test("G04 MFA policy and D1 switch must agree, invalid provider configuration fails closed", async t => {
  const { call, env, sql } = await setup(t);
  const viewer = await bearer("viewer");
  for (const invalid of [
    "invalid-json", JSON.stringify({ ...policy, issuer: "http://login.invalid" }),
    JSON.stringify({ issuer, jwks: { keys: [] } }),
    JSON.stringify({ issuer, jwks: { keys: [ec.pin, ec.pin] } }),
    JSON.stringify({ issuer, jwks: { keys: [{ ...ec.pin, d: "forbidden" }] } }),
  ]) {
    env.MFA_DB_TEST = invalid;
    assert.equal((await call("viewer", viewer)).status, 503);
  }
  delete env.MFA_DB_TEST;
  assert.equal((await call("viewer")).status, 503);
  assert.equal((await call("viewer", viewer)).status, 503);
  // An IdP configuration error must leave ordinary node sync independent.
  assert.equal((await call("server", undefined, "sync")).status, 200);
  sql.exec("DELETE FROM admin_mfa");
  env.MFA_DB_TEST = JSON.stringify(policy);
  assert.equal((await call("viewer", viewer)).status, 503);
  assert.equal((await call("viewer")).status, 503);
  delete env.MFA_DB_TEST;
  assert.equal((await call("viewer")).status, 200);
  assert.equal((await call("viewer", viewer)).status, 403);
});
