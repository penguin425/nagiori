// Only a verified TLS client may apply. The invitation authorizes a request,
// never membership, and the offline owner must authorize the exact key tuple.
import { ed25519, x25519 } from "@noble/curves/ed25519.js";
import { bytes, check, epoch, fields, hex, Invalid, nodeId, sha256, verify } from "./validation.js";
import { reports } from "./receipts.js";
import { audit, authorized, history } from "./roles.js";

const signatures = ["signature", "pq_signature"];
const lifetime = 86400;
const publisher = authorized("publisher");

function signed(value, keys) {
  fields(value, [...keys, ...signatures]);
  check(hex(value.signature, 128) && hex(value.pq_signature, 9254));
}

function applicationProof(app, origin, network, owner, submitted) {
  signed(app, ["invite", "request_id", "public_key", "auth_key", "certificate"]);
  const i = app.invite;
  signed(i, ["network", "origin", "node", "generation", "manifest_hash", "issued", "expires", "digest"]);
  check(i.network === network && i.origin === origin && origin.startsWith("https://"), 403);
  check(nodeId(i.node) && epoch(i.generation) && i.generation > 0
    && hex(i.manifest_hash, 64) && hex(i.digest, 64));
  check(epoch(i.issued) && epoch(i.expires) && i.issued <= submitted && submitted < i.expires
    && i.expires - i.issued <= 600);
  check(hex(app.request_id, 32) && hex(app.public_key, 64)
    && hex(app.auth_key, 64 + 5184) && hex(app.certificate, 64));
  verify(owner, ["nagiori/v3/invite/1", network, origin, i.node, i.generation, i.manifest_hash,
    i.issued, i.expires, i.digest], i);

  const key = bytes(app.auth_key);
  const ed = key.subarray(0, 32), pq = key.subarray(32);
  try {
    check(!ed25519.Point.fromBytes(ed, false).isSmallOrder() && pq.some(b => b));
    // Mirror the canonical encoding and low-order checks in nagiori-policy.
    // WireGuard confirms possession of this key at connection time.
    const wg = bytes(app.public_key);
    check(BigInt("0x" + app.public_key.match(/../g).reverse().join("")) < (1n << 255n) - 19n);
    x25519.getSharedSecret(new Uint8Array(32).fill(42), wg);
  } catch {
    throw new Invalid();
  }
  const proof = ["nagiori/v3/join/1", i.digest, network, origin, i.node, i.generation, i.manifest_hash,
    app.request_id, app.public_key, app.auth_key, app.certificate];
  verify({ ed, pq }, proof, app);
  return sha256(JSON.stringify(proof));
}

// The invitation lifetime is bounded to ten minutes. Keeping rejected and
// pending digests for a day prevents reuse even after immediate rejection.
export function pruneApplications(db, network) {
  return db.prepare(`DELETE FROM enrollment_requests
    WHERE network=? AND status<>'approved' AND submitted<=unixepoch()-${lifetime}`).bind(network);
}

export async function submit(db, network, origin, owner, certificate, data) {
  fields(data, ["token", "application"]);
  const app = data.application;
  check(hex(data.token, 64));
  check(app?.certificate === certificate && app.invite?.digest === await sha256(data.token), 403);
  const fingerprint = await applicationProof(app, origin, network, owner, Math.floor(Date.now() / 1000));
  const i = app.invite;
  // Claim the digest, request ID, certificate and node in a single write
  // against the still-live baseline. The raw token never goes to D1.
  const [, write] = await db.batch([
    pruneApplications(db, network),
    db.prepare(`
      INSERT INTO enrollment_requests
        (network, authority, origin, digest, certificate, node_id, generation, request_id,
         fingerprint, application, submitted, status)
      SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, unixepoch(), 'pending'
      FROM verified_snapshots s
      WHERE s.network=?1 AND s.authority=?2 AND s.version=3 AND s.generation=?7
        AND s.manifest_hash=?11 AND s.generation>=?12
        AND s.lease_issued<=unixepoch() AND s.lease_expires>unixepoch()
        AND ?13<=unixepoch() AND ?14>unixepoch()
        AND NOT EXISTS (SELECT 1 FROM clients WHERE fingerprint=?5 OR node_id=?6)
        AND NOT EXISTS (SELECT 1 FROM administrators WHERE fingerprint=?5)
        AND NOT EXISTS (SELECT 1 FROM json_each(json_extract(s.body,'$.manifest.payload'),'$.network.nodes')
          WHERE json_extract(value,'$.id')=?6 OR json_extract(value,'$.public_key')=?15
            OR substr(json_extract(value,'$.auth_key'),1,64)=substr(?16,1,64)
            OR substr(json_extract(value,'$.auth_key'),65)=substr(?16,65))
        AND (SELECT count(*) FROM enrollment_requests WHERE status='pending')<64
      ON CONFLICT DO NOTHING`
    ).bind(network, owner.id, origin, i.digest, certificate, i.node, i.generation, app.request_id,
      fingerprint, JSON.stringify(app), i.manifest_hash, owner.floor, i.issued, i.expires,
      app.public_key, app.auth_key),
  ]);
  check(write.meta.changes === 1, 409);
}

export async function status(db, network, origin, owner, certificate) {
  const row = await db.prepare(`
    SELECT j.request_id, j.status FROM enrollment_requests j
    LEFT JOIN clients c ON j.certificate=c.fingerprint
    WHERE j.network=? AND j.origin=? AND j.authority=? AND j.certificate=?
      AND ((j.status='approved' AND c.active=1 AND c.role='node' AND c.node_id=j.node_id)
        OR (j.status<>'approved' AND j.submitted<=unixepoch()
          AND j.submitted>unixepoch()-${lifetime} AND c.fingerprint IS NULL))
    ORDER BY j.submitted DESC, j.rowid DESC LIMIT 1`
  ).bind(network, origin, owner.id, certificate).first();
  check(row, 403);
  return row;
}

const liveSnapshot = role => `s.network=? AND s.authority=? AND s.version=3 AND s.generation>=?
  AND s.lease_issued<=unixepoch() AND s.lease_expires>unixepoch() AND ${authorized(role)}`;

// A single read ties the two bounded lists to the same live publication.
// Return the proof fingerprint, never the certificate, raw proof or token.
export async function admin(db, network, origin, owner, cert, role, scope) {
  const sensitive = scope && (role === "publisher" || role === "administrator");
  const row = await db.prepare(`
    SELECT s.network, s.generation, s.manifest_hash, s.lease_expires,
      ${sensitive ? history + "," : ""}
      ${scope ? reports + "," : ""}
      (SELECT json_group_array(json_object('request_id', request_id, 'node', node_id,
          'generation', generation, 'submitted', submitted, 'expires', submitted+${lifetime},
          'fingerprint', fingerprint))
        FROM (SELECT request_id, node_id, generation, submitted, fingerprint
          FROM enrollment_requests
          WHERE network=s.network AND authority=s.authority AND origin=? AND status='pending'
            AND submitted<=unixepoch() AND submitted>unixepoch()-${lifetime}
          ORDER BY submitted, request_id LIMIT 64)) pending,
      (SELECT json_group_array(json_object('node', node, 'active', active, 'disabled', disabled))
        FROM (SELECT n.value node, count(*) FILTER (WHERE c.active=1) active,
            count(*) FILTER (WHERE c.active=0) disabled
          FROM json_each(s.members) n LEFT JOIN clients c ON c.node_id=n.value AND c.role='node'
          GROUP BY n.value ORDER BY n.value LIMIT 64)) credentials
    FROM verified_snapshots s WHERE ${liveSnapshot(role)}`
  ).bind(origin, network, owner.id, owner.floor, cert).first();
  check(row, 409);
  if (scope) {
    row.receipts = JSON.parse(row.receipts).map(r => ({ ...r, current: Boolean(r.current) }));
    row.organization = scope.organization;
    row.authority = scope.authority;
    row.role = role;
    row.actor = cert;
    row.admins = sensitive ? JSON.parse(row.admins).map(a => ({ ...a, active: Boolean(a.active) })) : [];
    row.audit = sensitive ? JSON.parse(row.audit) : [];
  }
  return { ...row, pending: JSON.parse(row.pending), credentials: JSON.parse(row.credentials) };
}

// Disable all certificates for exactly the reviewed member. Keeping inactive
// rows prevents a replayed enrollment from reactivating a retired identity.
export async function disable(db, network, owner, cert, data, role) {
  fields(data, ["network", "generation", "manifest_hash", "node"]);
  check(data.network === network, 403);
  check(epoch(data.generation) && data.generation > 0 && hex(data.manifest_hash, 64) && nodeId(data.node));
  const [write] = await db.batch([db.prepare(`
    UPDATE clients SET active=0 WHERE role='node' AND active=1 AND node_id=? AND EXISTS (
      SELECT 1 FROM verified_snapshots s WHERE ${liveSnapshot(role)}
        AND s.generation=? AND s.manifest_hash=? AND ? IN (SELECT value FROM json_each(s.members)))`
  ).bind(data.node, network, owner.id, owner.floor, cert, data.generation, data.manifest_hash, data.node),
  audit(db, cert, role, "device.disable", data.node)]);
  check(write.meta.changes > 0, 409);
}

export async function pending(db, network, origin, owner, cert, requestId, role = "publisher") {
  check(hex(requestId, 32));
  return db.prepare(`
    SELECT application, submitted FROM enrollment_requests
    WHERE network=? AND origin=? AND authority=? AND request_id=? AND status='pending'
      AND submitted<=unixepoch() AND submitted>unixepoch()-${lifetime} AND ${authorized(role)}`
  ).bind(network, origin, owner.id, requestId, cert).first();
}

export async function reject(db, network, origin, owner, cert, data, role, scope) {
  fields(data, ["request_id"]);
  check(hex(data.request_id, 32));
  const [write] = await db.batch([db.prepare(`
    UPDATE enrollment_requests SET status='rejected'
    WHERE network=? AND origin=? AND authority=? AND request_id=? AND status='pending'
      AND submitted<=unixepoch() AND submitted>unixepoch()-${lifetime} AND ${authorized(role)}
      ${scope ? `AND EXISTS (SELECT 1 FROM verified_snapshots s
          WHERE s.network=enrollment_requests.network AND s.authority=enrollment_requests.authority
          AND s.version=3 AND s.generation>=? AND s.lease_issued<=unixepoch() AND s.lease_expires>unixepoch()
          AND enrollment_requests.node_id NOT IN (SELECT value FROM json_each(s.members)))` : ""}`
  ).bind(network, origin, owner.id, data.request_id, cert, ...(scope ? [owner.floor] : [])),
  audit(db, cert, role, "application.reject", data.request_id)]);
  check(write.meta.changes === 1, 409);
}

export async function enroll(db, network, origin, owner, cert, grant) {
  signed(grant, ["network", "request_id", "fingerprint", "generation", "manifest_hash"]);
  check(grant.network === network, 403);
  check(hex(grant.request_id, 32) && hex(grant.fingerprint, 64) && epoch(grant.generation)
    && grant.generation > 0 && hex(grant.manifest_hash, 64));
  verify(owner, ["nagiori/v3/enroll/1", network, grant.request_id, grant.fingerprint,
    grant.generation, grant.manifest_hash], grant);

  const row = await pending(db, network, origin, owner, cert, grant.request_id);
  check(row, 409);
  const app = JSON.parse(row.application);
  const fingerprint = await applicationProof(app, origin, network, owner, row.submitted);
  check(fingerprint === grant.fingerprint && grant.request_id === app.request_id
    && grant.generation > app.invite.generation, 409);

  // Mark one exact application and insert its client in the same transaction.
  // A unique marker prevents a replay from reactivating a deleted client.
  const activation = crypto.randomUUID();
  const [write, insert] = await db.batch([
    db.prepare(`
      UPDATE enrollment_requests SET status='approved', activation=?
      WHERE network=? AND origin=? AND authority=? AND request_id=? AND fingerprint=?
        AND node_id=? AND certificate=? AND application=? AND submitted=?
        AND status='pending' AND submitted<=unixepoch() AND submitted>unixepoch()-${lifetime} AND ${publisher}
        AND NOT EXISTS (SELECT 1 FROM administrators WHERE fingerprint=enrollment_requests.certificate)
        AND NOT EXISTS (SELECT 1 FROM clients WHERE fingerprint=? OR node_id=?)
        AND EXISTS (SELECT 1 FROM verified_snapshots s,
            json_each(json_extract(s.body,'$.manifest.payload'),'$.network.nodes') n
          WHERE s.network=? AND s.authority=? AND s.version=3 AND s.generation=? AND s.generation>=?
            AND s.manifest_hash=? AND s.lease_issued<=unixepoch() AND s.lease_expires>unixepoch()
            AND json_extract(n.value,'$.id')=? AND json_extract(n.value,'$.public_key')=?
            AND json_extract(n.value,'$.auth_key')=?)`
    ).bind(activation, network, origin, owner.id, grant.request_id, fingerprint,
      app.invite.node, app.certificate, row.application, row.submitted, cert,
      app.certificate, app.invite.node, network, owner.id, grant.generation, owner.floor,
      grant.manifest_hash, app.invite.node, app.public_key, app.auth_key),
    db.prepare(`
      INSERT INTO clients(fingerprint, role, node_id)
      SELECT certificate, 'node', node_id FROM enrollment_requests
      WHERE request_id=? AND activation=? AND status='approved'`
    ).bind(grant.request_id, activation),
    audit(db, cert, "publisher", "application.approve", app.invite.node),
  ]);
  check(write.meta.changes === 1 && insert.meta.changes === 1, 409);
}
