import { audit } from "./roles.js";
import { check } from "./validation.js";

// Write only verified state. D1 batches are transactional. Recheck enrollment
// at the write, after the upload and signature checks. Never change authority
// or accept another manifest for a generation by replaying a publication.
export async function publish(db, fingerprint, lease, etag, members, body, owner) {
  const { network, version, generation, manifest_hash, issued, expires } = lease;
  const [write, , current] = await db.batch([
    db.prepare(`
      INSERT INTO verified_snapshots AS s
        (authority, network, version, generation, manifest_hash, lease_issued, lease_expires, etag, members, body)
      SELECT ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
      WHERE EXISTS (SELECT 1 FROM clients WHERE fingerprint=? AND role='publisher' AND active=1)
        AND NOT EXISTS (SELECT 1 FROM verified_snapshots WHERE network<>?)
        AND ? <= unixepoch() AND ? > unixepoch()
      ON CONFLICT(network) DO UPDATE SET
        version=excluded.version, generation=excluded.generation, manifest_hash=excluded.manifest_hash,
        lease_issued=excluded.lease_issued, lease_expires=excluded.lease_expires,
        etag=excluded.etag, members=excluded.members, body=excluded.body
      WHERE excluded.authority = s.authority AND
        (excluded.generation > s.generation
         OR (excluded.generation = s.generation AND excluded.manifest_hash = s.manifest_hash
             AND excluded.lease_issued > s.lease_issued))`
    ).bind(owner.id, network, version, generation, manifest_hash, issued, expires,
      etag, members, body, fingerprint, network, issued, expires),
    audit(db, fingerprint, "publisher", "snapshot.publish", String(generation)),
    db.prepare(`SELECT (SELECT etag FROM verified_snapshots
      WHERE network=? AND authority=? AND lease_issued<=unixepoch() AND lease_expires>unixepoch()) AS etag
      FROM clients WHERE fingerprint=? AND role='publisher' AND active=1`).bind(network, owner.id, fingerprint),
    // Retire an automatically enrolled credential in the publication
    // transaction itself. Re-adding a removed node never revives its cert.
    db.prepare(`
      UPDATE clients AS c SET active=0 WHERE c.active=1 AND c.role='node' AND EXISTS (
        SELECT 1 FROM enrollment_requests j JOIN verified_snapshots s ON j.network=s.network
        WHERE j.certificate=c.fingerprint AND s.network=? AND s.authority=? AND s.etag=? AND j.status='approved'
          AND EXISTS (SELECT 1 FROM clients WHERE fingerprint=? AND role='publisher' AND active=1)
          AND NOT EXISTS (
            SELECT 1 FROM json_each(json_extract(s.body,'$.manifest.payload'),'$.network.nodes') n
            WHERE j.authority=s.authority AND j.node_id=c.node_id AND json_extract(n.value,'$.id')=j.node_id
              AND json_extract(n.value,'$.public_key')=json_extract(j.application,'$.public_key')
              AND json_extract(n.value,'$.auth_key')=json_extract(j.application,'$.auth_key')
          )
      )`
    ).bind(network, owner.id, etag, fingerprint),
    // A renewal may shorten the lease. Do not carry forward requests which
    // would now outlive the authorization for this generation.
    db.prepare(`DELETE FROM verified_notices WHERE network=? AND EXISTS (
      SELECT 1 FROM verified_snapshots s WHERE s.network=verified_notices.network
        AND s.authority=? AND s.etag=? AND (verified_notices.generation<>s.generation
          OR verified_notices.manifest_hash<>s.manifest_hash OR verified_notices.expires>s.lease_expires))`
    ).bind(network, owner.id, etag),
  ]);
  check(current.results.length, 403);
  check(current.results[0].etag === etag, 409);
  return write.meta.changes > 0;
}

const perRecipient = 16;
const perSender = 16;
const perPair = 4;

export async function queue(db, fingerprint, n, etag, owner) {
  const { network, sender, recipient, generation, manifest_hash, id, expires } = n;
  const body = JSON.stringify(n);
  // Recheck the exact snapshot used to verify the signature. Count by signed
  // node ID, so rotating certificates cannot increase a sender's allowance.
  const eligible = `
    SELECT
      EXISTS(SELECT 1 FROM clients WHERE fingerprint=?1 AND node_id=?2 AND role='node' AND active=1) AS sender_ok,
      EXISTS(SELECT 1 FROM clients WHERE node_id=?3 AND role='node' AND active=1) AS recipient_ok,
      EXISTS(SELECT 1 FROM verified_snapshots WHERE network=?4 AND version=3 AND generation=?5
             AND manifest_hash=?6 AND etag=?8 AND authority=?9 AND generation>=?10
             AND lease_issued<=unixepoch() AND lease_expires>=?11 AND ?11>unixepoch()
             AND (SELECT count(*) FROM json_each(members) WHERE value IN (?2, ?3)) = 2) AS current,
      (SELECT count(*) FROM verified_notices WHERE network=?4 AND recipient=?3) < ${perRecipient}
        AND (SELECT count(*) FROM verified_notices WHERE network=?4 AND sender=?2) < ${perSender}
        AND (SELECT count(*) FROM verified_notices WHERE network=?4 AND sender=?2
           AND recipient=?3) < ${perPair} AS room,
      (SELECT body FROM verified_notices WHERE network=?4 AND sender=?2 AND id=?7) AS previous`;
  const args = [fingerprint, sender, recipient, network, generation, manifest_hash, id,
    etag, owner.id, owner.floor, expires];
  const [, before, write] = await db.batch([
    db.prepare(`DELETE FROM verified_notices WHERE network=? AND expires<=unixepoch()`).bind(network),
    db.prepare(eligible).bind(...args),
    db.prepare(`
      INSERT INTO verified_notices(network, sender, recipient, generation, manifest_hash, id, expires, body)
      SELECT ?4, ?2, ?3, ?5, ?6, ?7, ?11, ?12 FROM (${eligible})
      WHERE sender_ok AND recipient_ok AND current AND previous IS NULL AND room`
    ).bind(...args, body),
  ]);
  const result = before.results[0];
  check(result.sender_ok && result.recipient_ok, 403);
  check(result.current, 409);
  if (result.previous !== null) {
    check(result.previous === body, 409);
    return false;
  }
  check(result.room, 429);
  check(write.meta.changes === 1, 409);
  return true;
}

// Authorize each read in the same statement as the data and ETag. A restored
// database cannot serve a snapshot below the independent generation floor.
const access = `
  SELECT s.*, c.node_id, (s.authority=?3 AND s.version=3 AND s.generation>=?4
    AND s.lease_issued<=unixepoch() AND s.lease_expires>unixepoch()
    AND c.node_id IN (SELECT value FROM json_each(s.members))) AS allowed
  FROM clients c LEFT JOIN verified_snapshots s ON s.network=?1
  WHERE c.fingerprint=?2 AND c.role='node' AND c.active=1`;

function authorize(row, missing = 404) {
  check(row, 403);
  check(row.etag, missing);
  check(row.allowed, 403);
}

// A null condition requests authorization only, for opening a socket.
export async function readSnapshot(db, network, fingerprint, owner, condition = null, missing = 404) {
  const row = await db.prepare(`
    SELECT node_id, etag, allowed, CASE WHEN allowed AND etag<>?5 THEN body END AS body
    FROM (${access})`
  ).bind(network, fingerprint, owner.id, owner.floor, condition).first();
  authorize(row, missing);
  return row;
}

export async function sync(db, network, fingerprint, owner) {
  const { results } = await db.prepare(`
    SELECT s.etag, s.allowed, n.body
    FROM (${access}) s LEFT JOIN verified_notices n
      ON s.allowed AND n.network=s.network AND n.recipient=s.node_id AND n.expires>unixepoch()
      AND s.version=3 AND n.expires<=s.lease_expires
      AND n.generation=s.generation AND n.manifest_hash=s.manifest_hash
      AND EXISTS(SELECT 1 FROM clients WHERE node_id=n.sender AND active=1)
    ORDER BY n.expires, n.sender, n.id LIMIT ${perRecipient}`
  ).bind(network, fingerprint, owner.id, owner.floor).all();
  authorize(results[0]);
  return JSON.stringify({
    snapshot_etag: results[0].etag,
    requests: results.filter(row => row.body !== null).map(row => JSON.parse(row.body)),
  });
}
