import { check } from "./validation.js";

// D1 batches are transactional. Check the publisher again at the write,
// after the potentially slow upload. Replays cannot race a newer generation.
export async function publish(db, fingerprint, lease, etag, members, body) {
  const { network, version, generation, manifest_hash, issued, expires } = lease;
  const [write, current] = await db.batch([
    db.prepare(`
      INSERT INTO snapshots(network, version, generation, manifest_hash, lease_issued, lease_expires, etag, members, body)
      SELECT ?, ?, ?, ?, ?, ?, ?, ?, ?
      WHERE EXISTS (SELECT 1 FROM clients WHERE fingerprint=? AND role='publisher' AND active=1)
      ON CONFLICT(network) DO UPDATE SET
        version=excluded.version, generation=excluded.generation, manifest_hash=excluded.manifest_hash,
        lease_issued=excluded.lease_issued, lease_expires=excluded.lease_expires,
        etag=excluded.etag, members=excluded.members, body=excluded.body
      WHERE excluded.generation > snapshots.generation
         OR (excluded.generation = snapshots.generation
             AND excluded.manifest_hash = snapshots.manifest_hash
             AND excluded.lease_issued > snapshots.lease_issued)`
    ).bind(network, version, generation, manifest_hash, issued, expires, etag, members, body, fingerprint),
    db.prepare(`SELECT (SELECT etag FROM snapshots WHERE network=?) AS etag
      FROM clients WHERE fingerprint=? AND role='publisher' AND active=1`).bind(network, fingerprint),
    // A newer generation supersedes these requests. A same-generation lease
    // renewal must not erase notices still within their own lifetime.
    db.prepare(`DELETE FROM notices WHERE network=?
      AND generation < (SELECT generation FROM snapshots WHERE network=?)`).bind(network, network),
  ]);
  check(current.results.length, 403);
  check(current.results[0].etag === etag, 409);
  return write.meta.changes === 1;
}

export async function queue(db, fingerprint, n) {
  const { network, sender, recipient, generation, manifest_hash, id, expires } = n;
  const body = JSON.stringify(n);
  // Capacity, enrollment, snapshot binding and idempotency are tested within
  // the transaction that inserts the request. Never evict an active request.
  const eligible = `
    SELECT
      EXISTS(SELECT 1 FROM clients WHERE fingerprint=?1 AND node_id=?2 AND active=1) AS sender_ok,
      EXISTS(SELECT 1 FROM clients WHERE node_id=?3 AND active=1) AS recipient_ok,
      NOT EXISTS(SELECT 1 FROM snapshots WHERE network=?4 AND
                 (SELECT count(*) FROM json_each(members) WHERE value IN (?2, ?3)) <> 2) AS members_ok,
      EXISTS(SELECT 1 FROM snapshots WHERE network=?4 AND version=3 AND generation=?5
             AND manifest_hash=?6 AND lease_expires>unixepoch()) AS current,
      (SELECT count(*) FROM notices WHERE network=?4 AND recipient=?3) AS used,
      (SELECT body FROM notices WHERE network=?4 AND sender=?2 AND id=?7) AS previous`;
  const args = [fingerprint, sender, recipient, network, generation, manifest_hash, id];
  const [, before, write] = await db.batch([
    db.prepare(`DELETE FROM notices WHERE network=? AND expires<=unixepoch()`).bind(network),
    db.prepare(eligible).bind(...args),
    db.prepare(`
      INSERT INTO notices(network, sender, recipient, generation, manifest_hash, id, expires, body)
      SELECT ?4, ?2, ?3, ?5, ?6, ?7, ?8, ?9 FROM (${eligible})
      WHERE sender_ok AND recipient_ok AND members_ok AND current AND previous IS NULL
      AND used < 16 AND ?8 > unixepoch()`
    ).bind(...args, expires, body),
  ]);
  const result = before.results[0];
  check(result.sender_ok && result.recipient_ok && result.members_ok, 403);
  check(result.current, 409);
  if (result.previous !== null) {
    check(result.previous === body, 409);
    return false;
  }
  check(result.used < 16, 429);
  check(write.meta.changes === 1, 409);
  return true;
}

// Each read authorizes the current certificate and member in the same SQL
// statement as the data and ETag. The LEFT JOIN distinguishes an unpublished
// network from an unauthorized reader without disclosing data to either.
const access = `
  SELECT s.*, c.node_id, c.node_id IN (SELECT value FROM json_each(s.members)) AS allowed
  FROM clients c LEFT JOIN snapshots s ON s.network=?1
  WHERE c.fingerprint=?2 AND c.role='node' AND c.active=1`;

function authorize(row) {
  check(row, 403);
  check(row.etag, 404);
  check(row.allowed, 403);
}

// A null condition requests authorization only, for opening a socket.
export async function readSnapshot(db, network, fingerprint, condition = null) {
  const row = await db.prepare(`
    SELECT node_id, etag, allowed, CASE WHEN allowed AND etag<>?3 THEN body END AS body
    FROM (${access})`
  ).bind(network, fingerprint, condition).first();
  authorize(row);
  return row;
}

export async function sync(db, network, fingerprint) {
  const { results } = await db.prepare(`
    SELECT s.etag, s.allowed, n.body
    FROM (${access}) s LEFT JOIN notices n
      ON s.allowed AND n.network=s.network AND n.recipient=s.node_id AND n.expires>unixepoch()
      AND s.version=3 AND s.lease_expires>unixepoch()
      AND n.generation=s.generation AND n.manifest_hash=s.manifest_hash
      AND EXISTS(SELECT 1 FROM clients WHERE node_id=n.sender AND active=1)
    ORDER BY n.expires, n.sender, n.id LIMIT 16`
  ).bind(network, fingerprint).all();
  authorize(results[0]);
  return JSON.stringify({
    snapshot_etag: results[0].etag,
    requests: results.filter(row => row.body !== null).map(row => JSON.parse(row.body)),
  });
}
