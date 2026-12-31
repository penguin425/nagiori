// mTLS identifies the reporting endpoint. No report is an authorization
// signal, proof of tunnel connectivity or reason to extend a lease.
import { check, fields } from "./validation.js";

export async function applied(db, network, owner, certificate, data) {
  fields(data, ["snapshot_etag"]);
  const tag = data.snapshot_etag;
  check(typeof tag === "string" && /^"[0-9a-f]{64}"$/.test(tag));
  // A duplicate on restart preserves the timestamp of the first report.
  // A renewal at the same generation has a new ETag and needs a fresh report.
  const [, read] = await db.batch([
    db.prepare(`
      INSERT INTO device_receipts(network,authority,node_id,certificate,etag,generation,reported,lease_expires)
      SELECT s.network,s.authority,c.node_id,c.fingerprint,s.etag,s.generation,unixepoch(),s.lease_expires
      FROM clients c JOIN verified_snapshots s ON c.node_id IN (SELECT value FROM json_each(s.members))
      WHERE s.network=? AND s.authority=? AND s.generation>=? AND s.version=3
        AND s.etag=? AND s.lease_issued<=unixepoch() AND s.lease_expires>unixepoch()
        AND c.fingerprint=? AND c.role='node' AND c.active=1
      ON CONFLICT(network,node_id) DO UPDATE SET
        certificate=excluded.certificate,etag=excluded.etag,generation=excluded.generation,
        reported=excluded.reported,lease_expires=excluded.lease_expires
      WHERE device_receipts.authority=excluded.authority
        AND device_receipts.generation<=excluded.generation AND (device_receipts.etag<>excluded.etag OR device_receipts.certificate<>excluded.certificate)`
    ).bind(network, owner.id, owner.floor, tag, certificate),
    db.prepare(`
      SELECT 1 FROM clients c JOIN verified_snapshots s ON c.node_id IN (SELECT value FROM json_each(s.members))
        JOIN device_receipts r ON r.node_id=c.node_id AND r.network=s.network AND r.authority=s.authority
      WHERE c.fingerprint=? AND c.role='node' AND c.active=1 AND s.authority=? AND s.network=?
        AND s.generation>=? AND s.version=3 AND s.lease_issued<=unixepoch() AND s.lease_expires>unixepoch()
        AND r.etag=s.etag AND s.etag=?`
    ).bind(certificate, owner.id, network, owner.floor, tag),
  ]);
  check(read.results.length === 1, 409);
}

export const reports = `(SELECT json_group_array(json_object('node',r.node_id,
  'generation',r.generation,'reported',r.reported,'lease_expires',r.lease_expires,
  'current',r.etag=s.etag AND r.generation=s.generation AND r.lease_expires=s.lease_expires))
  FROM device_receipts r JOIN clients c ON c.fingerprint=r.certificate AND c.node_id=r.node_id
  WHERE r.network=s.network AND r.authority=s.authority AND c.active=1 AND c.role='node'
    AND r.reported<=unixepoch() AND r.generation<=s.generation
    AND r.node_id IN (SELECT value FROM json_each(s.members))) receipts`;
