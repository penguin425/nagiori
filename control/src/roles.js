// A team certificate grants management permissions only. Verify both the
// edge identity and the current database role again in the data statement.
import { check, epoch, fields, hex } from "./validation.js";

const team = new Set(["administrator", "operator", "viewer"]);
export const canOperate = role => ["administrator", "operator", "publisher"].includes(role);
export const canView = role => role === "viewer" || canOperate(role);

export async function principal(db, fingerprint, scope) {
  const { results } = await db.prepare(`
    SELECT role, node_id FROM clients WHERE fingerprint=?1 AND active=1
    UNION ALL SELECT role, NULL FROM administrators WHERE fingerprint=?1 AND active=1 AND ?2=1`
  ).bind(fingerprint, Number(Boolean(scope))).all();
  check(results.length === 1, 403);
  return results[0];
}

export function authorized(role) {
  if (role === "publisher") {
    return "EXISTS (SELECT 1 FROM clients WHERE fingerprint=? AND active=1 AND role='publisher')";
  }
  check(team.has(role), 403);
  // Only literals from the fixed role set can reach this SQL fragment.
  return `EXISTS (SELECT 1 FROM administrators WHERE fingerprint=? AND active=1 AND role='${role}')`;
}

// D1 batches execute serially in one transaction. Place this immediately
// after the guarded mutation. SQLite changes() excludes trigger side effects
// and is zero for a contested, denied or idempotent write.
export function audit(db, actor, role, action, target) {
  return db.prepare(`
    INSERT INTO management_audit(organization, network, authority, created, actor, role, action, target)
    SELECT organization, network, authority, unixepoch(), ?, ?, ?, ?
    FROM tenant_identity WHERE singleton=1 AND changes()>0`
  ).bind(actor, role, action, target);
}

// Read the sensitive portions of an overview under the exact same role
// check as the membership and application summaries.
export const history = `
  (SELECT json_group_array(json_object('fingerprint', fingerprint, 'role', role, 'active', active))
    FROM (SELECT fingerprint, role, active FROM administrators
      ORDER BY active DESC, rowid DESC LIMIT 128)) admins,
  (SELECT json_group_array(json_object('id',id,'created',created,'actor',actor,
      'role',role,'action',action,'target',target))
    FROM (SELECT a.* FROM management_audit a JOIN tenant_identity t
      ON a.organization=t.organization AND a.network=t.network AND a.authority=t.authority
      WHERE t.singleton=1 ORDER BY a.id DESC LIMIT 64)) audit`;

export async function changeRole(db, network, owner, actor, data, retire) {
  const keys = ["network", "generation", "manifest_hash", "fingerprint", "previous"];
  fields(data, retire ? keys : [...keys, "role"]);
  const { fingerprint, previous, generation, manifest_hash, role } = data;
  check(data.network === network && fingerprint !== actor, 403);
  check(hex(fingerprint, 64) && epoch(generation) && generation > 0 && hex(manifest_hash, 64));
  check(team.has(previous) || (!retire && previous === null));
  check(retire || (team.has(role) && previous !== role));

  // The authenticated administrator remains active throughout a change, so
  // a last administrator cannot retire or demote themselves via this API.
  const condition = `EXISTS (
    SELECT 1 FROM verified_snapshots s WHERE s.network=?1 AND s.authority=?2 AND s.version=3
      AND s.generation>=?3 AND s.generation=?4 AND s.manifest_hash=?5
      AND s.lease_issued<=unixepoch() AND s.lease_expires>unixepoch()
      AND EXISTS (SELECT 1 FROM administrators WHERE fingerprint=?6 AND role='administrator' AND active=1))`;
  const args = [network, owner.id, owner.floor, generation, manifest_hash, actor, fingerprint];
  let write, action;
  if (previous === null) {
    action = "role.grant." + role;
    write = db.prepare(`
      INSERT INTO administrators(fingerprint, role)
      SELECT ?7, ?8 WHERE ${condition}
        AND NOT EXISTS (SELECT 1 FROM clients WHERE fingerprint=?7)
        AND NOT EXISTS (SELECT 1 FROM enrollment_requests WHERE certificate=?7)
        AND (SELECT count(*) FROM administrators WHERE active=1)<64
      ON CONFLICT DO NOTHING`).bind(...args, role);
  } else {
    action = retire ? "role.retire" : "role.change." + role;
    write = db.prepare(`
      UPDATE administrators SET ${retire ? "active=0" : "role=?9"}
      WHERE fingerprint=?7 AND role=?8 AND active=1 AND ${condition}`
    ).bind(...args, previous, ...(retire ? [] : [role]));
  }
  const [result] = await db.batch([write, audit(db, actor, "administrator", action, fingerprint)]);
  check(result.meta.changes === 1, 409);
}
