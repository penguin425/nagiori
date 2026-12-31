// Resolve a verified edge identity to one isolated D1 binding. The caller
// supplies the original Worker environment, never data from an HTTP header.
import { check, epoch, fields, hex, Invalid, nodeId, sha256 } from "./validation.js";

const keys = ["organization", "network", "origin", "database", "owner_keys", "min_generation", "issuer_ski"];
const identityFields = ["organization", "network", "origin", "authority", "issuer_ski"];

function validOrigin(origin) {
  if (typeof origin !== "string" || origin.length > 300) return false;
  const url = new URL(origin);
  const host = url.hostname;
  return url.protocol === "https:" && origin === url.origin && url.port !== "0" &&
    (host.startsWith("[") || (host.length <= 253 && host.split(".").every(label =>
      /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label))));
}

// Parse only bounded, unambiguous configuration. Every field is either a
// whitespace-free ASCII string or a positive integer. Reject duplicate JSON
// keys as well as routing collisions, even when they affect a different host.
export function validateRoutes(env) {
  try {
    check(!["DB", "OWNER_KEYS", "NETWORK_ID", "MIN_GENERATION"].some(k => Object.hasOwn(env, k)));
    const text = env.TENANTS;
    check(typeof text === "string" && text.length <= 80 * 1024);
    const list = JSON.parse(text);
    check(Array.isArray(list) && list.length > 0 && list.length <= 16);
    check(JSON.stringify(list) === text.replace(/[ \t\r\n]/g, ""));
    const seen = new Set();
    for (const row of list) {
      fields(row, keys);
      // A pin binding keeps the registry small on platforms with per-variable limits.
      if (typeof row.owner_keys === "string" && /^OWNER_KEYS_[A-Z0-9_]{1,60}$/.test(row.owner_keys)) {
        check(Object.hasOwn(env, row.owner_keys));
        row.owner_keys = env[row.owner_keys];
      }
      const { organization, network, origin, database, owner_keys, min_generation, issuer_ski } = row;
      check(nodeId(organization) && nodeId(network) && validOrigin(origin));
      check(typeof database === "string" && /^DB_[A-Z0-9_]{1,60}$/.test(database));
      check(Number.isSafeInteger(min_generation) && min_generation > 0 && hex(issuer_ski, 40));
      check(typeof owner_keys === "string" && owner_keys.length === 3500);
      const pin = atob(owner_keys);
      check(pin.length === 2624 && btoa(pin) === owner_keys);
      for (const key of [organization + "/" + network, origin, database, issuer_ski,
        "ed:" + pin.slice(0, 32), "pq:" + pin.slice(32)]) {
        check(!seen.has(key));
        seen.add(key);
      }
    }
    return list;
  } catch {
    throw new Invalid(503);
  }
}

function routes(env) {
  const list = Object.hasOwn(env, "TENANTS") ? validateRoutes(env) : null;
  // A misspelled or orphaned recovery binding must not silently leave a
  // network accessible. Legacy deployments do not support these bindings.
  for (const key of Object.keys(env)) {
    if (key.startsWith("RECOVERY_")) check(list?.some(r => "RECOVERY_" + r.database === key), 503);
  }
  if (!list) return null;
  const bindings = new Set();
  for (const { database } of list) {
    check(Object.hasOwn(env, database) && typeof env[database]?.prepare === "function", 503);
    bindings.add(env[database]);
  }
  check(bindings.size === list.length, 503);
  return list;
}

// Recovery state lives outside D1 so restoring a database cannot also
// restore its authority to serve. The deployment operator must quarantine
// the network and drain requests before changing the database or its seal.
function recoveryPin(env, route, scope) {
  if (!route) return null;
  const key = "RECOVERY_" + route.database;
  if (!Object.hasOwn(env, key)) return null;
  const text = env[key];
  check(typeof text === "string" && text !== "quarantine" && text.length <= 5120, 503);
  try {
    const pin = JSON.parse(text);
    fields(pin, ["version", ...identityFields, "generation", "manifest_hash",
      "lease_issued", "audit_id", "mfa", "seal"]);
    // All valid values are ASCII without whitespace. Reject duplicate keys.
    check(JSON.stringify(pin) === text.replace(/[ \t\r\n]/g, ""));
    check(pin.version === 1 && identityFields.every(k => pin[k] === scope[k]));
    check(epoch(pin.generation) && pin.generation > 0 && hex(pin.manifest_hash, 64));
    check(epoch(pin.lease_issued) && epoch(pin.audit_id) && typeof pin.mfa === "boolean");
    check(hex(pin.seal, 64));
    return pin;
  } catch {
    throw new Invalid(503);
  }
}

async function scopeOf({ organization, network, origin, owner_keys, issuer_ski }) {
  const authority = await sha256(owner_keys);
  const identity = JSON.stringify([organization, network, origin, authority, issuer_ski]);
  return { organization, network, origin, authority, issuer_ski, hub: "nagiori/v1/" + await sha256(identity) };
}

// Check the independent D1 pin on each request, scheduled run and wakeup.
// A bound database cannot be repurposed by deleting TENANTS from the Worker.
async function checked(env, route, scope = null) {
  const pin = recoveryPin(env, route, scope);
  const DB = route ? env[route.database] : env.DB;
  // One statement, with primary key lookups only. Even an empty legacy
  // identity table must not hide an existing seal.
  const { results } = await DB.prepare(`
    SELECT t.organization, t.network, t.origin, t.authority, t.issuer_ski, r.seal,
      EXISTS(SELECT 1 FROM admin_mfa WHERE singleton=1) AS mfa
      ${pin ? `, s.generation, s.manifest_hash, s.lease_issued,
        CASE WHEN a.id IS NULL THEN 0 WHEN a.organization=t.organization AND a.network=t.network
          AND a.authority=t.authority THEN a.id ELSE -1 END AS audit_id` : ""}
    FROM (SELECT ? AS slot) k
    LEFT JOIN tenant_identity t ON t.singleton=k.slot
    LEFT JOIN recovery_seal r ON r.singleton=k.slot
    ${pin ? `LEFT JOIN verified_snapshots s ON s.network=t.network AND s.authority=t.authority AND s.version=3
      LEFT JOIN management_audit a ON a.id=(SELECT max(id) FROM management_audit)` : ""}`
  ).bind(1).all();
  const row = results[0];
  check(results.length === 1 && row.seal === (pin?.seal ?? null), 503);
  if (scope) {
    check(identityFields.every(k => row[k] === scope[k]), 503);
  } else {
    check(row.organization === null, 503);
  }
  if (pin) {
    check(row.audit_id >= pin.audit_id && (!pin.mfa || row.mfa === 1), 503);
    check(row.generation > pin.generation || (row.generation === pin.generation
      && row.manifest_hash === pin.manifest_hash && row.lease_issued >= pin.lease_issued), 503);
  }
  return {
    DB, EVENTS: env.EVENTS, scope,
    mfaRequired: scope && row.mfa === 1,
    mfaPolicy: route ? env["MFA_" + route.database] : undefined,
    NETWORK_ID: route ? route.network : env.NETWORK_ID,
    OWNER_KEYS: route ? route.owner_keys : env.OWNER_KEYS,
    MIN_GENERATION: route ? Math.max(route.min_generation, pin?.generation ?? 0) : env.MIN_GENERATION,
  };
}

export async function resolveTenant(env, request) {
  const list = routes(env);
  if (!list) return checked(env);
  const origin = new URL(request.url).origin;
  const route = list.find(row => row.origin === origin);
  const issuer = request.cf?.tlsClientAuth?.certIssuerSKI;
  check(route && typeof issuer === "string" && /^(?:[\da-f]{40}|(?:[\da-f]{2}:){19}[\da-f]{2})$/i.test(issuer), 403);
  check(route.issuer_ski === issuer.replaceAll(":", "").toLowerCase(), 403);
  return checked(env, route, await scopeOf(route));
}

export async function scheduledTenants(env) {
  const list = routes(env);
  if (!list) return [await checked(env)];
  const active = list.filter(row => env["RECOVERY_" + row.database] !== "quarantine");
  return Promise.all(active.map(async row => checked(env, row, await scopeOf(row))));
}

// Hibernating objects recover their binding from the namespace and object ID.
// A socket attachment or internal request can never select a different D1.
export async function eventTenant(env, id) {
  const list = routes(env);
  if (!list) {
    if (id) check(id.equals(env.EVENTS.idFromName(env.NETWORK_ID)), 503);
    return checked(env);
  }
  check(id && env.EVENTS, 503);
  const scopes = await Promise.all(list.map(scopeOf));
  const matches = scopes.filter(scope => id.equals(env.EVENTS.idFromName(scope.hub)));
  check(matches.length === 1, 503);
  return checked(env, list[scopes.indexOf(matches[0])], matches[0]);
}
