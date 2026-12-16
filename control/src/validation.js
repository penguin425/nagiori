// Structural checks for the distribution service. Only endpoints have the
// trust anchors to verify signatures and decide whether a change is safe.
export class Invalid extends Error {
  constructor(status = 400) {
    super();
    this.status = status;
  }
}

export function check(ok, status) {
  if (!ok) throw new Invalid(status);
}

export function hex(value, length) {
  return typeof value === "string" && value.length === length && /^[a-f0-9]+$/.test(value);
}

export async function sha256(text) {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
  return Array.from(new Uint8Array(digest), n => n.toString(16).padStart(2, "0")).join("");
}

export async function readJson(request, limit) {
  check(request.body && !request.headers.has("Content-Encoding"));
  const length = request.headers.get("Content-Length");
  check(length === null || Number(length) <= limit, 413);
  const bytes = new Uint8Array(limit);
  let used = 0;
  const reader = request.body.getReader();
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    if (used + value.byteLength > limit) {
      await reader.cancel();
      throw new Invalid(413);
    }
    bytes.set(value, used);
    used += value.byteLength;
  }
  try {
    // Preserve the exact UTF-8 document, including formatting, for the ETag.
    const text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes.subarray(0, used));
    return { text, data: JSON.parse(text) };
  } catch {
    throw new Invalid();
  }
}

function fields(value, keys) {
  check(value && typeof value === "object" && !Array.isArray(value));
  check(Object.keys(value).length === keys.length && keys.every(k => Object.hasOwn(value, k)));
}

const epoch = n => Number.isSafeInteger(n) && n >= 0;
const day = 86400;
const nodeId = id => typeof id === "string" && /^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,62}$/.test(id);

export async function snapshot(data, network, now) {
  fields(data, ["manifest", "lease"]);
  const { manifest: m, lease: l } = data;
  check(m && m.version === 3);
  const common = ["version", "network", "generation", "issued", "expires", "signature", "pq_signature"];
  fields(l, [...common, "manifest_hash"]);
  fields(m, [...common, "payload", "renew_pub", "renew_pq"]);
  check(l.network === network && m.network === network && m.version === l.version);
  check(epoch(m.generation) && m.generation > 0 && m.generation === l.generation);
  check([m.issued, m.expires, l.issued, l.expires].every(epoch));
  check(m.issued <= l.issued && l.issued <= now && now < l.expires && l.expires <= m.expires);
  check(m.expires - m.issued <= 30 * day && l.expires - l.issued <= day);
  check(typeof m.payload === "string" && m.payload.length > 0);
  check(hex(m.renew_pub, 64) && hex(m.signature, 128) && hex(l.signature, 128));
  check(hex(l.manifest_hash, 64));
  // Mirrors Manifest::message in crates/trust. This binds the lease to its
  // manifest for conflict detection, without authenticating either signature.
  check(hex(m.renew_pq, 5184) && hex(m.pq_signature, 9254) && hex(l.pq_signature, 9254));
  const message = ["mesh-vpn/manifest/ed25519+ml-dsa-87", m.version, network,
    m.generation, m.issued, m.expires, m.renew_pub, m.renew_pq, m.payload];
  check(await sha256(JSON.stringify(message)) === l.manifest_hash);
  let nodes;
  try {
    nodes = JSON.parse(m.payload)?.network?.nodes;
  } catch {
    throw new Invalid();
  }
  check(Array.isArray(nodes) && nodes.length >= 2 && nodes.length <= 64);
  const ids = nodes.map(node => node?.id);
  check(ids.every(nodeId) && new Set(ids).size === ids.length);
  return JSON.stringify(ids);
}

export function notice(n, network, sender, now) {
  fields(n, ["network", "generation", "manifest_hash", "sender", "recipient", "protocol",
    "port", "id", "issued", "expires", "signature", "pq_signature"]);
  check(n.network === network && n.sender === sender && n.recipient !== sender, 403);
  check(nodeId(n.recipient));
  check(epoch(n.generation) && n.generation > 0 && hex(n.manifest_hash, 64));
  check(n.protocol === "udp" || n.protocol === "tcp");
  check(Number.isInteger(n.port) && n.port >= 1 && n.port <= 65535);
  check(hex(n.id, 32) && hex(n.signature, 128) && hex(n.pq_signature, 9254));
  check(epoch(n.issued) && epoch(n.expires) && n.issued <= now && now < n.expires);
  check(n.expires - n.issued <= 180);
}
