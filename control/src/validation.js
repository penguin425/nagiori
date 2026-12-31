import { ed25519 } from "@noble/curves/ed25519.js";
import { ml_dsa87 } from "@noble/post-quantum/ml-dsa.js";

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
    const data = JSON.parse(text);
    checkJsonSpelling(text, data);
    return { text, data };
  } catch {
    throw new Invalid();
  }
}

// Use canonical JSON for a spelling check only. The signed payload, the
// persisted snapshot and their hashes always use the original input bytes.
function checkJsonSpelling(text, data) {
  // Rust consumes the original bytes. Reject duplicate fields and number
  // spellings that JSON.parse would silently normalize before verification.
  // Accept CLI JSON with arbitrary whitespace between tokens.
  const canonical = JSON.stringify(data);
  let offset = 0;
  for (let i = 0; i < text.length; i++) {
    if (text[i] === canonical[offset]) offset++;
    else check(" \t\n\r".includes(text[i]));
  }
  check(offset === canonical.length);
}

export function fields(value, keys) {
  check(value && typeof value === "object" && !Array.isArray(value));
  check(Object.keys(value).length === keys.length && keys.every(k => Object.hasOwn(value, k)));
}

export const epoch = n => Number.isSafeInteger(n) && n >= 0;
const day = 86400;
export const nodeId = id => typeof id === "string" && /^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,62}$/.test(id);

function ipv4(value) {
  const parts = value.split(".");
  check(parts.length === 4 && parts.every(octet =>
    /^(0|[1-9][0-9]{0,2})$/.test(octet) && Number(octet) < 256));
  return parts.map(Number);
}

const ipNumber = octets => octets.reduce((ip, n) => ip * 256 + n, 0);

function validatePaths(config) {
  const { network, path_policy: mode, rekey_seconds: interval } = config;
  const direct = mode === "direct-only";
  const peerRelay = config.payload_version === 5;
  check(config.payload_version === 4 || peerRelay);
  check(direct || ["relay-allowed", "relay-only", "adaptive"].includes(mode));
  const keys = ["suite", "network", "rekey_seconds", "payload_version", "path_policy"];
  if (!direct) keys.push("relay");
  if (peerRelay) keys.push("peer_relay");
  fields(config, keys);
  check(Number.isInteger(interval) && interval >= 5 && interval <= 3600);

  fields(network, ["cidr", "mtu", "nodes", "policy"]);
  check(Number.isInteger(network.mtu) && network.mtu >= 576 && network.mtu <= (direct ? 9000 : 1280));
  check(Array.isArray(network.nodes) && network.nodes.length <= (direct ? 64 : 16));
  if (peerRelay) {
    // Both hops require direct peer authentication. The ordinary relay
    // remains mandatory for rendezvous and as the final fallback.
    check(mode === "relay-allowed" || mode === "adaptive");
    fields(config.peer_relay, ["node", "bytes_per_second"]);
    const { node, bytes_per_second: limit } = config.peer_relay;
    check(network.nodes.length >= 3 && nodeId(node) && network.nodes.some(n => n.id === node));
    check(Number.isInteger(limit) && limit >= 8192 && limit <= 16777216);
  }
  const cidr = typeof network.cidr === "string" && /^([0-9.]{7,15})\/(0|[1-9][0-9]?)$/.exec(network.cidr);
  check(cidr && Number(cidr[2]) <= 32);
  const start = ipNumber(ipv4(cidr[1]));
  const size = 2 ** (32 - Number(cidr[2]));
  check(start % size === 0);

  // Check canonical, distinct IPv4 endpoints outside the overlay. Never let
  // a URL parser interpret shortened, hexadecimal or octal address forms.
  const sockets = new Set();
  function endpoint(value) {
    const match = typeof value === "string" && /^([0-9.]{7,15}):([1-9][0-9]{0,4})$/.exec(value);
    check(match && Number(match[2]) <= 65535 && !sockets.has(value));
    sockets.add(value);
    const octets = ipv4(match[1]);
    const [a, b] = octets, ip = ipNumber(octets);
    check(a > 0 && a < 224 && !(a === 169 && b === 254));
    check(ip < start || ip >= start + size);
    return octets;
  }

  for (const node of network.nodes) {
    fields(node, ["id", "ip", "groups", "public_key", "endpoint", "auth_key"]);
    endpoint(node.endpoint);
  }
  if (!direct) {
    // The signed relay also has to pass the MSP1 address scope check.
    const [a, b, c, d] = endpoint(config.relay);
    check(d !== 255 && !(a === 198 && (b === 18 || b === 19))
      && !(a === 192 && ((b === 0 && c === 0) || (b === 88 && c === 99))));
  }
}

// Mirror the v3 rule shape and first-match decision in crates/policy.
// A malformed deny rule must never be skipped in favor of a later allow.
function validatePolicy({ nodes, policy }) {
  fields(policy, ["default", "evaluation", "rules"]);
  check(policy.default === "deny" && policy.evaluation === "first-match");
  check(Array.isArray(policy.rules) && policy.rules.length <= 1024);
  const selectors = new Set(["*"]);
  for (const { groups } of nodes) {
    check(Array.isArray(groups) && groups.length <= 64 && groups.every(nodeId)
      && new Set(groups).size === groups.length);
    for (const group of groups) selectors.add("group:" + group);
  }
  const ids = new Set();
  for (const rule of policy.rules) {
    const keys = ["id", "action", "src", "dst", "protocol"];
    if (rule?.protocol !== "any") keys.push("port");
    fields(rule, keys);
    check(nodeId(rule.id) && !ids.has(rule.id));
    ids.add(rule.id);
    check(rule.action === "allow" || rule.action === "deny");
    check(selectors.has(rule.src) && selectors.has(rule.dst));
    check(rule.protocol === "any" || ((rule.protocol === "tcp" || rule.protocol === "udp")
      && Number.isInteger(rule.port) && rule.port >= 1 && rule.port <= 65535));
  }
}

function permits(policy, sender, recipient, request) {
  const matches = (selector, node) => selector === "*"
    || (selector.startsWith("group:") && node.groups.includes(selector.slice(6)));
  const rule = policy.rules.find(r => (r.protocol === "any"
    || (r.protocol === request.protocol && r.port === request.port))
    && matches(r.src, sender) && matches(r.dst, recipient));
  return rule?.action === "allow";
}

export function bytes(hexadecimal) {
  // Every caller validates the exact length and lowercase hexadecimal first.
  return Uint8Array.from(hexadecimal.match(/../g), pair => parseInt(pair, 16));
}

// Match the Rust v3 transcripts, including the original serialized payload.
// Authenticate the classical proof first and require the PQ proof as well.
export function verify(keys, message, signed) {
  const body = new TextEncoder().encode(JSON.stringify(message));
  let valid = false;
  try {
    const sig = bytes(signed.signature);
    valid = ed25519.verify(sig, body, keys.ed, { zip215: false })
      && !ed25519.Point.fromBytes(sig.subarray(0, 32), false).isSmallOrder()
      && ml_dsa87.verify(bytes(signed.pq_signature), body, keys.pq);
  } catch {
    // Invalid encodings or points must not advance state.
  }
  check(valid, 403);
}

export async function snapshot(data, network, now, owner) {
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
  check(hex(m.renew_pq, 5184) && hex(m.pq_signature, 9254) && hex(l.pq_signature, 9254));
  const message = ["mesh-vpn/manifest/ed25519+ml-dsa-87", m.version, network,
    m.generation, m.issued, m.expires, m.renew_pub, m.renew_pq, m.payload];
  check(await sha256(JSON.stringify(message)) === l.manifest_hash);
  check(m.generation >= owner.floor, 409);
  verify(owner, message, m);
  const renewal = { ed: bytes(m.renew_pub), pq: bytes(m.renew_pq) };
  check(!owner.ed.every((b, i) => b === renewal.ed[i])
    && !owner.pq.every((b, i) => b === renewal.pq[i]));
  verify(renewal, ["mesh-vpn/lease/ed25519+ml-dsa-87", l.version, network,
    l.generation, l.manifest_hash, l.issued, l.expires], l);
  let config;
  try {
    config = JSON.parse(m.payload);
    if (["payload_version", "path_policy", "peer_relay"].some(key => Object.hasOwn(config, key))) {
      checkJsonSpelling(m.payload, config);
      validatePaths(config);
    }
  } catch {
    throw new Invalid();
  }
  check(config?.suite === "mesh-vpn/v3/tls13-secp384r1mlkem1024-ed25519-mldsa87");
  const nodes = config.network?.nodes;
  check(Array.isArray(nodes) && nodes.length >= 2 && nodes.length <= 64);
  const ids = nodes.map(node => node?.id);
  check(ids.every(nodeId) && new Set(ids).size === ids.length);
  check(nodes.every(node => hex(node.auth_key, 64 + 5184)));
  check(new Set(nodes.map(n => n.auth_key.slice(0, 64))).size === nodes.length);
  check(new Set(nodes.map(n => n.auth_key.slice(64))).size === nodes.length);
  validatePolicy(config.network);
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

// Only use the key from the corresponding verified, owner-signed snapshot.
// The storage transaction rechecks the snapshot ETag after verification.
export function verifyNotice(n, snapshotBody) {
  const { manifest, lease } = JSON.parse(snapshotBody);
  check(n.generation === lease.generation && n.manifest_hash === lease.manifest_hash, 409);
  check(n.issued >= manifest.issued && n.expires <= lease.expires);
  const { nodes, policy } = JSON.parse(manifest.payload).network;
  const sender = nodes.find(node => node.id === n.sender);
  const recipient = nodes.find(node => node.id === n.recipient);
  check(sender && recipient && permits(policy, sender, recipient, n), 403);
  check(hex(sender.auth_key, 64 + 5184));
  const key = bytes(sender.auth_key);
  verify({ ed: key.subarray(0, 32), pq: key.subarray(32) },
    ["nagiori/v3/connection-request/ed25519+ml-dsa-87", n.network, n.generation,
      n.manifest_hash, n.sender, n.recipient, n.protocol, n.port, n.id, n.issued, n.expires], n);
}
