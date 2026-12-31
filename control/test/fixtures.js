// Generate disposable signing keys in memory. Sign independently of the
// Worker's validator and use the protocol's versioned domain strings.
import { createHash, randomBytes } from "node:crypto";
import { ed25519, x25519 } from "@noble/curves/ed25519.js";
import { ml_dsa87 } from "@noble/post-quantum/ml-dsa.js";

const hex = bytes => Buffer.from(bytes).toString("hex");
const keys = () => ({ ed: ed25519.keygen(), pq: ml_dsa87.keygen() });
const owner = keys(), renew = keys();
const nodes = new Map();

function node(id) {
  if (!nodes.has(id)) nodes.set(id, keys());
  return nodes.get(id);
}

export const ownerPublic = {
  public_key: hex(owner.ed.publicKey), pq_public_key: hex(owner.pq.publicKey),
};
export const ownerPin = Buffer.concat([owner.ed.publicKey, owner.pq.publicKey]).toString("base64");

function sign(signer, message) {
  const data = Buffer.from(JSON.stringify(message));
  return {
    signature: hex(ed25519.sign(data, signer.ed.secretKey)),
    pq_signature: hex(ml_dsa87.sign(data, signer.pq.secretKey)),
  };
}

export function signLease(lease) {
  const l = lease;
  Object.assign(l, sign(renew, ["mesh-vpn/lease/ed25519+ml-dsa-87", 3,
    l.network, l.generation, l.manifest_hash, l.issued, l.expires]));
}

export function signNotice(n) {
  return { ...n, ...sign(node(n.sender), ["nagiori/v3/connection-request/ed25519+ml-dsa-87",
    n.network, n.generation, n.manifest_hash, n.sender, n.recipient, n.protocol, n.port,
    n.id, n.issued, n.expires]) };
}

export function fixture(generation = 2, ids = ["admin", "server"], rules = [
  { id: "test", action: "allow", src: "*", dst: "*", protocol: "any" },
], encode = JSON.stringify) {
  const issued = Math.floor(Date.now() / 1000) - 60, expires = issued + 3600;
  const common = { version: 3, network: "lab", generation, issued, expires };
  const renew_pub = hex(renew.ed.publicKey), renew_pq = hex(renew.pq.publicKey);
  const payload = encode({
    suite: "mesh-vpn/v3/tls13-secp384r1mlkem1024-ed25519-mldsa87",
    network: {
      nodes: ids.map(id => {
        const n = node(id);
        return { id, groups: [id], auth_key: hex(n.ed.publicKey) + hex(n.pq.publicKey) };
      }),
      policy: { default: "deny", evaluation: "first-match", rules },
    },
  });
  const message = ["mesh-vpn/manifest/ed25519+ml-dsa-87", 3, "lab",
    generation, issued, expires, renew_pub, renew_pq, payload];
  const manifest = { ...common, renew_pub, renew_pq, payload, ...sign(owner, message) };
  const manifest_hash = createHash("sha256").update(JSON.stringify(message)).digest("hex");
  const lease = { ...common, manifest_hash, issued: issued + 10, expires: expires - 1800 };
  signLease(lease);
  const item = signNotice({
    network: "lab", generation, manifest_hash, sender: "admin", recipient: "server",
    protocol: "tcp", port: 22, id: "0".repeat(32), issued: issued+10, expires: issued+180,
  });
  return { document: { manifest, lease }, item };
}

// Construct the path payload before signing so invalid-policy tests exercise
// the Worker after it has verified both the owner and renewal signatures.
export function pathFixture(generation, update, encode = JSON.stringify, ids) {
  return fixture(generation, ids, undefined, config => {
    const { network } = config;
    Object.assign(config, { payload_version: 4, path_policy: "adaptive",
      relay: "192.0.2.1:52200", rekey_seconds: 120 });
    Object.assign(network, { cidr: "10.250.0.0/24", mtu: 1280 });
    for (const [i, peer] of network.nodes.entries()) {
      peer.public_key = hex(x25519.keygen().publicKey);
      peer.ip = "10.250.0." + (i + 2);
      peer.endpoint = "192.0.2." + (i + 2) + ":51100";
    }
    update(config);
    return encode(config);
  });
}

export function peerRelayFixture(generation, update = () => {}, encode, ids = ["admin", "server", "laptop"]) {
  return pathFixture(generation, config => {
    config.payload_version = 5;
    config.peer_relay = { node: "admin", bytes_per_second: 1048576 };
    update(config);
  }, encode, ids);
}

// Create an owner invitation and a separate, signed node application. The
// overrides allow testing valid proofs over unauthorized or stale fields.
export function joinFixture(current, certificate, {
  token = hex(randomBytes(32)), invite = {}, request_id = hex(randomBytes(16)),
  public_key = hex(x25519.keygen().publicKey),
} = {}) {
  const digest = value => createHash("sha256").update(value).digest("hex");
  const issued = Math.floor(Date.now() / 1000) - 1;
  const i = {
    network: "lab", origin: "https://example.invalid", node: "tablet",
    generation: current.lease.generation, manifest_hash: current.lease.manifest_hash,
    issued, expires: issued + 600, digest: digest(token), ...invite,
  };
  Object.assign(i, sign(owner, ["nagiori/v3/invite/1", i.network, i.origin, i.node,
    i.generation, i.manifest_hash, i.issued, i.expires, i.digest]));
  const applicant = node(i.node);
  // The wire field auth_key contains the two public verification keys.
  // Fingerprint the public enrollment transcript exactly as the CLI does.
  const verificationKeys = hex(applicant.ed.publicKey) + hex(applicant.pq.publicKey);
  const proof = ["nagiori/v3/join/1", i.digest, i.network, i.origin, i.node, i.generation,
    i.manifest_hash, request_id, public_key, verificationKeys, certificate];
  const application = { invite: i, request_id, public_key, auth_key: verificationKeys,
    certificate, ...sign(applicant, proof) };
  const fingerprint = digest(JSON.stringify(proof));
  return {
    submission: { token, application }, fingerprint,
    snapshot(generation = i.generation + 1, changes = {}) {
      return pathFixture(generation, ({ network }) => {
        Object.assign(network.nodes.at(-1), { public_key, auth_key: verificationKeys }, changes);
      }, JSON.stringify, ["admin", "server", i.node]).document;
    },
    approval({ lease }, changes = {}) {
      const a = { network: i.network, request_id, fingerprint, generation: lease.generation,
        manifest_hash: lease.manifest_hash, ...changes };
      return { ...a, ...sign(owner, ["nagiori/v3/enroll/1", a.network, a.request_id,
        a.fingerprint, a.generation, a.manifest_hash]) };
    },
  };
}
