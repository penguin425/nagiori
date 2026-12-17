// Generate disposable signing keys in memory. Sign independently of the
// Worker's validator and use real v3 domain strings for all three documents.
import { createHash } from "node:crypto";
import { ed25519 } from "@noble/curves/ed25519.js";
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
]) {
  const issued = Math.floor(Date.now() / 1000) - 60, expires = issued + 3600;
  const common = { version: 3, network: "lab", generation, issued, expires };
  const renew_pub = hex(renew.ed.publicKey), renew_pq = hex(renew.pq.publicKey);
  const payload = JSON.stringify({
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
