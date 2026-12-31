// Disposable MFA fixtures for enrollment-server.js. The private signing key
// lives only in this process. Never print token material or pass it in argv.
import { writeFileSync } from "node:fs";
import { exportJWK, generateKeyPair, SignJWT } from "jose";

export async function mfaTokens(origin, fingerprint) {
  const { privateKey, publicKey } = await generateKeyPair("ES256");
  const issuer = "https://login.example.com";
  const kid = "lab-1";
  const key = { ...await exportJWK(publicKey), kid, alg: "ES256", use: "sig" };
  const now = Math.floor(Date.now() / 1000);
  for (const name of ["admin", "operator", "viewer", "client"]) {
    const thumbprint = Buffer.from(fingerprint(name), "hex").toString("base64url");
    for (const suffix of ["", "-next"]) {
      const token = await new SignJWT({
        auth_time: now, amr: ["mfa"], cnf: { "x5t#S256": thumbprint },
      }).setProtectedHeader({ alg: "ES256", typ: "at+jwt", kid })
        .setSubject(name).setIssuer(issuer).setAudience(origin)
        .setIssuedAt(now).setExpirationTime(now + 240).sign(privateKey);
      writeFileSync(name + suffix + ".jwt", token, { mode: 0o600, flag: "wx" });
    }
  }
  return JSON.stringify({ issuer, jwks: { keys: [key] } });
}
