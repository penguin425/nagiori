// The provider authenticates the human and issues an RFC 8705 certificate-
// bound access token. Its only effect is to restrict a pre-existing role.
// Use an offline, pinned public JWKS. Never fetch keys from token headers.
import { base64url, createLocalJWKSet, jwtVerify } from "jose";
import { bytes, check, epoch, fields, Invalid } from "./validation.js";

function policy(text) {
  try {
    check(typeof text === "string" && text.length <= 8192);
    const { issuer, jwks, ...extra } = JSON.parse(text);
    fields(extra, []);
    const url = new URL(issuer);
    check(url.protocol === "https:" && !url.username && !url.password && !url.search && !url.hash);
    check(Array.isArray(jwks.keys) && jwks.keys.length > 0 && jwks.keys.length <= 4);
    const seen = new Set();
    for (const key of jwks.keys) {
      check(typeof key.kid === "string" && key.kid.length > 0 && !seen.has(key.kid));
      check(!Object.hasOwn(key, "d") && !Object.hasOwn(key, "k") &&
        (key.kty === "RSA" || (key.kty === "EC" && key.crv === "P-256")));
      seen.add(key.kid);
    }
    return { issuer, keys: createLocalJWKSet(jwks) };
  } catch {
    throw new Invalid(503);
  }
}

export async function requireMfa(request, env, fingerprint) {
  if (!env.scope) return;
  const authorization = request.headers.get("Authorization");
  if (!env.mfaRequired && env.mfaPolicy === undefined) {
    // An operator sending MFA credentials expects enforcement.
    check(!authorization, 403);
    return;
  }
  check(env.mfaRequired, 503);
  const { issuer, keys } = policy(env.mfaPolicy);
  try {
    check(authorization?.startsWith("Bearer ") && authorization.length <= 8199);
    const { payload, protectedHeader } = await jwtVerify(authorization.slice(7), keys, {
      typ: "at+jwt", algorithms: ["ES256", "RS256"], issuer, audience: env.scope.origin,
      maxTokenAge: 300, requiredClaims: ["sub", "exp", "auth_time", "amr", "cnf"],
    });
    const now = Math.floor(Date.now() / 1000);
    check(typeof protectedHeader.kid === "string" && protectedHeader.kid.length > 0);
    check(payload.aud === env.scope.origin && typeof payload.sub === "string" && payload.sub.length > 0);
    check(epoch(payload.auth_time) && epoch(payload.iat) && epoch(payload.exp)
      && payload.auth_time <= payload.iat && payload.iat <= now && now - payload.auth_time < 300
      && payload.exp - payload.iat <= 300);
    check(Array.isArray(payload.amr) && payload.amr.includes("mfa"));
    check(payload.cnf?.["x5t#S256"] === base64url.encode(bytes(fingerprint)));
  } catch {
    // Do not disclose token details, identity provider errors or claims.
    throw new Invalid(403);
  }
}
