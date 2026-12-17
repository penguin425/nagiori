import { check, sha256 } from "./validation.js";

// A deployment is provisioned independently of the publisher and D1. The
// public pin is one base64 string so a key rotation cannot mix two versions.
export async function authority(env) {
  const { OWNER_KEYS: pin, MIN_GENERATION: floor } = env;
  check(Number.isSafeInteger(floor) && floor > 0, 503);
  check(typeof pin === "string" && pin.length === 3500, 503);
  let raw;
  try {
    raw = atob(pin);
  } catch {
    check(false, 503);
  }
  check(raw.length === 32 + 2592 && btoa(raw) === pin, 503);
  const keys = Uint8Array.from(raw, c => c.charCodeAt(0));
  return { id: await sha256(pin), floor, ed: keys.subarray(0, 32), pq: keys.subarray(32) };
}
