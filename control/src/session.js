// The edge supplies revocation status once per upgrade. Require a fresh
// mTLS connection at least every five minutes.
const MAX_AGE = 5 * 60_000;

export function sessionDeadline(certNotAfter) {
  if (typeof certNotAfter !== "string") return 0;
  const expires = Date.parse(certNotAfter);
  const now = Date.now();
  if (!Number.isFinite(expires) || expires <= now) return 0;

  // Cloudflare uses OpenSSL's "Dec 22 19:39:00 2028 GMT". Require an
  // unambiguous UTC date and reject any rollover by the date parser.
  const utc = new Date(expires).toUTCString();
  const [, day, month, year, clock] = utc.split(" ");
  const openssl = certNotAfter.replace(/^([A-Z][a-z]{2})  ?(\d) /, "$1 0$2 ");
  if (certNotAfter !== utc && openssl !== `${month} ${day} ${clock} ${year} GMT`) return 0;
  return Math.min(expires, now + MAX_AGE);
}

export function validDeadline(deadline) {
  const now = Date.now();
  return Number.isSafeInteger(deadline) && now < deadline && deadline <= now + MAX_AGE;
}
