// Wire compatibility check using the output of the actual v3 CLI. No private
// keys cross the test boundary.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { authority } from "../src/authority.js";
import { notice, readJson, snapshot, verifyNotice } from "../src/validation.js";

const { pin, raw, request } = JSON.parse(readFileSync(0, "utf8"));
const owner = await authority({ OWNER_KEYS: pin, MIN_GENERATION: 1 });
const now = Math.floor(Date.now() / 1000);
const { text, data } = await readJson(new Request("https://example.invalid", {
  method: "POST", body: raw,
}), 1024 * 1024);
assert.equal(text, raw);
await snapshot(data, "lab", now, owner);
notice(request, "lab", "admin", now);
verifyNotice(request, text);
console.log("PASS   Worker accepts the Rust CLI's v3 manifest, lease and notification");
