// Read the public output of 'nagiori init --role owner --pq auto' only.
import { readFileSync } from "node:fs";

try {
  if (process.argv.length !== 3) throw new Error();
  const owner = JSON.parse(readFileSync(process.argv[2], "utf8"));
  const { public_key: ed, pq_public_key: pq } = owner;
  if (Object.keys(owner).length !== 2 || typeof ed !== "string" || !/^[0-9a-f]{64}$/.test(ed)
      || typeof pq !== "string" || !/^[0-9a-f]{5184}$/.test(pq)) throw new Error();
  console.log(Buffer.from(ed + pq, "hex").toString("base64"));
} catch {
  console.error("Expected a verified v3 owner-public.json file.");
  process.exitCode = 1;
}
