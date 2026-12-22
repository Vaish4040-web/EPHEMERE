import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { verifyHistory } from "../lib/history.mjs";

const { public: key, cases } = JSON.parse(readFileSync(0, "utf8"));
const saved = [];
for (const { view, proofs } of cases) {
  const first = await verifyHistory(view, key, null);
  saved.push(first);
  for (const [size, proof] of proofs.entries()) {
    assert.deepEqual(await verifyHistory(view, key, saved[size], proof), first);
  }
}
const { view, proofs } = cases.at(-1);
const zero = "0".repeat(64);
for (const edit of [
  v => v.checkpoint.root = zero,
  v => v.checkpoint.ts = "2000-01-01T00:00:00Z",
  v => v.events[0].type = "REVOKED",
  v => v.events[0].decision = "deny",
  v => v.events[1].prevHash = zero,
  v => v.events[0].proof.path[0] = zero,
  v => v.events[0].proof.size++,
  v => v.events[0].proof.seq++,
  v => v.events.shift(),
  v => v.events.reverse(),
  v => v.events.push(v.events[0]),
]) {
  const copy = structuredClone(view);
  edit(copy);
  await assert.rejects(verifyHistory(copy, key, saved[5], proofs[5]));
}
await assert.rejects(verifyHistory(view, key, saved[5], {...proofs[5], path:[zero]}));
await assert.rejects(verifyHistory(cases[3].view, key, saved[5]));
await assert.rejects(verifyHistory(view, key, {...saved[5], publicKey:"changed"}, proofs[5]));
await assert.rejects(verifyHistory(view, key, saved[5], proofs[4]));
