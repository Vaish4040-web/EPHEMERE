// Browser-only M7 runner. Isolated keys and synthetic data, no access to Asha's files.
import { encryptFile, decryptFile } from "./aes";
import { fromB64, toB64, sameBytes } from "./bytes";
import { computeCid } from "./cid";
import { loadUmbral, newOwner, makeKfrags, wrapDek } from "./pre";
import { api, apiJson } from "./session";
import { loadSnarkjs, loadJson, prove, verify, zkFiles } from "./zk";
import { verifyHistory } from "./history.mjs";
import { checkTrail, metrics } from "./measurements.mjs";

const user = (path, opts) => apiJson(path, { account:"tester", ...opts });
const post = (account, path, data) => apiJson(path, { account, method:"POST", body:JSON.stringify(data) });
const expect = (ok, message) => { if (!ok) throw new Error(message); };

export async function prepare() {
  const status = await user("/api/status");
  expect(status.allOk, "Check service status in the Vault first.");
  const [U, snark, credential, vkey, accessKey, auditKey, initial] = await Promise.all([
    loadUmbral(), loadSnarkjs(), loadJson(zkFiles.adult), loadJson(zkFiles.vkey),
    user("/api/access-key"), user("/api/audit/public-key"), user("/api/user/audit"),
    apiJson("/api/org/requests", { account:"testco" }),
  ]);
  const saved = await verifyHistory(initial, auditKey.publicKey, null);
  return {U, snark, credential, vkey, saved, owner:newOwner(U),
    delegate:U.PublicKey.fromCompressedBytes(fromB64(accessKey.publicKey))};
}

export async function trial(env, bytes, progress) {
  const { U, snark, credential, vkey, owner, delegate, saved } = env;
  const values = {};
  async function timed(name, work) {
    progress(metrics.find(([key]) => key === name)[1]);
    const start = performance.now();
    const out = await work();
    values[name] = performance.now() - start;
    return out;
  }
  const address = "Example Road " + crypto.randomUUID();
  const base = JSON.stringify({address, name:"Synthetic tester", padding:""});
  const plain = new TextEncoder().encode(base.padEnd(bytes, " "));
  const assetId = crypto.randomUUID();
  const start = performance.now();
  const {dek, iv, ciphertext} = await timed("encrypt", () => encryptFile(plain, assetId));
  let wrapped;
  try { wrapped = wrapDek(U, owner.pk, dek); } finally { dek.fill(0); }
  const uploaded = await timed("upload", () => post("tester", "/api/assets", {
    assetId, label:"benchmark.json", iv:toB64(iv), ciphertext:toB64(ciphertext),
    capsule:toB64(wrapped.capsule.toBytes()), wrappedDek:toB64(wrapped.wrappedDek),
    ownerPk:toB64(owner.pk.toCompressedBytes()), verifyingPk:toB64(owner.verifyingPk.toCompressedBytes()),
  }));
  const meta = await user("/api/assets/" + assetId);
  const fetched = await timed("fetch", async () => {
    const res = await api("/api/assets/" + assetId + "/ciphertext", { account:"tester" });
    expect(res.ok, "Ciphertext retrieval failed.");
    return new Uint8Array(await res.arrayBuffer());
  });
  expect(sameBytes(ciphertext, fetched) && uploaded.cid === meta.cid && await computeCid(fetched) === meta.cid,
    "Stored bytes or CID changed.");
  expect(!new TextDecoder().decode(fetched).includes(address), "Found the synthetic marker in storage.");
  const key = U.decryptOriginal(owner.sk, U.Capsule.fromBytes(fromB64(meta.capsule)), fromB64(meta.wrappedDek));
  try {
    const opened = await timed("decrypt", () => decryptFile({dek:key, iv:fromB64(meta.iv), ciphertext:fetched, assetId}));
    expect(sameBytes(plain, opened), "Decrypted profile did not match.");
  } finally { key.fill(0); }

  const {requestId} = await timed("request", () => post("testco", "/api/org/requests", {
    subject:"tester", field:"address", purpose:"DELIVERY", durationSec:120, needsAgeProof:true,
  }));
  const requests = (await user("/api/user/requests")).requests;
  const challenge = requests.find(r => r.requestId === requestId)?.challenge;
  expect(challenge?.issuerPub && challenge.requestId === requestId, "Missing challenge. Check M5 setup.");
  const {proof, publicSignals} = await timed("prove", () => prove(snark, credential, challenge));
  const checks = await timed("verify", () => verify(snark, vkey, {proof,publicSignals}, challenge, challenge.issuerPub));
  expect(checks.signalsMatch && checks.proofOk && publicSignals.length === 4, "Browser proof check failed.");
  const kfrags = makeKfrags(U, owner, delegate, 1, 1).map(f => toB64(f.toBytes()));
  const grant = await timed("approve", () => post("tester", "/api/user/requests/" + requestId + "/approve",
    {assetId, kfrags, ageProof:{requestId,proof,publicSignals}}));
  const access = () => post("testco", "/api/org/requests/" + requestId + "/access");
  try {
    const result = await timed("access", access);
    expect(result.requestId === requestId && result.field === "address" && result.value === address &&
      Object.keys(result).length === 3, "The company response did not contain exactly the requested field.");
  } finally {
    const result = await timed("revoke", () => post("tester", "/api/user/grants/" + grant.grantId + "/revoke"));
    expect(result.status === "revoked" && result.proxyConfirmed, "Proxy did not confirm revocation.");
  }
  await timed("refuse", async () => {
    try { await access(); }
    catch (e) { if (e.status === 403 && e.code === "GRANT_REVOKED") return; throw e; }
    throw new Error("Access succeeded after revocation.");
  });
  const view = await user("/api/user/audit");
  const path = await user("/api/audit/consistency?oldSize=" + saved.checkpoint.size);
  const {publicKey} = await user("/api/audit/public-key");
  const next = await timed("audit", () => verifyHistory(view, publicKey, saved, path));
  checkTrail(view.events, requestId);
  const edited = structuredClone(view);
  edited.events.at(-1).reason = "EDITED_COPY";
  let rejected = false;
  try { await verifyHistory(edited, publicKey, next); }
  catch (e) { rejected = e.message.includes("does not match its fingerprint"); }
  expect(rejected, "Edited event was not detected.");
  env.saved = next;
  values.total = performance.now() - start;
  return {bytes, size:view.checkpoint.size, count:view.events.length, values};
}
