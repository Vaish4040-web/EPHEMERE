// Requests between a company and a person. The browser only talks to the gateway.
import { fromB64, toB64 } from "./bytes";
import { getOwnerKeys } from "./keys";
import { makeKfrags } from "./pre";
import { ApiProblem, apiJson } from "./session";
import { loadSnarkjs, prove, zkFiles } from "./zk";
import { openFile } from "./vault";

export const ORG_ACCOUNTS = [{ id: "quickdeliver", name: "QuickDeliver" }, { id: "freshmart", name: "FreshMart" }];

export async function getPolicy() {
  return (await fetch("/api/policy")).json();
}

// ---------- the company ----------
export const askForData = (account, body) =>
  apiJson("/api/org/requests", { account, method: "POST", body: JSON.stringify(body) });
export const listOrgRequests = async (account) => (await apiJson("/api/org/requests", { account })).requests;
export const getData = (account, requestId) => apiJson(`/api/org/requests/${requestId}/access`, { account, method: "POST" });

// ---------- the person ----------
export const listUserRequests = async () => (await apiJson("/api/user/requests")).requests;
export const denyRequest = (requestId) => apiJson(`/api/user/requests/${requestId}/deny`, { method: "POST" });

async function makeAgeProof(request, example) {
  const challenge = request.challenge;
  if (!challenge?.issuerPub || challenge.requestId !== request.requestId) {
    throw new Error("Age proof setup is missing. Run npm run zk:prepare in circuits.");
  }
  const response = await fetch(example === "minor" ? zkFiles.minor : zkFiles.adult, { cache: "no-store" });
  if (!response.ok) throw new Error("Demo credential unavailable. Prepare the circuit files.");
  const credential = await response.json();
  const { Ax, Ay } = challenge.issuerPub;
  if (credential.issuerPub.Ax !== Ax || credential.issuerPub.Ay !== Ay) {
    throw new Error("Demo issuer has changed. Refresh the Vault.");
  }
  if (credential.dobDay > challenge.cutoffDay) {
    throw new Error("This demo credential is under 18. No permission was granted.");
  }
  const snarkjs = await loadSnarkjs();
  try {
    const { proof, publicSignals } = await prove(snarkjs, credential, challenge);
    return { requestId: request.requestId, proof, publicSignals };
  } catch {
    throw new Error("Could not create the proof. Check the circuit files in /lab.");
  }
}

// Approve: THIS browser makes the permission pieces (kfrags) for the access service. The secret key never leaves it.
// Before it does, the browser opens the chosen file itself and checks that it really contains the field that was asked for,
// so a person can never approve something that would give the company nothing.
export async function approveRequest(request, assetId, example = "adult") {
  const { text } = await openFile(assetId);          // also proves this browser's keys match the file
  let doc = null;
  try { doc = JSON.parse(text); } catch { /* not JSON */ }
  if (!doc || typeof doc !== "object" || Array.isArray(doc) || !(request.field in doc)) {
    throw new ApiProblem(0, "FIELD_MISSING", `This file has no "${request.field}" field, so there would be nothing to share. Choose another file.`);
  }
  if (request.field === "address" && (typeof doc.address !== "string" || !doc.address.trim())) {
    throw new Error("Choose a profile with a delivery address.");
  }
  const ageProof = request.needsAgeProof ? await makeAgeProof(request, example) : undefined;
  const { U, owner } = await getOwnerKeys();
  const { publicKey } = await apiJson("/api/access-key");
  const accessPk = U.PublicKey.fromCompressedBytes(fromB64(publicKey));
  const kfrags = makeKfrags(U, owner, accessPk, 1, 1).map((k) => toB64(k.toBytes()));
  return apiJson(`/api/user/requests/${request.requestId}/approve`, { method: "POST", body: JSON.stringify({ assetId, kfrags, ageProof }) });
}

// Withdraw a permission: the gateway refuses at once and the proxy deletes the permission pieces.
export const revokeGrant = (grantId) => apiJson(`/api/user/grants/${grantId}/revoke`, { method: "POST" });

// The person's own history, each event with a proof that it is in the audit log.
export const getHistory = () => apiJson("/api/user/audit");
