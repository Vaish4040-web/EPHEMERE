// A fixed allowlist keeps profile data, proofs and identifiers out of the CSV.
export const metrics = [
  ["encrypt", "AES-GCM encryption"],
  ["upload", "Upload via gateway"],
  ["fetch", "Ciphertext retrieval"],
  ["decrypt", "AES-GCM decryption"],
  ["request", "Delivery request"],
  ["prove", "18+ proof generation"],
  ["verify", "Browser proof check"],
  ["approve", "Approval incl. gateway verification"],
  ["access", "Authorized address access"],
  ["revoke", "Revocation"],
  ["refuse", "Denied retry"],
  ["audit", "History verification"],
  ["total", "End-to-end time"],
];

export function summary(samples) {
  if (!samples.length || samples.some(x => !Number.isFinite(x) || x < 0)) throw new Error("Invalid measurement.");
  const a = [...samples].sort((x, y) => x - y);
  const i = Math.floor(a.length / 2);
  return {min:a[0], median:a.length % 2 ? a[i] : (a[i-1]+a[i])/2, max:a.at(-1)};
}

export function checkTrail(events, id) {
  const rows = events.filter(e => e.requestId === id);
  const expected = "REQUEST_CREATED,ZK_VERIFIED,GRANT_APPROVED,ACCESS_ALLOWED,REVOKED,ACCESS_DENIED";
  if (rows.map(e => e.type).join(",") !== expected || rows.at(-1).reason !== "GRANT_REVOKED") {
    throw new Error("Expected six ordered audit events ending in a revoked denial.");
  }
}

export function csv(rows) {
  const columns = ["trial","profile_bytes","log_size","verified_events",...metrics.map(([k]) => k + "_ms")];
  return [columns.join(","), ...rows.map(({bytes,size,count,values},i) => {
    if (![bytes,size,count].every(n => Number.isSafeInteger(n) && n >= 0)) throw new Error("Invalid count.");
    return [i+1,bytes,size,count,...metrics.map(([k]) => summary([values[k]]).median.toFixed(3))].join(",");
  })].join("\r\n") + "\r\n";
}
