// The Python log hashes a fixed set of ASCII fields in sorted, compact JSON.
// Use Web Crypto for SHA-256 and Ed25519, matching audit/auditlog.py.
const encode = value => new TextEncoder().encode(value);
const validSize = n => Number.isSafeInteger(n) && n >= 0;
const hashPattern = /^[a-f0-9]{64}$/;
const eventKeys = ["assetId", "decision", "grantId", "orgId", "prevHash", "reason", "seq", "ts", "type"];

function requireValid(ok, message = "The proof is malformed.") {
  if (!ok) throw new Error(message);
}
function bytes(hash) {
  requireValid(typeof hash === "string" && hashPattern.test(hash));
  return Uint8Array.from(hash.match(/../g), pair => parseInt(pair, 16));
}
async function digest(data) {
  const hash = await crypto.subtle.digest("SHA-256", new Uint8Array(data));
  return Array.from(new Uint8Array(hash), n => n.toString(16).padStart(2, "0")).join("");
}
const parent = (left, right) => digest([1, ...bytes(left), ...bytes(right)]);
const decode = value => Uint8Array.from(atob(value), c => c.charCodeAt(0));
const half = n => Math.floor(n / 2);

async function signed(cp, key) {
  requireValid(cp && validSize(cp.size) && typeof cp.ts === "string" &&
    /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/.test(cp.ts));
  bytes(cp.root);
  const message = "EPHEMERE-CHECKPOINT-v1\n" + JSON.stringify({ root: cp.root, size: cp.size, ts: cp.ts });
  requireValid(await crypto.subtle.verify("Ed25519", key, decode(cp.sig), encode(message)),
    "The checkpoint signature is invalid.");
  if (!cp.size) requireValid(cp.root === await digest([]), "Invalid empty log.");
}

async function inclusion(event, cp) {
  const p = event.proof;
  requireValid(p && p.size === cp.size && p.root === cp.root && p.seq === event.seq &&
    validSize(p.seq) && p.seq < cp.size && Array.isArray(p.path) && p.path.length <= 53);
  const body = JSON.stringify(event, eventKeys);
  requireValid(/^[\x20-\x7e]+$/.test(body));
  let hash = await digest([0, ...encode(body)]);
  requireValid(hash === event.leafHash && hash === p.leafHash, "Event #" + p.seq + " does not match its fingerprint.");
  // RFC 9162 inclusion. At an unpaired right edge the node advances without a sibling.
  let index = p.seq, last = p.size - 1, used = 0;
  while (last > 0) {
    if (index % 2) hash = await parent(p.path[used++], hash);
    else if (index < last) hash = await parent(hash, p.path[used++]);
    index = half(index);
    last = half(last);
  }
  requireValid(used === p.path.length && hash === cp.root, "Inclusion failed for event #" + p.seq + ".");
}

// RFC 9162 consistency, same path format as audit/merkle.py.
async function extension(old, cp, proof) {
  requireValid(old.size <= cp.size, "The log is shorter than your saved checkpoint.");
  if (old.size === cp.size) {
    requireValid(old.root === cp.root, "The root changed at the same log size.");
    return;
  }
  if (!old.size) return;
  requireValid(proof?.oldSize === old.size && proof.newSize === cp.size,
    "The proof covers a different snapshot. Refresh and try again.");
  const path = proof.path;
  requireValid(Array.isArray(path) && path.length > 0 && path.length <= 54);
  let first = old.size - 1, last = cp.size - 1;
  while (first % 2) { first = half(first); last = half(last); }
  let pos = 0;
  let left = first === 0 ? old.root : path[pos++], right = left;
  while (pos < path.length) {
    requireValid(last > 0);
    const sibling = path[pos++];
    if (first % 2 || first === last) {
      [left, right] = await Promise.all([parent(sibling, left), parent(sibling, right)]);
      while (first && !(first % 2)) { first = half(first); last = half(last); }
    } else {
      right = await parent(right, sibling);
    }
    first = half(first);
    last = half(last);
  }
  requireValid(last === 0 && left === old.root && right === cp.root,
    "The new log does not extend your saved checkpoint.");
}

export async function verifyHistory(view, publicKey, saved, proof) {
  const { checkpoint, events } = view;
  requireValid(Array.isArray(events) && typeof publicKey === "string");
  if (saved !== null) requireValid(saved?.publicKey === publicKey, "The signing key has changed. Check with the operator.");
  const key = await crypto.subtle.importKey("raw", decode(publicKey), "Ed25519", false, ["verify"]);
  await signed(checkpoint, key);
  const positions = events.map(e => e.seq);
  if (saved !== null) {
    await signed(saved.checkpoint, key);
    await extension(saved.checkpoint, checkpoint, proof);
    requireValid(Array.isArray(saved.positions) &&
      saved.positions.every((n, i) => n === positions[i]), "A previously seen event is missing or out of order.");
  }
  for (let i = 0; i < events.length; i++) {
    requireValid(i === 0 || positions[i] > positions[i - 1], "Duplicate or out-of-order events.");
    await inclusion(events[i], checkpoint);
  }
  return { publicKey, checkpoint, positions };
}
