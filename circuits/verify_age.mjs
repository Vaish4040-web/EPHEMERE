// One verification per process. Read only the server's local verification key.
import { groth16 } from "snarkjs";
import { readFileSync } from "node:fs";
const key = JSON.parse(readFileSync(new URL("keys/verification_key.json", import.meta.url), "utf8"));
if (key.protocol !== "groth16" || key.nPublic !== 4) process.exit(1);
const { proof, publicSignals } = JSON.parse(readFileSync(0, "utf8"));
let ok = false;
try {
  if (proof.protocol === "groth16" && proof.curve === "bn128") {
    ok = await groth16.verify(key, publicSignals, proof);
  }
} catch { process.exit(2); }
if (ok !== true) process.exit(2);
process.stdout.write("VERIFIED", () => process.exit(0));
