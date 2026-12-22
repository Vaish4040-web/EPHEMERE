// Integration tests only. Use the same synthetic credentials as the Vault.
import { readFileSync } from "node:fs";
import { groth16 } from "snarkjs";
const challenge = JSON.parse(readFileSync(0, "utf8"));
const minor = process.argv[2] === "minor";
const dir = "../web/public/zk/";
const cred = JSON.parse(readFileSync(dir + (minor ? "credential_minor.json" : "credential.json"), "utf8"));
const input = {
  dob: String(cred.dobDay), salt: cred.salt, sigS: cred.sig.S, sigR8x: cred.sig.R8x, sigR8y: cred.sig.R8y,
  issuerAx: cred.issuerPub.Ax, issuerAy: cred.issuerPub.Ay, cutoffDay: String(challenge.cutoffDay), nonce: challenge.nonce,
};
try {
  const { proof, publicSignals } = await groth16.fullProve(input, dir + "age_proof.wasm", dir + "age_final.zkey");
  process.stdout.write(JSON.stringify({ requestId: challenge.requestId, proof, publicSignals }), () => process.exit(0));
} catch (error) {
  if (minor && /Assert Failed|assertion failed/i.test(String(error))) process.exit(2);
  process.exit(1);
}
