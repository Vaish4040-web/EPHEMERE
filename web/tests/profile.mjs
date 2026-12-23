import assert from "node:assert/strict";
import { cleanProfile, PROFILE_LABEL, sharingFiles } from "../lib/profile.mjs";

assert.deepEqual(cleanProfile({ name: "  Maya  ", phone: "", address: "  Lane 1 ", blood_group: "A+" }),
  { name: "Maya", address: "Lane 1", blood_group: "A+" });
assert.deepEqual(cleanProfile({ phone: "+91 90000 00000" }), { phone: "+91 90000 00000" });
for (const invalid of [{}, { name: " " }, { address: {} }, { phone: "abc" },
  { blood_group: "XYZ" }, { address: "a".repeat(501) }, { dob: "2001-01-01" }]) {
  assert.throws(() => cleanProfile(invalid));
}
const other = { ownerPk: "b", label: PROFILE_LABEL };
const current = { ownerPk: "a", label: PROFILE_LABEL, assetId: "2" };
const old = { ...current, assetId: "1" };
const upload = { ownerPk: "a", label: "custom.json" };
assert.deepEqual(sharingFiles([upload, other, current, old], "a"), [current, upload]);
assert.deepEqual(sharingFiles([other, current], "c"), []);
