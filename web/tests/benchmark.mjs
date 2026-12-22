import assert from "node:assert/strict";
import { summary, csv, checkTrail, metrics } from "../lib/measurements.mjs";
assert.deepEqual(summary([10,2,1,4]), {median:3, min:1, max:10});
assert.equal(summary([7]).median,7);
assert.throws(() => summary([]));
assert.throws(() => summary([NaN]));
const events = ["REQUEST_CREATED","ZK_VERIFIED","GRANT_APPROVED","ACCESS_ALLOWED","REVOKED","ACCESS_DENIED"]
  .map(type => ({type, requestId:"test"}));
events[5].reason="GRANT_REVOKED";
checkTrail(events,"test");
assert.throws(() => checkTrail(events.slice(1),"test"));
assert.throws(() => checkTrail(events.toReversed(),"test"));
assert.throws(() => checkTrail(events,"other"));
const values = Object.fromEntries(metrics.map(([name])=>[name, 2.25]));
const report = csv([{bytes:1024, size:10, count:6, values, secret:"private"}]);
assert.equal(report.trim().split("\r\n").length,2);
assert.ok(!report.includes("private") && report.includes("2.250"));
