"""M4 check: revoking, expiry and the audit log, through the REAL gateway, proxy, access service and IPFS.
Python plays the part of the test user's browser (keys, encryption, permission pieces).

Start everything first (python demo/run_all.py), then in a second terminal:
    python demo/check_m4.py                  (about 5 seconds)
    python demo/check_m4.py --with-expiry    (adds a 35-second wait to prove an ended permission is logged once)
"""
import base64
import json
import os
import shutil
import sys
import tempfile
import time
import urllib.error
import urllib.request
import uuid
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from umbral_pre import PublicKey, SecretKey, Signer, encrypt, generate_kfrags

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))
from api.common.config import Settings  # noqa: E402
from audit.auditlog import (  # noqa: E402
    AuditCorruption, AuditLog, verify_consistency_proof, verify_inclusion_proof, verify_signed_checkpoint,
)

s = Settings.from_env()
G = f"http://127.0.0.1:{s.gateway_port}"
b64 = lambda b: base64.b64encode(b).decode()
failures = 0
PROFILE = {"name": "Asha Demo", "address": "Flat 4B, Rosewood Apartments, Example Road, Bengaluru 560001",
           "phone": "+91 90000 00000", "blood_group": "O+"}
MARKERS = [b"Rosewood", b"Bengaluru", b"Asha Demo", b"90000"]


def check(name, ok, note=""):
    global failures
    print(f"{'PASS' if ok else 'FAIL'}  {name}" + (f"   ({note})" if note else ""))
    if not ok:
        failures += 1


def call(method, path, body=None, token=None):
    headers = {"Content-Type": "application/json"} if body is not None else {}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(G + path, data=json.dumps(body).encode() if body is not None else None, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            return r.status, json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        raw = e.read()
        try:
            return e.code, json.loads(raw)
        except ValueError:
            return e.code, {"raw": raw.decode(errors="replace")}


code = lambda resp: resp[1].get("error", {}).get("code")
login = lambda name: call("POST", "/api/demo/login", {"account": name})[1]["token"]


class Browser:
    def __init__(self):
        self.sk = SecretKey.random()
        self.pk = self.sk.public_key()
        self.signer = Signer(SecretKey.random())

    def upload(self, token, plaintext: bytes):
        asset_id = str(uuid.uuid4())
        dek, iv = os.urandom(32), os.urandom(12)
        ct = AESGCM(dek).encrypt(iv, plaintext, asset_id.encode())
        capsule, wrapped = encrypt(self.pk, dek)
        st, body = call("POST", "/api/assets", {
            "assetId": asset_id, "label": "check-m4.json", "iv": b64(iv), "capsule": b64(bytes(capsule)), "wrappedDek": b64(bytes(wrapped)),
            "ownerPk": b64(self.pk.to_compressed_bytes()), "verifyingPk": b64(self.signer.verifying_key().to_compressed_bytes()),
            "ciphertext": b64(ct)}, token)
        assert st == 201, body
        return asset_id

    def kfrags(self, token):
        pk = PublicKey.from_compressed_bytes(base64.b64decode(call("GET", "/api/access-key", token=token)[1]["publicKey"]))
        return [b64(bytes(k)) for k in generate_kfrags(self.sk, pk, self.signer, 1, 1, True, True)]

    def approve(self, token, request_id, asset_id, kfrags=None):
        return call("POST", f"/api/user/requests/{request_id}/approve", {"assetId": asset_id, "kfrags": kfrags or self.kfrags(token)}, token)


ask = lambda token, field="address", duration=600: call("POST", "/api/org/requests", {"subject": "tester", "field": field, "purpose": "DELIVERY", "durationSec": duration}, token)
access = lambda token, rid: call("POST", f"/api/org/requests/{rid}/access", token=token)
history = lambda token: call("GET", "/api/user/audit", token=token)[1]

tester, ravi, qd = login("tester"), login("ravi"), login("testco")
me = Browser()
asset = me.upload(tester, json.dumps(PROFILE).encode())

pub = Ed25519PublicKey.from_public_bytes(base64.b64decode(call("GET", "/api/audit/public-key")[1]["publicKey"]))
cp0 = call("GET", "/api/audit/checkpoint")[1]
check("the operator's signed checkpoint verifies", verify_signed_checkpoint(pub, cp0), f"{cp0['size']} events so far")

# ---- ask, approve, receive ----
kfrags = me.kfrags(tester)
rid = ask(qd)[1]["requestId"]
check("approve, then the company receives the address", me.approve(tester, rid, asset, kfrags)[0] == 200 and access(qd, rid)[1].get("value") == PROFILE["address"])
grant = [r["grantId"] for r in call("GET", "/api/user/requests", token=tester)[1]["requests"] if r["requestId"] == rid][0]
cp1 = call("GET", "/api/audit/checkpoint")[1]

# ---- revoke ----
check("someone else cannot revoke it", call("POST", f"/api/user/grants/{grant}/revoke", token=ravi)[0] == 404)
check("a company cannot revoke it", call("POST", f"/api/user/grants/{grant}/revoke", token=qd)[0] == 403)
st, rv = call("POST", f"/api/user/grants/{grant}/revoke", token=tester)
check("the person revokes, and the proxy confirms it deleted the pieces", st == 200 and rv["status"] == "revoked" and rv["proxyConfirmed"] is True)
res = access(qd, rid)
check("the company is refused at once", res[0] == 403 and code(res) == "GRANT_REVOKED")
check("both sides now show 'revoked'", [r["status"] for r in call("GET", "/api/org/requests", token=qd)[1]["requests"] if r["requestId"] == rid] == ["revoked"])
check("revoking twice is harmless", call("POST", f"/api/user/grants/{grant}/revoke", token=tester)[0] == 200)

# ---- revoked pieces can never come back ----
rid2 = ask(qd, field="name")[1]["requestId"]
reuse = me.approve(tester, rid2, asset, kfrags)
check("the SAME permission pieces cannot be registered again", reuse[0] == 403 and code(reuse) == "KFRAG_REVOKED")
check("fresh pieces (a new approval) work normally", me.approve(tester, rid2, asset)[0] == 200 and access(qd, rid2)[1].get("value") == "Asha Demo")

# ---- the audit log ----
mine = history(tester)
types = [e["type"] for e in mine["events"] if e["seq"] >= cp0["size"]]       # only this run's events (earlier checks used the same account)
check("the history lists every step in order", types[:6] == ["REQUEST_CREATED", "GRANT_APPROVED", "ACCESS_ALLOWED", "REVOKED", "ACCESS_DENIED", "REQUEST_CREATED"], ", ".join(types[:6]))
cp2 = mine["checkpoint"]
check("every event comes with a proof that it is in the log", all(verify_inclusion_proof(e["proof"], cp2) for e in mine["events"]), f"{len(mine['events'])} proofs")
check("Ravi sees none of it, and a company cannot read it", history(ravi)["events"] == [] and call("GET", "/api/user/audit", token=qd)[0] == 403)
proof = call("GET", f"/api/audit/consistency?oldSize={cp1['size']}")[1]
check("the log proves it only grew since the earlier checkpoint", verify_consistency_proof(cp1, call("GET", "/api/audit/checkpoint")[1], proof))

log_file = s.data_dir / "audit.jsonl"
check("the log file verifies from start to end", AuditLog(log_file).size == call("GET", "/api/audit/checkpoint")[1]["size"])
raw = log_file.read_bytes()
check("the log holds no personal data", not any(m in raw for m in MARKERS))
tmp = Path(tempfile.mkdtemp()) / "copy.jsonl"
lines = log_file.read_text().splitlines()
event = json.loads(lines[1]); event["decision"] = "deny" if event["decision"] == "allow" else "allow"
lines[1] = json.dumps(event, sort_keys=True)
tmp.write_text("\n".join(lines) + "\n")
try:
    AuditLog(tmp)
    caught = False
except AuditCorruption:
    caught = True
shutil.rmtree(tmp.parent, ignore_errors=True)
check("an edited copy of the log is caught", caught)

# ---- time running out ----
if "--with-expiry" in sys.argv:
    rid3 = ask(qd, field="phone", duration=30)[1]["requestId"]
    me.approve(tester, rid3, asset)
    print("      ...waiting 32 seconds for the permission to run out", flush=True)
    time.sleep(32)
    call("GET", "/api/user/requests", token=tester)
    call("GET", "/api/user/requests", token=tester)
    expired = [
    e for e in history(tester)["events"]
    if e["type"] == "EXPIRED" and e["requestId"] == rid3
]
    check("the ended permission is logged exactly once", len(expired) == 1 and expired[0]["reason"] == "TIME_UP")
    res = access(qd, rid3)
    check("and the company is refused", res[0] == 403 and code(res) == "GRANT_EXPIRED")

print("\nALL CHECKS PASSED" if failures == 0 else f"\n{failures} CHECK(S) FAILED")
sys.exit(0 if failures == 0 else 1)
