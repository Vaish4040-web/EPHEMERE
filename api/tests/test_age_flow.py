"""Real Groth16 + M4 services. Only the IPFS transport is simulated."""
import json
import subprocess
import time

import pytest

from api.gateway.age import CIRCUITS
from api.tests.test_requests import Company, Person, System, b64, ADDRESS


@pytest.mark.skipif(not (CIRCUITS / "keys/issuer_public.json").exists(), reason="Run npm run zk:prepare in circuits first")
def test_age_flow(tmp_path):
    system = System(tmp_path)
    system.clock.now = time.time()
    with system.c as client:
        person, company = Person(system), Company(system)
        asset = person.upload()

        def ask():
            res = client.post("/api/org/requests", headers=company.h, json={
                "subject": "asha", "field": "address", "purpose": "DELIVERY",
                "needsAgeProof": True, "durationSec": 600,
            })
            assert res.status_code == 201, res.text
            rid = res.json()["requestId"]
            return next(r["challenge"] for r in person.requests() if r["requestId"] == rid)

        def prove(challenge, sample):
            return subprocess.run(["node", "demo_proof.mjs", sample], cwd=CIRCUITS, capture_output=True,
                                  input=json.dumps(challenge).encode(), timeout=120)

        first, second = ask(), ask()
        rid = first["requestId"]
        adult = prove(first, "adult")
        assert adult.returncode == 0, "Adult proof generation failed. Check the circuit build."
        proof = json.loads(adult.stdout)
        assert prove(second, "minor").returncode == 2, "Minor must fail the circuit constraint"
        assert company.get(second["requestId"]).status_code == 403
        pieces = [b64(k) for k in person.owner.kfrags_for(person.access_pk())]

        def submit(request_id, bundle):
            return client.post(f"/api/user/requests/{request_id}/approve", headers=person.h,
                               json={"assetId": asset, "kfrags": pieces, "ageProof": bundle})

        other = second["requestId"]
        assert submit(other, {**proof, "requestId": other}).json()["error"]["code"] == "SIGNALS_MISMATCH"
        for index in range(3):
            signals = proof["publicSignals"].copy()
            signals[index] = str(int(signals[index]) + 1)
            assert submit(rid, {**proof, "publicSignals": signals}).json()["error"]["code"] == "SIGNALS_MISMATCH"
        invalid = {**proof, "proof": {**proof["proof"], "pi_a": ["1", "2", "1"]}}
        assert submit(rid, invalid).json()["error"]["code"] == "PROOF_INVALID"
        assert company.get(rid).status_code == 403
        assert submit(rid, proof).status_code == 200
        assert submit(rid, proof).status_code == 409
        assert company.get(rid).json() == {"requestId": rid, "field": "address", "value": ADDRESS}
        events = client.get("/api/user/audit", headers=person.h).json()["events"]
        assert [e["type"] for e in events if e["requestId"] == rid][-3:] == [
            "ZK_VERIFIED", "GRANT_APPROVED", "ACCESS_ALLOWED"]
