"""M10 field selection and age checks. Reuse the M9 test system and real M5 verifier."""
import json
import subprocess
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from api.gateway.age import CIRCUITS
from api.tests.test_accounts import LOGIN
from api.tests.test_checkout import EXCHANGE, KEY, START, checkout, step
from api.tests.test_requests import ADDRESS, b64
from shop.main import ORIGIN, app


def test_profile_fields_and_versions():
    script = Path(__file__).resolve().parents[2] / "web/tests/profile.mjs"
    subprocess.run(["node", str(script)], check=True, timeout=15)


def test_shop_selects_policy(monkeypatch):
    calls = []

    async def gateway(action, payload):
        calls.append((action, payload))
        return {"ticket": "t" * 43, "binding": "b" * 43}

    monkeypatch.setattr("shop.main.gateway", gateway)
    with TestClient(app) as c:
        for path, expected in [("/begin", False), ("/begin/adult-delivery", True)]:
            r = c.post(path, headers={"Origin": ORIGIN}, follow_redirects=False)
            assert r.status_code == 303
            assert calls[-1] == ("start", {"needsAgeProof": expected})


def restricted(c):
    return c.post(START, headers=KEY, json={"needsAgeProof": True}).json()


def test_restricted_checkout_needs_proof_and_can_decline(checkout):
    system, person, ordinary = checkout
    c = system.c
    assert not step(c, ordinary, "preview").json()["needsAgeProof"]
    order = restricted(c)
    assert step(c, order, "preview").json()["needsAgeProof"]
    assert c.post("/api/checkout/request", json={"ticket": order["ticket"], "needsAgeProof": False}).status_code == 422
    request = step(c, order, "request").json()
    rid = request["requestId"]
    assert request["challenge"]["requestId"] == rid
    assert person.approve(rid, person.upload(), expect=403).json()["error"]["code"] == "PROOF_REQUIRED"
    assert step(c, order, "finish").status_code == 409
    assert person.deny(rid).is_success
    payload = {**order, **step(c, order, "finish").json()}
    assert c.post(EXCHANGE, json=payload, headers=KEY).json() == {"status": "denied"}


@pytest.mark.skipif(not (CIRCUITS / "keys/issuer_public.json").exists(), reason="Prepare M5 with npm run zk:prepare")
def test_verified_checkout_discloses_address_and_result_only(checkout):
    system, person, _ = checkout
    system.clock.now = time.time()
    # Moving the fake clock to the issuer date expires the original eight-hour session.
    assert system.c.post("/api/auth/login", json=LOGIN).is_success
    c = system.c
    order = restricted(c)
    request = step(c, order, "request").json()
    result = subprocess.run(["node", "demo_proof.mjs", "adult"], cwd=CIRCUITS,
                            input=json.dumps(request["challenge"]).encode(),
                            capture_output=True, timeout=60, check=True)
    proof = json.loads(result.stdout)
    body = {"assetId": person.upload(), "ageProof": proof,
            "kfrags": [b64(k) for k in person.owner.kfrags_for(person.access_pk())]}
    assert c.post("/api/user/requests/" + request["requestId"] + "/approve", json=body).is_success
    payload = {**order, **step(c, order, "finish").json()}
    assert c.post(EXCHANGE, headers=KEY, json=payload).json() == {
        "status": "approved", "address": ADDRESS, "ageProofVerified": True}
    assert c.post(EXCHANGE, headers=KEY, json=payload).status_code == 410
    events = c.get("/api/user/audit").json()["events"]
    assert [e["type"] for e in events][-3:] == ["ZK_VERIFIED", "GRANT_APPROVED", "ACCESS_ALLOWED"]


def test_existing_grant_keeps_approved_profile_version(checkout):
    system, person, order = checkout
    c = system.c
    original = person.upload(b'{"address":"First address"}')
    rid = step(c, order, "request").json()["requestId"]
    person.approve(rid, original)
    person.upload(b'{"address":"Second address"}')
    payload = {**order, **step(c, order, "finish").json()}
    result = c.post(EXCHANGE, headers=KEY, json=payload)
    assert result.json() == {"status": "approved", "address": "First address"}
