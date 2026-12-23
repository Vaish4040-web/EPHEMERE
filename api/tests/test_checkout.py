"""M9 exercises the actual request, audit, proxy and access paths using fake IPFS."""
import pytest
from fastapi.testclient import TestClient

from api.tests.test_accounts import register
from api.tests.test_requests import ADDRESS, Person, System
from shop.main import app as storefront

START = "/integration/checkout/start"
EXCHANGE = "/integration/checkout/exchange"
KEY = {"X-Shop-Key": "sample-test-credential"}


@pytest.fixture
def checkout(tmp_path, monkeypatch):
    monkeypatch.setenv("EPHEMERE_SHOP_KEY", KEY["X-Shop-Key"])
    system = System(tmp_path)
    with system.c as client:
        person = Person(system)
        register(client)
        person.h = {}
        order = client.post(START, headers=KEY).json()
        yield system, person, order


def step(client, order, action):
    return client.post("/api/checkout/" + action, json={"ticket": order["ticket"]})


def test_only_shop_can_start_and_only_the_bound_user_can_decide(checkout):
    system, person, order = checkout
    c = system.c
    assert c.post(START).status_code == 403
    assert step(c, order, "preview").json()["field"] == "address"
    assert not person.requests()
    req = step(c, order, "request").json()
    assert step(c, order, "request").json() == req
    assert len(person.requests()) == 1
    assert step(c, order, "finish").status_code == 409
    with TestClient(system.app) as other:
        register(other, "different")
        assert step(other, order, "request").status_code == 403


def test_decline_and_single_use(checkout):
    system, person, order = checkout
    c = system.c
    rid = step(c, order, "request").json()["requestId"]
    assert person.deny(rid).is_success
    payload = {**order, **step(c, order, "finish").json()}
    assert c.post(EXCHANGE, headers=KEY, json=payload).json() == {"status": "denied"}
    assert c.post(EXCHANGE, headers=KEY, json=payload).status_code == 410


@pytest.mark.parametrize("revoke", [False, True])
def test_single_field_and_revocation_before_collection(checkout, revoke):
    system, person, order = checkout
    c = system.c
    asset = person.upload()
    request = step(c, order, "request").json()
    grant = person.approve(request["requestId"], asset).json()["grantId"]
    payload = {**order, **step(c, order, "finish").json()}
    assert c.post(EXCHANGE, json=payload).status_code == 403
    wrong = {**payload, "binding": c.post(START, headers=KEY).json()["binding"]}
    assert c.post(EXCHANGE, json=wrong, headers=KEY).status_code == 403
    if revoke:
        assert c.post(f"/api/user/grants/{grant}/revoke").is_success
    result = c.post(EXCHANGE, headers=KEY, json=payload)
    if revoke:
        assert result.json()["error"]["code"] == "GRANT_REVOKED"
    else:
        assert result.json() == {"status": "approved", "address": ADDRESS}
    assert c.post(EXCHANGE, headers=KEY, json=payload).status_code == 410
    events = c.get("/api/user/audit").json()["events"]
    assert events[-1]["type"] == ("ACCESS_DENIED" if revoke else "ACCESS_ALLOWED")
    assert events[-1]["orgName"] == "Fieldnote (sample shop)"


def test_checkout_and_receipt_expiry(checkout):
    system, person, order = checkout
    c = system.c
    assert person.deny(step(c, order, "request").json()["requestId"]).is_success
    payload = {**order, **step(c, order, "finish").json()}
    other = c.post(START, headers=KEY).json()
    system.clock.advance(61)
    assert c.post(EXCHANGE, headers=KEY, json=payload).status_code == 410
    system.clock.advance(540)
    assert step(c, other, "preview").status_code == 410


def test_store_requires_local_origin():
    with TestClient(storefront) as c:
        assert c.post("/begin").status_code == 403
        assert c.get("/").headers["cache-control"] == "no-store"
