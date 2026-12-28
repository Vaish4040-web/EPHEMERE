"""M11 review, account boundaries, credentials and checkout with a real registered company."""
import sqlite3
from contextlib import closing
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from api.gateway.companies import digest, provision_admin
from api.gateway.db import init_db
from api.tests.test_accounts import ASK, HEADERS, LOGIN, register
from api.tests.test_checkout import EXCHANGE, START, step
from api.tests.test_requests import ADDRESS, Person, System

APP = "/api/org/application"
BOARD = "/api/admin/companies"
KEY = "/api/org/integration-key"
REQUESTS = "/api/org/requests"
FORM = {"business": "Fieldnote Delivery", "reference": "demo-4510", "purpose": "Parcel delivery"}


@pytest.fixture
def site(tmp_path, monkeypatch):
    monkeypatch.setenv("EPHEMERE_COMPANY_MODE", "on")
    system = System(tmp_path)
    path = tmp_path / "ephemere.db"
    provision_admin(path, "operator", LOGIN["password"])
    with system.c as user, TestClient(system.app) as org, TestClient(system.app, headers=HEADERS) as admin:
        person = Person(system)
        who = register(user)
        person.h = {}
        account = register(org, "parcels", "org")
        login = admin.post("/api/auth/login", json={**LOGIN, "name": "operator"}).json()["account"]
        assert login["role"] == "admin"
        admin.headers.update({"X-Account-Id": login["id"]})
        yield SimpleNamespace(user=user, person=person, org=org, admin=admin, db=path, app=system.app,
                              ask={**ASK, "subject": who["code"]}, org_id=account["id"])


def decide(site, decision="verified", revision=1, note="", target=None):
    return site.admin.post(f"{BOARD}/{target or site.org_id}/review",
                           json={"decision": decision, "revision": revision, "note": note})


def verify(site):
    assert site.org.post(APP, json=FORM).is_success
    assert decide(site).is_success


def issue(client):
    return {"X-Shop-Key": client.post(KEY).json()["key"]}


def test_admin_is_local_and_separate(site):
    with pytest.raises(ValueError):
        provision_admin(site.db, "another", LOGIN["password"])
    for client in (site.user, site.org):
        assert client.get(BOARD).status_code == 403
        assert client.post(f"{BOARD}/{site.org_id}/review", json={"decision": "verified", "revision": 1}).status_code == 403
    assert site.admin.get("/api/assets").status_code == 403
    assert site.admin.post(KEY).status_code == 403
    assert site.user.post(APP, json=FORM).status_code == 403
    with TestClient(site.app, headers=HEADERS) as guest:
        assert guest.get(BOARD).status_code == 401
        for role, expected in (("admin", 422), ("user", 409)):
            data = {**LOGIN, "name": "operator", "role": role}
            assert guest.post("/api/auth/register", json=data).status_code == expected


def test_rejection_and_stale_review(site):
    org = site.org
    assert org.post(APP, json={**FORM, "status": "verified"}).status_code == 422
    assert org.post(APP, json=FORM).is_success
    assert org.post(APP, json=FORM).status_code == 409
    assert org.post(KEY).status_code == org.post(REQUESTS, json=site.ask).status_code == 403
    assert decide(site, "rejected").status_code == 422
    assert decide(site, "rejected", note="Please correct the reference").is_success
    assert org.get(APP).json()["application"]["note"] == "Please correct the reference"
    assert org.post(APP, json={**FORM, "reference": "demo-4511"}).is_success
    assert decide(site).status_code == 409
    assert decide(site, revision=3).is_success
    assert org.post(APP, json=FORM).status_code == 409
    with closing(sqlite3.connect(site.db)) as db:
        assert db.execute("SELECT decision FROM reviews ORDER BY revision").fetchall() == [("rejected",), ("verified",)]


def test_duplicate_verified_reference(site):
    verify(site)
    with TestClient(site.app) as other:
        account = register(other, "second", "org")
        assert other.post(APP, json={**FORM, "reference": FORM["reference"].upper()}).is_success
        assert decide(site, target=account["id"]).status_code == 409
        assert other.post(KEY).status_code == 403


def test_suspension_blocks_existing_access_and_pending_approvals(site):
    verify(site)
    key = issue(site.org)
    def ask():
        return site.org.post(REQUESTS, json=site.ask).json()["requestId"]
    first, pending = ask(), ask()
    asset = site.person.upload()
    site.person.approve(first, asset)
    url = f"{REQUESTS}/{first}/access"
    assert site.org.post(url).json()["value"] == ADDRESS
    assert decide(site, "suspended", 2, "Business closed").is_success
    site.person.approve(pending, asset, expect=403)
    assert site.org.post(url).status_code == site.org.get(REQUESTS).status_code == 403
    assert site.org.post(REQUESTS, json=site.ask).status_code == 403
    assert site.org.post(KEY).status_code == site.org.post(START, headers=key).status_code == 403
    assert site.org.post(APP, json=FORM).status_code == 409


def test_rotate_and_disable(site):
    verify(site)
    org = site.org
    old = issue(org)
    secret = old["X-Shop-Key"]
    assert secret not in org.get(APP).text and secret not in site.admin.get(BOARD).text
    with closing(sqlite3.connect(site.db)) as db:
        assert db.execute("SELECT key_hash,key_hint FROM companies").fetchone() == (digest(secret), secret[-6:])
    order = org.post(START, headers=old).json()
    new = issue(org)
    assert org.post(START, headers=old).status_code == 403
    assert step(site.user, order, "preview").status_code == 403
    assert org.post(START, headers=new).is_success
    assert org.delete(KEY).is_success
    assert org.post(START, headers=new).status_code == 403


def test_only_bound_shop_collects_and_activity_hides_code(site):
    verify(site)
    key = issue(site.org)
    order = site.org.post(START, headers=key).json()
    preview = step(site.user, order, "preview").json()
    assert preview["verified"] and preview["org"] == "Fieldnote Delivery (@parcels)"
    rid = step(site.user, order, "request").json()["requestId"]
    site.person.approve(rid, site.person.upload())
    payload = {**order, **step(site.user, order, "finish").json()}
    activity = site.org.get(REQUESTS)
    assert activity.json()["requests"][0]["viaShop"] is True
    assert site.ask["subject"] not in activity.text and ADDRESS not in activity.text
    assert site.org.post(f"{REQUESTS}/{rid}/access").status_code == 403
    with TestClient(site.app) as other:
        account = register(other, "different", "org")
        assert other.post(APP, json={**FORM, "reference": "TEST-2222"}).is_success
        assert decide(site, target=account["id"]).is_success
        assert other.post(EXCHANGE, headers=issue(other), json=payload).status_code == 403
    assert site.org.post(EXCHANGE, headers=key, json=payload).json() == {"status": "approved", "address": ADDRESS}
    assert site.org.post(EXCHANGE, headers=key, json=payload).status_code == 410


def test_upgrade_preserves_old_requests(tmp_path):
    path = tmp_path / "ephemere.db"
    with closing(sqlite3.connect(path)) as db, db:
        db.executescript("""CREATE TABLE requests(id TEXT PRIMARY KEY, org_id TEXT, subject_id TEXT);
                            INSERT INTO requests VALUES ('old','company','person');
                            PRAGMA user_version=5;""")
    init_db(path)
    init_db(path)
    with closing(sqlite3.connect(path)) as db:
        assert db.execute("SELECT id,via_shop FROM requests").fetchall() == [("old", 0)]
