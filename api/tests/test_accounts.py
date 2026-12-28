"""M8 account boundaries, identity persistence and role-specific workflows."""
import sqlite3
from contextlib import closing

import pytest
from fastapi.testclient import TestClient

from api.common.config import Settings
from api.gateway.accounts import LIFETIME
from api.gateway.main import create_app
from api.tests.helpers import FakeClock

SECRET = "local-test-only-secret"
HEADERS = {"X-Ephemere": "1"}
LOGIN = {"name": "Meera_01", "password": "one long sample passphrase"}
ASK = {"purpose": "DELIVERY", "field": "address", "durationSec": 600}


@pytest.fixture
def clock():
    return FakeClock()


@pytest.fixture
def app(tmp_path, clock):
    return create_app(Settings(SECRET, tmp_path), clock=clock)


def register(client, name=LOGIN["name"], role="user"):
    res = client.post("/api/auth/register", headers=HEADERS, json={**LOGIN, "name": name, "role": role})
    assert res.status_code == 201, res.text
    assert "HttpOnly" in res.headers["set-cookie"] and "SameSite=strict" in res.headers["set-cookie"]
    assert "password" not in res.text and "token" not in res.text
    account = res.json()["account"]
    client.headers.update({**HEADERS, "X-Account-Id": account["id"]})
    return account


def test_new_accounts_survive_restart_without_plaintext(app, tmp_path):
    with TestClient(app) as client:
        account = register(client)
        assert account["name"] == "meera_01"
        assert client.post("/api/auth/register", json={**LOGIN, "name": "meera_01", "role": "org"}).status_code == 409
        assert client.post("/api/auth/logout").is_success
        assert client.get("/api/auth/me").status_code == 401
    with closing(sqlite3.connect(tmp_path / "ephemere.db")) as db:
        stored = db.execute("SELECT password_hash FROM accounts").fetchone()[0]
        assert stored.startswith("$argon2id$") and LOGIN["password"] not in stored
    with TestClient(create_app(Settings(SECRET, tmp_path)), headers=HEADERS) as client:
        bad = client.post("/api/auth/login", json={**LOGIN, "password": "wrong long passphrase"})
        missing = client.post("/api/auth/login", json={**LOGIN, "name": "nobody"})
        assert bad.status_code == missing.status_code == 401 and bad.json() == missing.json()
        assert client.post("/api/auth/login", json=LOGIN).json()["account"] == account


def test_defaults_and_validation(app):
    assert not Settings.from_env({"INTERNAL_SECRET": SECRET}, read_env_file=False).demo_login
    with TestClient(app) as client:
        assert client.post("/api/demo/login", json={"account": "asha"}).status_code == 404
        data = {**LOGIN, "role": "org"}
        assert client.post("/api/auth/register", json=data).status_code == 403
        for change in [{"role": "admin"}, {"name": "!"}, {"password": "short"}, {"id": "x"}]:
            assert client.post("/api/auth/register", headers=HEADERS, json={**data, **change}).status_code == 422
        assert client.post("/api/auth/register", headers=HEADERS, json={**data, "name": "Asha"}).status_code == 409


def test_expiry_and_stale_tabs(app, clock):
    with TestClient(app) as client:
        first = register(client)
        assert client.get("/api/assets").status_code == 200
        register(client, "another")
        assert client.get("/api/assets", headers={"X-Account-Id": first["id"]}).status_code == 401
        assert client.get("/api/auth/me").is_success
        clock.advance(LIFETIME)
        assert client.get("/api/auth/me").status_code == 401
        assert client.get("/api/assets").status_code == 401


def test_only_the_intended_user_receives_requests(app, tmp_path):
    with TestClient(app) as person, TestClient(app) as other, TestClient(app) as org:
        who = register(person)
        register(other, "other")
        company = register(org, "parcels", "org")
        # This M8 fixture exercises routing after the M11 review gate.
        with closing(sqlite3.connect(tmp_path / "ephemere.db")) as db, db:
            db.execute("INSERT INTO companies(org_id,business,reference,purpose,status,revision,updated) "
                       "VALUES(?,'Parcels','REF-1','Parcel delivery','verified',2,0)", (company["id"],))
        assert org.get("/api/assets").status_code == 403
        assert person.get("/api/org/requests").status_code == 403
        for invalid in ("asha", who["name"]):
            assert org.post("/api/org/requests", json={**ASK, "subject": invalid}).status_code == 404
        sent = org.post("/api/org/requests", json={**ASK, "subject": who["code"]})
        assert sent.status_code == 201
        assert other.get("/api/user/requests").json()["requests"] == []
        assert other.get("/api/user/audit").json()["events"] == []
        assert person.get("/api/user/requests").json()["requests"][0]["org"] == "parcels"
        assert person.get("/api/user/audit").json()["events"][0]["orgName"] == "parcels"
        assert who["name"] not in org.get("/api/org/requests").text
        deny = "/api/user/requests/" + sent.json()["requestId"] + "/deny"
        assert other.post(deny).status_code == 404
        assert person.post(deny).is_success
        assert org.get("/api/org/requests").json()["requests"][0]["status"] == "denied"


def test_demo_is_separate(tmp_path):
    app = create_app(Settings(SECRET, tmp_path, demo_login=True))
    with TestClient(app) as client:
        user = register(client)
        token = client.post("/api/demo/login", json={"account": "quickdeliver"}).json()["token"]
        result = client.post("/api/org/requests", headers={"Authorization": "Bearer " + token},
                             json={**ASK, "subject": user["code"]})
        assert result.status_code == 404
        assert client.get("/api/user/requests").json()["requests"] == []


def test_throttle_expires(app, clock):
    with TestClient(app, headers=HEADERS) as client:
        for _ in range(20):
            assert client.post("/api/auth/register", json={**LOGIN, "name": "asha", "role": "user"}).status_code == 409
        assert client.post("/api/auth/login", json=LOGIN).status_code == 429
        clock.advance(61)
        register(client)
