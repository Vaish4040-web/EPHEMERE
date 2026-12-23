"""M4 tests (written BEFORE the code): revoking, expiry and the audit log.
Every decision must be written to a tamper-evident log that holds IDs and codes only, never personal data."""
import base64
import json

import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from fastapi.testclient import TestClient

from api.gateway.db import SCHEMA_VERSION, init_db
from api.gateway.main import create_app as create_gateway
from api.tests.helpers import b64
from api.tests.test_requests import Company, Person, System, approved_request, headers_for  # noqa: F401
from api.tests.test_requests import asha, qd, ravi, system  # noqa: F401  (fixtures)
from audit.auditlog import (
    AuditCorruption, BODY_FIELDS, verify_consistency_proof, verify_inclusion_proof, verify_signed_checkpoint,
)

GOOD = {"X-Internal-Secret": "test-secret-0123456789abcdef"}
QD_ID = "b7a6e5d4-c3b2-4a19-8f0e-1d2c3b4a5968"


def events(system):
    path = system.settings.data_dir / "audit.jsonl"
    return [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []


def kinds(system):
    return [(e["type"], e["reason"]) for e in events(system)]


def revoke(system, person, grant_id):
    return system.c.post(f"/api/user/grants/{grant_id}/revoke", headers=person.h)


def grant_of(person):
    return person.requests()[0]["grantId"]


def proxy_says(system, person, grant_id, asset_id):
    """What the proxy itself answers for this grant."""
    capsule = system.c.get(f"/api/assets/{asset_id}", headers=person.h).json()["capsule"]
    return system.proxy_direct().post("/internal/reencrypt", json={"grantId": grant_id, "capsule": capsule}, headers=GOOD)


# ============================================================ revoking
def test_revoking_ends_access_at_once_everywhere(system, asha, qd):
    rid, asset = approved_request(asha, qd)
    assert qd.get(rid).status_code == 200
    g = grant_of(asha)
    r = revoke(system, asha, g)
    assert r.status_code == 200 and r.json() == {"grantId": g, "status": "revoked", "proxyConfirmed": True}
    denied = qd.get(rid)
    assert denied.status_code == 403 and denied.json()["error"]["code"] == "GRANT_REVOKED"
    assert proxy_says(system, asha, g, asset).json()["error"]["code"] == "GRANT_REVOKED"       # the proxy forgot the pieces
    assert asha.requests()[0]["status"] == "revoked" and qd.requests()[0]["status"] == "revoked"


def test_revoking_twice_is_fine_and_logged_once(system, asha, qd):
    approved_request(asha, qd)
    g = grant_of(asha)
    assert revoke(system, asha, g).status_code == 200 and revoke(system, asha, g).status_code == 200
    assert [k for k in kinds(system) if k[0] == "REVOKED"] == [("REVOKED", "USER_REVOKED")]


def test_only_the_owner_can_revoke(system, asha, ravi, qd):
    approved_request(asha, qd)
    g = grant_of(asha)
    assert revoke(system, ravi, g).status_code == 404
    assert system.c.post(f"/api/user/grants/{g}/revoke", headers=qd.h).status_code == 403
    assert system.c.post(f"/api/user/grants/{g}/revoke").status_code == 401
    assert revoke(system, asha, "00000000-0000-4000-8000-000000000000").status_code == 404
    assert qd.get(asha.requests()[0]["requestId"]).status_code == 200            # still works: nobody else revoked it


def test_revoking_works_even_when_the_proxy_is_down_and_is_finished_later(system, asha, qd):
    rid, asset = approved_request(asha, qd)
    g = grant_of(asha)
    live_proxy = system.router.routes.pop(system.settings.proxy_port)
    r = revoke(system, asha, g)
    assert r.status_code == 200 and r.json()["proxyConfirmed"] is False
    assert qd.get(rid).json()["error"]["code"] == "GRANT_REVOKED"                    # the gateway already refuses (fail closed)
    system.router.routes[system.settings.proxy_port] = live_proxy
    asha.requests()                                                                    # normal page refreshes finish the job
    assert proxy_says(system, asha, g, asset).json()["error"]["code"] == "GRANT_REVOKED"


def test_revoked_permission_pieces_can_never_be_used_again(system, asha, qd):
    asset = asha.upload()
    kfrags = asha.owner.kfrags_for(asha.access_pk())
    rid1 = qd.ask()
    asha.approve(rid1, asset, kfrags=kfrags)
    revoke(system, asha, grant_of(asha))
    rid2 = qd.ask()
    r = asha.approve(rid2, asset, kfrags=kfrags, expect=403)
    assert r.json()["error"]["code"] == "KFRAG_REVOKED"


def test_a_new_approval_after_a_revoke_works_normally(system, asha, qd):
    rid, asset = approved_request(asha, qd)
    revoke(system, asha, grant_of(asha))
    rid2 = qd.ask()
    asha.approve(rid2, asset)
    assert qd.get(rid2).json()["value"].startswith("Flat 4B") and qd.get(rid).status_code == 403


# ============================================================ expiry
def test_an_ended_permission_is_logged_once_and_the_proxy_forgets_the_pieces(system, asha, qd):
    rid, asset = approved_request(asha, qd, duration=60)
    g = grant_of(asha)
    qd.get(rid)
    system.clock.advance(61)
    for _ in range(3):
        asha.requests(), qd.requests()                                     # many page refreshes: still ONE event
    assert [k for k in kinds(system) if k[0] == "EXPIRED"] == [("EXPIRED", "TIME_UP")]
    assert proxy_says(system, asha, g, asset).json()["error"]["code"] == "GRANT_REVOKED"       # kfrags were cleaned up
    assert qd.get(rid).json()["error"]["code"] == "GRANT_EXPIRED"


# ============================================================ the audit log records every step
def test_every_step_of_the_story_is_written_to_the_audit_log(system, asha, qd):
    asset = asha.upload()
    rid = qd.ask()
    qd.get(rid)                                   # refused: not approved yet
    asha.approve(rid, asset)
    qd.get(rid)                                   # allowed
    revoke(system, asha, grant_of(asha))
    qd.get(rid)                                   # refused: revoked
    assert kinds(system) == [
        ("REQUEST_CREATED", "REQUEST_SENT"), ("ACCESS_DENIED", "REQUEST_NOT_APPROVED"), ("GRANT_APPROVED", "APPROVED_BY_USER"),
        ("ACCESS_ALLOWED", "OK"), ("REVOKED", "USER_REVOKED"), ("ACCESS_DENIED", "GRANT_REVOKED")]
    assert [e["decision"] for e in events(system)] == ["n/a", "deny", "allow", "allow", "n/a", "deny"]
    assert {e["orgId"] for e in events(system)} == {QD_ID}
    approved = events(system)[2]
    assert approved["grantId"] == grant_of(asha) and approved["assetId"] == asset


def test_a_refusal_by_the_person_is_logged(system, asha, qd):
    rid = qd.ask()
    asha.deny(rid)
    assert kinds(system) == [("REQUEST_CREATED", "REQUEST_SENT"), ("ACCESS_DENIED", "USER_DENIED")]


def test_a_refused_access_after_time_is_up_is_logged_with_its_reason(system, asha, qd):
    rid, _ = approved_request(asha, qd, duration=60)
    system.clock.advance(60)
    qd.get(rid)
    assert kinds(system)[-2:] == [("EXPIRED", "TIME_UP"), ("ACCESS_DENIED", "GRANT_EXPIRED")]


def test_the_log_holds_ids_and_codes_only_never_personal_data(system, asha, qd):
    rid, _ = approved_request(asha, qd)
    qd.get(rid)
    revoke(system, asha, grant_of(asha))
    raw = (system.settings.data_dir / "audit.jsonl").read_text()
    for secret in ("Rosewood", "Bengaluru", "Asha Demo", "90000", "O+", "profile.json", "address"):
        assert secret not in raw
    for e in events(system):
        assert set(e) == set(BODY_FIELDS) | {"leafHash"}


def test_if_the_log_cannot_be_written_no_data_is_given(system, asha, qd, monkeypatch):
    rid, _ = approved_request(asha, qd)

    def broken(*a, **k):
        raise OSError("disk full")
    monkeypatch.setattr(system.app.state.audit.log, "append", broken)
    r = qd.get(rid)
    assert r.status_code == 500 and r.json()["error"]["code"] == "AUDIT_FAILED"
    assert "Rosewood" not in r.text and "value" not in r.json()


def test_the_log_survives_a_restart_and_the_chain_continues(system, asha, qd):
    approved_request(asha, qd)
    before = system.c.get("/api/audit/checkpoint").json()
    again = TestClient(create_gateway(system.settings, httpx.AsyncClient(transport=system.router), clock=system.clock))
    after = again.get("/api/audit/checkpoint").json()
    assert (after["size"], after["root"]) == (before["size"], before["root"])


def test_a_tampered_log_stops_the_gateway_from_starting(system, asha, qd):
    approved_request(asha, qd)
    path = system.settings.data_dir / "audit.jsonl"
    lines = path.read_text().splitlines()
    event = json.loads(lines[1])
    event["decision"] = "deny" if event["decision"] == "allow" else "allow"
    lines[1] = json.dumps(event, sort_keys=True)
    path.write_text("\n".join(lines) + "\n")
    with pytest.raises(AuditCorruption):
        create_gateway(system.settings, httpx.AsyncClient(transport=system.router), clock=system.clock)


# ============================================================ checkpoints, proofs and who may see what
def test_checkpoints_are_signed_and_match_the_log(system, asha, qd):
    approved_request(asha, qd)
    cp = system.c.get("/api/audit/checkpoint").json()
    pub = Ed25519PublicKey.from_public_bytes(base64.b64decode(system.c.get("/api/audit/public-key").json()["publicKey"]))
    assert verify_signed_checkpoint(pub, cp) and cp["size"] == len(events(system))
    assert not verify_signed_checkpoint(pub, dict(cp, size=cp["size"] + 1))


def test_the_log_proves_it_was_only_appended_to(system, asha, qd):
    asset = asha.upload()
    rid = qd.ask()
    cp_old = system.c.get("/api/audit/checkpoint").json()
    asha.approve(rid, asset)
    qd.get(rid)
    cp_new = system.c.get("/api/audit/checkpoint").json()
    proof = system.c.get(f"/api/audit/consistency?oldSize={cp_old['size']}").json()
    assert cp_new["size"] > cp_old["size"] and verify_consistency_proof(cp_old, cp_new, proof)
    assert system.c.get("/api/audit/consistency?oldSize=999").status_code == 422
    assert system.c.get("/api/audit/consistency?oldSize=abc").status_code == 422


def test_a_person_sees_their_own_history_with_proofs_and_nobody_elses(system, asha, ravi, qd):
    rid, _ = approved_request(asha, qd)
    qd.get(rid)
    revoke(system, asha, grant_of(asha))
    mine = system.c.get("/api/user/audit", headers=asha.h).json()
    cp = mine["checkpoint"]
    assert [e["type"] for e in mine["events"]] == ["REQUEST_CREATED", "GRANT_APPROVED", "ACCESS_ALLOWED", "REVOKED"]
    assert all(verify_inclusion_proof(e["proof"], cp) for e in mine["events"])
    first = mine["events"][0]
    assert (first["orgName"], first["field"], first["purpose"]) == ("QuickDeliver", "address", "DELIVERY")
    assert system.c.get("/api/user/audit", headers=ravi.h).json()["events"] == []
    assert system.c.get("/api/user/audit", headers=qd.h).status_code == 403
    assert system.c.get("/api/user/audit").status_code == 401


def test_the_audit_history_never_shows_file_values(system, asha, qd):
    rid, _ = approved_request(asha, qd)
    qd.get(rid)
    assert "Rosewood" not in system.c.get("/api/user/audit", headers=asha.h).text


# ============================================================ upgrades and small helpers
def test_upgrading_from_m3_keeps_requests_grants_and_files(tmp_path):
    import sqlite3
    path = tmp_path / "m3.db"
    init_db(path)
    with sqlite3.connect(path) as conn:
        conn.execute("DROP TABLE grants")
        conn.execute("DROP TABLE IF EXISTS audit_index")
        conn.execute("CREATE TABLE grants (id TEXT PRIMARY KEY, request_id TEXT NOT NULL UNIQUE, asset_id TEXT NOT NULL, status TEXT NOT NULL,"
                     " expires_epoch INTEGER NOT NULL, created_at TEXT NOT NULL, revoked_at TEXT)")
        conn.execute("INSERT INTO grants VALUES ('g1','r1','a1','active',1700000600,'2026-01-01T00:00:00Z',NULL)")
        conn.execute("INSERT INTO requests (id, org_id, subject_id, field, purpose, duration_sec, status, created_at)"
                     " VALUES ('r1','o','s','address','DELIVERY',600,'approved','2026-01-01T00:00:00Z')")
        conn.execute("PRAGMA user_version = 3")
    init_db(path)
    with sqlite3.connect(path) as conn:
        cols = [r[1] for r in conn.execute("PRAGMA table_info(grants)")]
        assert conn.execute("SELECT id FROM grants").fetchall() == [("g1",)]
        assert conn.execute("SELECT id FROM requests").fetchall() == [("r1",)]
        assert conn.execute("PRAGMA user_version").fetchone()[0] == SCHEMA_VERSION
        tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    assert {"proxy_revoked", "expired_logged"} <= set(cols) and {"audit_index", "accounts"} <= tables


def test_the_file_list_tells_the_browser_which_keys_made_each_file(system, asha):
    payload = asha.owner.asset_payload()
    system.c.post("/api/assets", json=payload, headers=asha.h)
    listed = system.c.get("/api/assets", headers=asha.h).json()["assets"][0]
    assert listed["ownerPk"] == payload["ownerPk"]


def test_the_test_account_exists_so_check_scripts_do_not_touch_ashas_data(system):
    r = system.c.post("/api/demo/login", json={"account": "tester"})
    assert r.status_code == 200 and r.json()["account"]["role"] == "user"
    r = system.c.post("/api/demo/login", json={"account": "testco"})
    assert r.status_code == 200 and r.json()["account"]["role"] == "org"


def test_a_failed_access_is_explained_in_the_gateway_log_without_any_data(system, asha, qd, caplog):
    import logging
    caplog.set_level(logging.INFO)
    rid, _ = approved_request(asha, qd, plaintext=b"\x89PNG not json at all, Rosewood")
    r = qd.get(rid)
    assert r.status_code == 502 and r.json()["error"]["code"] == "ACCESS_FAILED"
    assert "BAD_FILE" in caplog.text and "Rosewood" not in caplog.text


def test_many_page_refreshes_at_the_same_instant_still_log_each_expiry_exactly_once(system, asha, qd):
    """Several permissions end together while many pages refresh at once: still ONE event per permission."""
    from concurrent.futures import ThreadPoolExecutor
    asset = asha.upload()
    for _ in range(6):
        asha.approve(qd.ask(duration=60), asset)
    system.clock.advance(61)

    def refresh(_):
        client = TestClient(system.app)
        return client.get("/api/user/requests", headers=asha.h).status_code, client.get("/api/org/requests", headers=qd.h).status_code

    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(refresh, range(16)))
    assert all(r == (200, 200) for r in results)
    expired = [e for e in events(system) if e["type"] == "EXPIRED"]
    assert len(expired) == 6 and len({e["grantId"] for e in expired}) == 6
