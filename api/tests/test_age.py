"""M5 gateway checks. Run with unittest or pytest. No verifier is substituted."""
import sqlite3
from contextlib import closing
import tempfile
import time
import unittest
import uuid
from datetime import date, datetime, timezone
from pathlib import Path

from fastapi import FastAPI
from fastapi.testclient import TestClient

from api.common.errors import install_error_handlers
from api.gateway.age import cutoff_day
from api.gateway.audit_service import Audit
from api.gateway.auth import make_auth
from api.gateway.db import init_db
from api.gateway.requests import make_requests_router


class AgeTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        self.db = root / "test.db"
        init_db(self.db)
        app = FastAPI()
        install_error_handlers(app)
        auth = make_auth(demo_login=True)
        app.include_router(auth.router)
        router, _ = make_requests_router(self.db, None, None, auth, time.time, Audit(root, self.db, time.time))
        app.include_router(router)
        self.client = TestClient(app)
        self.addCleanup(self.client.close)

        def login(account):
            token = self.client.post("/api/demo/login", json={"account": account}).json()["token"]
            return {"Authorization": "Bearer " + token}

        self.person, self.org, self.other = map(login, ["asha", "quickdeliver", "ravi"])

    def ask(self, **options):
        body = dict(subject="asha", purpose="DELIVERY", field="address", durationSec=600)
        return self.client.post("/api/org/requests", headers=self.org, json={**body, **options})

    def test_cutoff(self):
        for current, expected in [((2024, 2, 29), date(2006, 2, 28)), ((2026, 3, 1), date(2008, 3, 1))]:
            ts = datetime(*current, tzinfo=timezone.utc).timestamp()
            self.assertEqual(cutoff_day(ts), (expected - date(1970, 1, 1)).days)

    def test_ordinary(self):
        self.assertEqual(self.ask().status_code, 201)
        req = self.client.get("/api/user/requests", headers=self.person).json()["requests"][0]
        self.assertNotIn("challenge", req)
        self.assertFalse(req.get("needsAgeProof"))

    def test_purpose_and_type(self):
        self.assertEqual(self.ask(purpose="KYC", needsAgeProof=True).status_code, 422)
        self.assertEqual(self.ask(needsAgeProof="yes").status_code, 422)

    def test_gate(self):
        ids = [self.ask(needsAgeProof=True).json()["requestId"] for _ in range(2)]
        self.assertNotEqual(*ids)
        mine = self.client.get("/api/user/requests", headers=self.person).json()["requests"]
        a, b = [row["challenge"] for row in mine]
        self.assertNotEqual(a["nonce"], b["nonce"])
        self.assertEqual(a["requestId"], ids[1])
        org = self.client.get("/api/org/requests", headers=self.org).json()["requests"]
        self.assertNotIn("challenge", org[0])
        url = "/api/user/requests/" + ids[1] + "/approve"
        data = {"assetId": str(uuid.uuid4()), "kfrags": ["YQ=="]}
        def submit(who, extra):
            return self.client.post(url, headers=who, json={**data, **extra})
        self.assertEqual(submit(self.other, {}).status_code, 404)
        self.assertEqual(submit(self.person, {}).json()["error"]["code"], "PROOF_REQUIRED")
        self.assertEqual(submit(self.person, {"dobDay": 123}).status_code, 422)
        bundle = {"requestId": ids[1], "proof": {}, "publicSignals": ["1", "2", str(b["cutoffDay"]), b["nonce"]]}
        self.assertEqual(submit(self.person, {"ageProof": bundle}).json()["error"]["code"], "SIGNALS_MISMATCH")
        history = self.client.get("/api/user/audit", headers=self.person).json()["events"]
        self.assertEqual([e["type"] for e in history[-2:]], ["ZK_FAILED", "ZK_FAILED"])
        with closing(sqlite3.connect(self.db)) as db:
            self.assertEqual(db.execute("SELECT count(*) FROM grants").fetchone()[0], 0)
