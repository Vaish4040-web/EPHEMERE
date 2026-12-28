"""Local operator review and revocable credentials for registered companies."""
import hashlib
import secrets
import sqlite3
import uuid
from contextlib import closing, contextmanager
from typing import Literal

from fastapi import APIRouter, Depends
from pydantic import BaseModel, ConfigDict, Field

from api.common.errors import ApiError
from api.gateway.accounts import Credentials, password_hash
from api.gateway.auth import ACCOUNTS


@contextmanager
def connection(path, write=False):
    with closing(sqlite3.connect(path)) as db, db:
        db.row_factory = sqlite3.Row
        if write:
            db.execute("BEGIN IMMEDIATE")
        yield db


def provision_admin(path, name, password):
    """Local operator only. Never promote a pre-existing username."""
    credentials = Credentials(name=name, password=password)
    if not password.strip() or credentials.name in ACCOUNTS:
        raise ValueError("Invalid account details.")
    encoded = password_hash(password.encode())
    with connection(path, True) as db:
        if db.execute("SELECT 1 FROM administrators").fetchone():
            raise ValueError("An administrator is already configured.")
        if db.execute("SELECT 1 FROM accounts WHERE name=?", (credentials.name,)).fetchone():
            raise ValueError("That username already exists. Choose a new administrator name.")
        db.execute("INSERT INTO administrators VALUES (?,?,?)", (str(uuid.uuid4()), credentials.name, encoded))


class Application(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    business: str = Field(min_length=3, max_length=80, pattern=r"^[A-Za-z0-9][A-Za-z0-9 .&'()-]+$")
    reference: str = Field(pattern=r"^[A-Za-z0-9-]{4,40}$")
    purpose: str = Field(min_length=10, max_length=300)


class Review(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    decision: Literal["verified", "rejected", "suspended"]
    revision: int = Field(ge=1)
    note: str = Field(default="", max_length=240)


def digest(key):
    return hashlib.sha256(key.encode()).hexdigest()


def integration(path, fingerprint):
    with connection(path) as db:
        row = db.execute("SELECT c.org_id, a.name, c.business FROM companies c JOIN accounts a ON a.id=c.org_id "
                         "WHERE c.key_hash=? AND c.status='verified' AND a.role='org'", (fingerprint,)).fetchone()
    if not row:
        raise ApiError(403, "INVALID_KEY", "Company key unavailable or revoked.")
    return {"id": row["org_id"], "org": f'{row["business"]} (@{row["name"]})', "verified": True}


def require_verified(path, org_id):
    with connection(path) as db:
        if not db.execute("SELECT 1 FROM companies WHERE org_id=? AND status='verified'", (org_id,)).fetchone():
            raise ApiError(403, "REVIEW_REQUIRED", "The company needs administrator approval.")


PUBLIC = ("SELECT c.org_id AS id,a.name AS username,c.business,c.reference,c.purpose,c.status,c.revision,"
          "c.note,c.updated,c.key_hint AS keyHint FROM companies c JOIN accounts a ON a.id=c.org_id ")


def company_router(path, auth, clock):
    router = APIRouter()

    def admin(account=Depends(auth.current_account)):
        if account["role"] != "admin":
            raise ApiError(403, "FORBIDDEN", "Administrator access required.")
        return account

    def company(account=Depends(auth.require_org)):
        if account["name"].lower() in ACCOUNTS:
            raise ApiError(403, "FORBIDDEN", "Use a registered company account.")
        return account

    @router.get("/api/org/application")
    def application(org=Depends(company)):
        with connection(path) as db:
            row = db.execute(PUBLIC + "WHERE c.org_id=?", (org["id"],)).fetchone()
            return {"application": dict(row) if row else None}

    @router.post("/api/org/application")
    def submit(body: Application, org=Depends(company)):
        with connection(path, True) as db:
            changed = db.execute(
                "INSERT INTO companies(org_id,business,reference,purpose,status,revision,updated) "
                "VALUES(?,?,?,?,'pending',1,?) ON CONFLICT(org_id) DO UPDATE SET "
                "business=excluded.business,reference=excluded.reference,purpose=excluded.purpose,"
                "status='pending',revision=revision+1,note='',updated=excluded.updated WHERE companies.status='rejected'",
                (org["id"], body.business, body.reference.upper(), body.purpose, int(clock()))).rowcount
            if not changed:
                raise ApiError(409, "CONFLICT", "Only rejected applications may be resubmitted.")
        return {"status": "pending"}

    @router.get("/api/admin/companies")
    def companies(operator=Depends(admin)):
        with connection(path) as db:
            rows = db.execute(PUBLIC + "ORDER BY (c.status='pending') DESC, c.updated DESC, c.rowid DESC")
            return {"companies": [dict(row) for row in rows]}

    @router.post("/api/admin/companies/{org_id}/review")
    def review(org_id: str, body: Review, operator=Depends(admin)):
        if body.decision != "verified" and not body.note:
            raise ApiError(422, "REASON_REQUIRED", "Give the company a reason.")
        before = "verified" if body.decision == "suspended" else "pending"
        with connection(path, True) as db:
            try:
                changed = db.execute(
                    "UPDATE companies SET status=?,note=?,updated=?,revision=revision+1,key_hash=NULL,key_hint=NULL "
                    "WHERE org_id=? AND revision=? AND status=?",
                    (body.decision, body.note, int(clock()), org_id, body.revision, before)).rowcount
            except sqlite3.IntegrityError:
                raise ApiError(409, "DUPLICATE", "A verified company already uses this reference.") from None
            if not changed:
                raise ApiError(409, "CONFLICT", "This application changed. Refresh and review it again.")
            db.execute("INSERT INTO reviews(org_id,operator_id,revision,decision,note,reviewed) VALUES (?,?,?,?,?,?)",
                       (org_id, operator["id"], body.revision, body.decision, body.note, int(clock())))
        return {"status": body.decision}

    @router.post("/api/org/integration-key")
    def issue(org=Depends(company)):
        key = "epm_" + secrets.token_urlsafe(32)
        with connection(path, True) as db:
            changed = db.execute("UPDATE companies SET key_hash=?,key_hint=? WHERE org_id=? AND status='verified'",
                                 (digest(key), key[-6:], org["id"])).rowcount
            if not changed:
                raise ApiError(403, "REVIEW_REQUIRED", "Only verified companies can issue keys.")
        return {"key": key}

    @router.delete("/api/org/integration-key")
    def revoke(org=Depends(company)):
        with connection(path, True) as db:
            db.execute("UPDATE companies SET key_hash=NULL,key_hint=NULL WHERE org_id=?", (org["id"],))
        return {"ok": True}

    return router
