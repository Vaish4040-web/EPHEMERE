"""Requests: a company asks for ONE field for a stated purpose; the person decides; the company gets only that field.
This is the policy engine. Every rule is checked here, and the proxy enforces expiry and revocation again on its own.

M4: every decision is written to the audit log (and a decision that cannot be recorded is not carried out),
a person can revoke a permission, and permissions that run out are logged once and cleaned up."""
import base64
import binascii
import sqlite3
from contextlib import closing, contextmanager
import uuid
from datetime import datetime, timezone
from pathlib import Path

from fastapi.concurrency import run_in_threadpool
from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel, ConfigDict, Field, field_validator

from api.common.errors import ApiError
from api.common.policy import FIELDS, MAX_DURATION_SEC, MIN_DURATION_SEC, PURPOSES, purpose_allows
from api.gateway import age
from api.gateway.companies import require_verified
from api.gateway.checkout import SHOP_ID, SHOP_NAME, TERMS, checkout_router
from api.gateway.audit_service import Audit
from api.gateway.auth import ACCOUNTS, ACCOUNTS_BY_ID, AuthKit
from api.gateway.internal import InternalClient
from api.gateway.ipfs import IpfsClient

UUID4 = r"^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$"
iso = lambda t: datetime.fromtimestamp(t, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class RequestIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    needsAgeProof: bool = Field(default=False, strict=True)
    subject: str = Field(min_length=1, max_length=40)
    field: str
    purpose: str
    durationSec: int = Field(ge=MIN_DURATION_SEC, le=MAX_DURATION_SEC)

    @field_validator("field")
    @classmethod
    def _field(cls, v):
        if v not in FIELDS:
            raise ValueError("unknown field")
        return v

    @field_validator("purpose")
    @classmethod
    def _purpose(cls, v):
        if v not in PURPOSES:
            raise ValueError("unknown purpose")
        return v


class ApproveIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    ageProof: age.Bundle | None = None
    assetId: str = Field(pattern=UUID4)
    kfrags: list[str] = Field(min_length=1, max_length=16)

    @field_validator("kfrags")
    @classmethod
    def _kfrags(cls, v):
        for item in v:
            try:
                raw = base64.b64decode(item, validate=True)
            except (binascii.Error, ValueError):
                raise ValueError("not valid base64")
            if not 1 <= len(raw) <= 2048:
                raise ValueError("a kfrag must be 1 to 2048 bytes")
        return v


def make_requests_router(db_path: Path, ipfs: IpfsClient, internal: InternalClient, auth: AuthKit, clock, audit: Audit, shop_key=None, company_mode=False):
    """Returns the router and `housekeeping`, a function that logs permissions whose time is up and finishes any
    revocation the proxy has not confirmed yet. Pages refresh often, so this happens by itself."""
    router = APIRouter()

    @contextmanager
    def connect():
        # Finish the transaction first, then release the SQLite file handle.
        with closing(sqlite3.connect(db_path)) as conn, conn:
            conn.row_factory = sqlite3.Row
            yield conn

    def check_company(org_id):
        if org_id != SHOP_ID and org_id not in ACCOUNTS_BY_ID:
            require_verified(db_path, org_id)

    def label(row, kind):
        if row[kind + "_id"] == SHOP_ID:
            return SHOP_NAME
        demo = ACCOUNTS_BY_ID.get(row[kind + "_id"])
        return demo["name"] if demo else row[kind + "_label"]

    BASE = ("SELECT r.*, person.code AS subject_label, company.name AS org_label, c.status AS review_status, c.business, g.id AS grant_id, g.status AS grant_status, g.expires_epoch AS expires_epoch "
            "FROM requests r LEFT JOIN grants g ON g.request_id = r.id "
            "LEFT JOIN accounts person ON person.id = r.subject_id "
            "LEFT JOIN accounts company ON company.id = r.org_id LEFT JOIN companies c ON c.org_id=r.org_id ")

    def status_of(row) -> str:
        """pending / approved / denied, plus 'revoked' and 'expired' which come from the grant and the clock."""
        if row["status"] != "approved":
            return row["status"]
        if row["grant_status"] == "revoked":
            return "revoked"
        if row["expires_epoch"] is not None and clock() >= row["expires_epoch"]:
            return "expired"
        return "approved"

    def show(row, *, for_org: bool) -> dict:
        out = {"requestId": row["id"], "field": row["field"], "purpose": row["purpose"],
               "durationSec": row["duration_sec"], "status": status_of(row), "createdAt": row["created_at"],
               "expiresAt": row["expires_epoch"], "grantId": row["grant_id"], "assetId": row["asset_id"]}
        if row["needs_age_proof"]:
            out["needsAgeProof"] = True
            if not for_org and row["status"] == "pending":
                out["challenge"] = age.challenge(row)
        if for_org:
            if row["via_shop"]:
                out["viaShop"] = True
                out["subject"] = "Fieldnote checkout"
            else:
                out["subject"] = label(row, "subject")
            out.pop("assetId")                         # a company never learns which file was used
            out.pop("grantId")
        else:
            out["org"] = label(row, "org")
            if row["org_id"] != SHOP_ID and row["org_id"] not in ACCOUNTS_BY_ID:
                out["verified"] = row["review_status"] == "verified"
                if out["verified"]:
                    out["business"] = row["business"]
        return out

    def find(conn, request_id: str, column: str, who: str):
        row = conn.execute(BASE + f"WHERE r.id = ? AND r.{column} = ?", (request_id, who)).fetchone()
        if row is None:                                # same answer whether it does not exist or belongs to someone else
            raise ApiError(404, "NOT_FOUND", "Request not found.")
        return row

    def record(event_type, *, row, decision, reason, grant_id=None, asset_id=None):
        return audit.record(type=event_type, org_id=row["org_id"], decision=decision, reason=reason,
                            subject_id=row["subject_id"], request_id=row["id"], grant_id=grant_id, asset_id=asset_id)

    # --------------------------------------------------------------- housekeeping
    async def sweep_expired():
        """A permission whose time is up is logged ONCE, and the proxy is told to forget its pieces."""
        with connect() as conn:
            rows = conn.execute(
                "SELECT g.id AS grant_id, g.asset_id, r.* FROM grants g JOIN requests r ON r.id = g.request_id "
                "WHERE g.status = 'active' AND g.expired_logged = 0 AND g.expires_epoch <= ?", (clock(),)).fetchall()
        for row in rows:
            with connect() as conn:
                claimed = conn.execute("UPDATE grants SET expired_logged = 1 WHERE id = ? AND expired_logged = 0", (row["grant_id"],)).rowcount
            if not claimed:
                continue
            try:
                record("EXPIRED", row=row, decision="n/a", reason="TIME_UP", grant_id=row["grant_id"], asset_id=row["asset_id"])
            except ApiError:
                with connect() as conn:                # could not write the record: try again next time
                    conn.execute("UPDATE grants SET expired_logged = 0 WHERE id = ?", (row["grant_id"],))
                raise
            try:
                await internal.proxy_revoke(row["grant_id"])
            except ApiError:
                pass                                   # the proxy refuses after expiry on its own anyway

    async def finish_proxy_revocations():
        with connect() as conn:
            pending = conn.execute("SELECT id FROM grants WHERE status = 'revoked' AND proxy_revoked = 0").fetchall()
        for grant in pending:
            try:
                await internal.proxy_revoke(grant["id"])
            except ApiError:
                return                                 # the proxy is still unreachable: the gateway keeps refusing meanwhile
            with connect() as conn:
                conn.execute("UPDATE grants SET proxy_revoked = 1 WHERE id = ?", (grant["id"],))

    async def housekeeping():
        await finish_proxy_revocations()
        await sweep_expired()

    # --------------------------------------------------------------- public rules
    @router.get("/api/policy")
    def policy():
        return {"purposes": [{"code": c, "label": p["label"], "fields": p["fields"]} for c, p in PURPOSES.items()],
                "minDurationSec": MIN_DURATION_SEC, "maxDurationSec": MAX_DURATION_SEC}

    @router.get("/api/access-key")
    async def access_key(user: dict = Depends(auth.require_user)):
        return {"publicKey": await internal.access_public_key()}

    # --------------------------------------------------------------- the company
    @router.post("/api/org/requests", status_code=201)
    def ask(body: RequestIn, org: dict = Depends(auth.require_org)):
        check_company(org["id"])
        if org["id"] in ACCOUNTS_BY_ID:
            person = ACCOUNTS.get(body.subject)
        else:
            with connect() as conn:
                person = conn.execute("SELECT id, role FROM accounts WHERE code = ?",
                                      (body.subject,)).fetchone()
        if person is None or person["role"] != "user":
            raise ApiError(404, "NOT_FOUND", "No such person.")
        return create_request(body, org, person)

    def create_request(body, org, person, via_shop=False):
        if not purpose_allows(body.purpose, body.field):
            raise ApiError(422, "PURPOSE_NOT_ALLOWED", "That purpose does not allow asking for that field.")
        if body.needsAgeProof and body.purpose != "DELIVERY":
            raise ApiError(422, "PURPOSE_NOT_ALLOWED", "Only delivery supports the demo age check.")
        request_id = str(uuid.uuid4())
        nonce, cutoff = age.issue(clock()) if body.needsAgeProof else (None, None)
        with connect() as conn:
            conn.execute("INSERT INTO requests (id, org_id, subject_id, field, purpose, duration_sec, status, created_at,"
                         " needs_age_proof, nonce, cutoff_day, via_shop) VALUES (?,?,?,?,?,?, 'pending', ?,?,?,?,?)",
                         (request_id, org["id"], person["id"], body.field, body.purpose, body.durationSec,
                          iso(clock()), body.needsAgeProof, nonce, cutoff, via_shop))
        audit.record(type="REQUEST_CREATED", org_id=org["id"], decision="n/a", reason="REQUEST_SENT",
                     subject_id=person["id"], request_id=request_id)
        return {"requestId": request_id, "status": "pending"}

    @router.get("/api/org/requests")
    async def org_requests(org: dict = Depends(auth.require_org)):
        check_company(org["id"])
        await housekeeping()
        with connect() as conn:
            rows = conn.execute(BASE + "WHERE r.org_id = ? ORDER BY r.created_at DESC, r.rowid DESC", (org["id"],)).fetchall()
        return {"requests": [show(r, for_org=True) for r in rows]}

    @router.post("/api/org/requests/{request_id}/access")
    async def access(request_id: str, org: dict = Depends(auth.require_org)):
        check_company(org["id"])
        await housekeeping()
        with connect() as conn:
            row = find(conn, request_id, "org_id", org["id"])
            if bool(row["via_shop"]) != bool(org.get("checkout")):
                raise ApiError(403, "CHECKOUT_ONLY", "Only the checkout can collect this request.")
            asset = conn.execute("SELECT * FROM assets WHERE id = ?", (row["asset_id"],)).fetchone() if row["asset_id"] else None
        grant_id, asset_id = row["grant_id"], row["asset_id"]

        def refuse(code: str, status: int, message: str):
            record("ACCESS_DENIED", row=row, decision="deny", reason=code, grant_id=grant_id, asset_id=asset_id)
            raise ApiError(status, code, message)

        if row["status"] != "approved" or asset is None:
            refuse("REQUEST_NOT_APPROVED", 403, "The person has not approved this request.")
        if row["grant_status"] == "revoked":
            refuse("GRANT_REVOKED", 403, "The person has withdrawn this permission.")
        if clock() >= row["expires_epoch"]:
            refuse("GRANT_EXPIRED", 403, "This permission has ended.")
        try:
            cfrags = await internal.proxy_reencrypt(grant_id, asset["capsule"])      # the proxy checks revoke and expiry again
            ciphertext = await ipfs.cat(asset["cid"])
            result = await internal.access_open({
                "assetId": asset["id"], "field": row["field"], "capsule": asset["capsule"], "wrappedDek": asset["wrapped_dek"],
                "iv": asset["iv"], "ownerPk": asset["owner_pk"], "verifyingPk": asset["verifying_pk"],
                "ciphertext": base64.b64encode(ciphertext).decode(), "cfrags": cfrags})
        except ApiError as e:
            record("ACCESS_DENIED", row=row, decision="deny", reason=e.code, grant_id=grant_id, asset_id=asset_id)
            raise
        check_company(org["id"])
        # The record is written BEFORE the value leaves the gateway: no record, no data.
        record("ACCESS_ALLOWED", row=row, decision="allow", reason="OK", grant_id=grant_id, asset_id=asset_id)
        return {"requestId": request_id, "field": result["field"], "value": result["value"]}

    # --------------------------------------------------------------- the person
    @router.get("/api/user/requests")
    async def user_requests(user: dict = Depends(auth.require_user)):
        await housekeeping()
        with connect() as conn:
            rows = conn.execute(BASE + "WHERE r.subject_id = ? ORDER BY r.created_at DESC, r.rowid DESC", (user["id"],)).fetchall()
        return {"requests": [show(r, for_org=False) for r in rows]}

    @router.post("/api/user/requests/{request_id}/approve")
    async def approve(request_id: str, body: ApproveIn, user: dict = Depends(auth.require_user)):
        with connect() as conn:
            row = find(conn, request_id, "subject_id", user["id"])
            if row["status"] != "pending":
                raise ApiError(409, "CONFLICT", "This request has already been decided.")
        check_company(row["org_id"])
        if row["needs_age_proof"]:
            try:
                await run_in_threadpool(age.verify, row, body.ageProof)
            except ApiError as exc:
                record("ZK_FAILED", row=row, decision="deny", reason=exc.code)
                raise
            record("ZK_VERIFIED", row=row, decision="allow", reason="AGE_VERIFIED")
        elif body.ageProof is not None:
            raise ApiError(422, "BAD_REQUEST", "This request does not require an age proof.")
        with connect() as conn:
            asset = conn.execute("SELECT * FROM assets WHERE id = ? AND owner_id = ?", (body.assetId, user["id"])).fetchone()
            if asset is None:
                raise ApiError(404, "NOT_FOUND", "File not found.")
        grant_id = str(uuid.uuid4())
        expires = int(clock()) + row["duration_sec"]
        delegate_pk = await internal.access_public_key()
        await internal.proxy_store(grant_id, body.kfrags, expires, asset["owner_pk"], asset["verifying_pk"], delegate_pk)
        try:
            with connect() as conn:
                changed = conn.execute("UPDATE requests SET status = 'approved', nonce = NULL, asset_id = ?, decided_at = ? WHERE id = ? AND status = 'pending'",
                                       (asset["id"], iso(clock()), request_id)).rowcount
                if changed != 1:
                    raise sqlite3.IntegrityError("already decided")
                conn.execute("INSERT INTO grants (id, request_id, asset_id, status, expires_epoch, created_at) VALUES (?,?,?, 'active', ?, ?)",
                             (grant_id, request_id, asset["id"], expires, iso(clock())))
        except sqlite3.Error:
            try:
                await internal.proxy_revoke(grant_id)      # do not leave a live permission nobody can see
            except ApiError:
                pass
            raise ApiError(409, "CONFLICT", "This request has already been decided.")
        record("GRANT_APPROVED", row=row, decision="allow", reason="APPROVED_BY_USER", grant_id=grant_id, asset_id=asset["id"])
        return {"requestId": request_id, "status": "approved", "grantId": grant_id, "expiresAt": expires}

    @router.post("/api/user/requests/{request_id}/deny")
    def deny(request_id: str, user: dict = Depends(auth.require_user)):
        with connect() as conn:
            row = find(conn, request_id, "subject_id", user["id"])
            changed = conn.execute("UPDATE requests SET status = 'denied', decided_at = ? WHERE id = ? AND status = 'pending'",
                                   (iso(clock()), request_id)).rowcount
        if changed != 1:
            raise ApiError(409, "CONFLICT", "This request has already been decided.")
        record("ACCESS_DENIED", row=row, decision="deny", reason="USER_DENIED")
        return {"requestId": request_id, "status": "denied"}

    @router.post("/api/user/grants/{grant_id}/revoke")
    async def revoke(grant_id: str, user: dict = Depends(auth.require_user)):
        """Withdraw a permission. The gateway refuses from this moment on (it fails CLOSED even if the proxy is down),
        and the proxy deletes the permission pieces and never accepts them again."""
        with connect() as conn:
            row = conn.execute(
                "SELECT g.id AS grant_id, g.asset_id, g.status AS grant_status, g.proxy_revoked, r.* FROM grants g "
                "JOIN requests r ON r.id = g.request_id WHERE g.id = ? AND r.subject_id = ?", (grant_id, user["id"])).fetchone()
            if row is None:
                raise ApiError(404, "NOT_FOUND", "Permission not found.")
            first_time = conn.execute("UPDATE grants SET status = 'revoked', revoked_at = ?, proxy_revoked = 0 WHERE id = ? AND status = 'active'",
                                      (iso(clock()), grant_id)).rowcount == 1
        if first_time:
            record("REVOKED", row=row, decision="n/a", reason="USER_REVOKED", grant_id=grant_id, asset_id=row["asset_id"])
        try:
            await internal.proxy_revoke(grant_id)
            with connect() as conn:
                conn.execute("UPDATE grants SET proxy_revoked = 1 WHERE id = ?", (grant_id,))
            confirmed = True
        except ApiError:
            confirmed = False                          # finished later by housekeeping, as soon as the proxy is back
        return {"grantId": grant_id, "status": "revoked", "proxyConfirmed": confirmed}

    @router.get("/api/user/audit")
    async def user_audit(user: dict = Depends(auth.require_user)):
        """The person's own history, each event with a proof that it is in the log."""
        await housekeeping()
        with connect() as conn:
            rows = conn.execute(
                "SELECT i.seq, i.request_id, r.field, r.purpose, r.org_id, company.name AS org_label FROM audit_index i "
                "JOIN requests r ON r.id = i.request_id LEFT JOIN accounts company ON company.id = r.org_id WHERE i.subject_id = ? ORDER BY i.seq", (user["id"],)).fetchall()
        checkpoint, events = audit.events_with_proofs([r["seq"] for r in rows])
        shown = []
        for r, e in zip(rows, events):
            shown.append({"seq": e["seq"], "ts": e["ts"], "type": e["type"], "decision": e["decision"], "reason": e["reason"],
                          "orgId": e["orgId"], "assetId": e["assetId"], "prevHash": e["prevHash"],
                          "orgName": label(r, "org"), "field": r["field"], "purpose": r["purpose"],
                          "requestId": r["request_id"], "grantId": e["grantId"], "leafHash": e["leafHash"], "proof": e["proof"]})
        return {"checkpoint": checkpoint, "events": shown}

    # --------------------------------------------------------------- the public face of the log
    @router.get("/api/audit/checkpoint")
    def checkpoint():
        return audit.signed_checkpoint()

    @router.get("/api/audit/public-key")
    def audit_public_key():
        return {"publicKey": audit.public_key_b64}

    @router.get("/api/audit/consistency")
    def consistency(oldSize: int = Query(ge=0)):
        return audit.consistency_proof(oldSize)

    if shop_key or company_mode:
        def checkout_request(user, restricted, org_id):
            check_company(org_id)
            terms = RequestIn(subject="checkout", field=TERMS["field"], purpose=TERMS["purpose"],
                              durationSec=TERMS["durationSec"], needsAgeProof=restricted)
            return create_request(terms, {"id": org_id}, user, via_shop=True)["requestId"]

        def checkout_details(request_id, user):
            with connect() as conn:
                return show(find(conn, request_id, "subject_id", user["id"]), for_org=False)

        router.include_router(checkout_router(None if company_mode else shop_key, db_path, clock, auth.require_user,
                                              checkout_request, checkout_details, access))

    return router, housekeeping
