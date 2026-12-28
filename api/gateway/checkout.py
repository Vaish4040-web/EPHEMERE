"""Single-process, opt-in integration for the local Fieldnote sample shop."""
import secrets
from dataclasses import dataclass
from threading import Lock

from fastapi import APIRouter, Depends, Header
from pydantic import BaseModel, ConfigDict, Field

from api.common.errors import ApiError
from api.gateway.companies import digest, integration

SHOP_ID = "931365eb-4e4b-4265-9e4a-51ef868f8267"
SHOP_NAME = "Fieldnote (sample shop)"
TERMS = {"org": SHOP_NAME, "field": "address", "purpose": "DELIVERY", "durationSec": 600}


@dataclass
class Checkout:
    expires: float
    binding: str
    key_id: str
    restricted: bool = False
    owner: str = ""
    request_id: str = ""
    receipt: str = ""


class Start(BaseModel):
    model_config = ConfigDict(extra="forbid")
    needsAgeProof: bool = Field(default=False, strict=True)


class Ticket(BaseModel):
    model_config = ConfigDict(extra="forbid")
    ticket: str = Field(pattern=r"^[A-Za-z0-9_-]{43}$")


class Exchange(Ticket):
    binding: str = Field(pattern=r"^[A-Za-z0-9_-]{43}$")
    receipt: str = Field(pattern=r"^[A-Za-z0-9_-]{43}$")


def checkout_router(key, db_path, clock, require_user, create_request, details, access):
    router = APIRouter()
    orders = {}
    lock = Lock()

    def merchant(fingerprint):
        if key is None:
            return integration(db_path, fingerprint)
        if not secrets.compare_digest(fingerprint, digest(key)):
            raise ApiError(403, "FORBIDDEN", "Unknown shop.")
        return {"id": SHOP_ID, "org": SHOP_NAME, "verified": False}

    def shop(x_shop_key: str = Header(default="")):
        fingerprint = digest(x_shop_key)
        merchant(fingerprint)
        return fingerprint

    def lookup(ticket):
        order = orders.get(ticket)
        if not order or order.expires <= clock():
            raise ApiError(410, "ENDED", "Checkout ended. Start again from the shop.")
        return order

    def owned(body, user):
        order = lookup(body.ticket)
        if not user.get("code") or (order.owner and order.owner != user["id"]):
            raise ApiError(403, "FORBIDDEN", "Use the personal account for this checkout.")
        merchant(order.key_id)
        return order

    # Only the two shop server routes use the integration credential.
    @router.post("/integration/checkout/start")
    def start(body: Start | None = None, key_id=Depends(shop)):
        with lock:
            now = clock()
            for ticket in list(orders):
                if orders[ticket].expires <= now:
                    del orders[ticket]
            if len(orders) >= 500:
                raise ApiError(429, "BUSY", "Please retry later.")
            ticket = secrets.token_urlsafe(32)
            order = Checkout(now + 600, secrets.token_urlsafe(32), key_id, bool(body and body.needsAgeProof))
            orders[ticket] = order
            return {"ticket": ticket, "binding": order.binding}

    @router.post("/api/checkout/preview")
    def preview(body: Ticket, user=Depends(require_user)):
        with lock:
            order = owned(body, user)
            org = merchant(order.key_id)
            return {**TERMS, "org": org["org"], "verified": org["verified"], "expires": order.expires, "needsAgeProof": order.restricted}

    @router.post("/api/checkout/request")
    def request(body: Ticket, user=Depends(require_user)):
        with lock:
            order = owned(body, user)
            org = merchant(order.key_id)
            if not order.request_id:
                order.request_id = create_request(user, order.restricted, org["id"])
                order.owner = user["id"]
            info = details(order.request_id, user)
            result = {**TERMS, "org": org["org"], "requestId": order.request_id, "status": info["status"],
                      "needsAgeProof": order.restricted}
            if order.restricted and info["status"] == "pending":
                result["challenge"] = info["challenge"]
            return result

    @router.post("/api/checkout/finish")
    def finish(body: Ticket, user=Depends(require_user)):
        with lock:
            order = owned(body, user)
            if not order.request_id or details(order.request_id, user)["status"] not in ("approved", "denied"):
                raise ApiError(409, "NO_DECISION", "Approve or decline this request first.")
            order.receipt = secrets.token_urlsafe(32)
            order.expires = min(order.expires, clock() + 60)
            return {"receipt": order.receipt}

    @router.post("/integration/checkout/exchange")
    async def exchange(body: Exchange, key_id=Depends(shop)):
        with lock:
            order = lookup(body.ticket)
            if not (secrets.compare_digest(order.key_id, key_id)
                    and secrets.compare_digest(order.binding, body.binding)
                    and secrets.compare_digest(order.receipt, body.receipt)):
                raise ApiError(403, "FORBIDDEN", "Checkout does not match.")
            del orders[body.ticket]  # Consume once, before awaiting the proxy.
        info = details(order.request_id, {"id": order.owner})
        if info["status"] == "denied":
            return {"status": "denied"}
        if order.restricted != info.get("needsAgeProof", False):
            raise ApiError(403, "POLICY_MISMATCH", "Checkout terms changed.")
        org = merchant(order.key_id)
        result = await access(order.request_id, {"id": org["id"], "checkout": True})
        merchant(order.key_id)
        response = {"status": "approved", "address": result["value"]}
        if order.restricted:
            response["ageProofVerified"] = True
        return response

    return router
