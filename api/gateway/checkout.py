"""Single-process, opt-in integration for the local Fieldnote sample shop."""
import secrets
from dataclasses import dataclass
from threading import Lock

from fastapi import APIRouter, Depends, Header
from pydantic import BaseModel, ConfigDict, Field

from api.common.errors import ApiError

SHOP_ID = "931365eb-4e4b-4265-9e4a-51ef868f8267"
SHOP_NAME = "Fieldnote (sample shop)"
TERMS = {"org": SHOP_NAME, "field": "address", "purpose": "DELIVERY", "durationSec": 600}


@dataclass
class Checkout:
    expires: float
    binding: str
    owner: str = ""
    request_id: str = ""
    receipt: str = ""


class Ticket(BaseModel):
    model_config = ConfigDict(extra="forbid")
    ticket: str = Field(pattern=r"^[A-Za-z0-9_-]{43}$")


class Exchange(Ticket):
    binding: str = Field(pattern=r"^[A-Za-z0-9_-]{43}$")
    receipt: str = Field(pattern=r"^[A-Za-z0-9_-]{43}$")


def checkout_router(key, clock, require_user, create_request, status, access):
    router = APIRouter()
    orders = {}
    lock = Lock()

    def shop(x_shop_key: str = Header(default="")):
        if not secrets.compare_digest(x_shop_key.encode(), key.encode()):
            raise ApiError(403, "FORBIDDEN", "Unknown shop.")

    def lookup(ticket):
        order = orders.get(ticket)
        if not order or order.expires <= clock():
            raise ApiError(410, "ENDED", "Checkout ended. Start again from the shop.")
        return order

    def owned(body, user):
        order = lookup(body.ticket)
        if not user.get("code") or (order.owner and order.owner != user["id"]):
            raise ApiError(403, "FORBIDDEN", "Use the personal account for this checkout.")
        return order

    # Only the two shop server routes use the integration credential.
    @router.post("/integration/checkout/start", dependencies=[Depends(shop)])
    def start():
        with lock:
            now = clock()
            for ticket in list(orders):
                if orders[ticket].expires <= now:
                    del orders[ticket]
            if len(orders) >= 500:
                raise ApiError(429, "BUSY", "Please retry later.")
            ticket = secrets.token_urlsafe(32)
            order = Checkout(now + 600, secrets.token_urlsafe(32))
            orders[ticket] = order
            return {"ticket": ticket, "binding": order.binding}

    @router.post("/api/checkout/preview")
    def preview(body: Ticket, user=Depends(require_user)):
        with lock:
            order = owned(body, user)
            return {**TERMS, "expires": order.expires}

    @router.post("/api/checkout/request")
    def request(body: Ticket, user=Depends(require_user)):
        with lock:
            order = owned(body, user)
            if not order.request_id:
                order.request_id = create_request(user)
                order.owner = user["id"]
            return {**TERMS, "requestId": order.request_id, "status": status(order.request_id, user)}

    @router.post("/api/checkout/finish")
    def finish(body: Ticket, user=Depends(require_user)):
        with lock:
            order = owned(body, user)
            if not order.request_id or status(order.request_id, user) not in ("approved", "denied"):
                raise ApiError(409, "NO_DECISION", "Approve or decline this request first.")
            order.receipt = secrets.token_urlsafe(32)
            order.expires = min(order.expires, clock() + 60)
            return {"receipt": order.receipt}

    @router.post("/integration/checkout/exchange", dependencies=[Depends(shop)])
    async def exchange(body: Exchange):
        with lock:
            order = lookup(body.ticket)
            if not (secrets.compare_digest(order.binding, body.binding)
                    and secrets.compare_digest(order.receipt, body.receipt)):
                raise ApiError(403, "FORBIDDEN", "Checkout does not match.")
            del orders[body.ticket]  # Consume once, before awaiting the proxy.
        if status(order.request_id, {"id": order.owner}) == "denied":
            return {"status": "denied"}
        result = await access(order.request_id, {"id": SHOP_ID})
        return {"status": "approved", "address": result["value"]}

    return router
