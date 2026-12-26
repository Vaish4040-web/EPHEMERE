"""Fieldnote checkout. No EPHEMERE database or vault access."""
import os
from pathlib import Path

import httpx
from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from pydantic import BaseModel, Field

app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
ORIGIN = "http://127.0.0.1:3100"
WEB = "http://localhost:" + str(int(os.getenv("WEB_PORT", "3000")))
GATEWAY = "http://127.0.0.1:" + str(int(os.getenv("GATEWAY_PORT", "8000")))
COOKIE = "fieldnote_order"


@app.middleware("http")
async def privacy(request, call_next):
    response = await call_next(request)
    response.headers.update({"Cache-Control": "no-store", "Referrer-Policy": "same-origin",
                             "X-Frame-Options": "DENY"})
    return response


def local(request: Request):
    if request.headers.get("origin") != ORIGIN:
        raise HTTPException(403, "Open the shop at " + ORIGIN)


async def gateway(action, payload):
    key = os.environ.get("EPHEMERE_SHOP_KEY")
    if not key:
        raise HTTPException(503, "Start the launcher with --shop.")
    try:
        async with httpx.AsyncClient(timeout=15, trust_env=False) as http:
            response = await http.post(GATEWAY + "/integration/checkout/" + action,
                                       json=payload, headers={"X-Shop-Key": key})
    except httpx.HTTPError:
        raise HTTPException(503, "EPHEMERE is offline. Please try again.") from None
    if not response.is_success:
        raise HTTPException(response.status_code, "Permission unavailable. Start a new checkout.")
    return response.json()


@app.get("/")
@app.get("/return")
def page():
    return HTMLResponse(Path(__file__).with_name("index.html").read_text(encoding="utf8"))


@app.post("/begin", dependencies=[Depends(local)])
async def begin():
    return await redirect_checkout(False)


@app.post("/begin/adult-delivery", dependencies=[Depends(local)])
async def adult_delivery():
    return await redirect_checkout(True)


async def redirect_checkout(restricted):
    order = await gateway("start", {"needsAgeProof": restricted})
    response = RedirectResponse(WEB + "/consent#" + order["ticket"], status_code=303)
    response.set_cookie(COOKIE, order["binding"], httponly=True, samesite="lax", max_age=600, path="/complete")
    return response


class Return(BaseModel):
    ticket: str = Field(pattern=r"^[A-Za-z0-9_-]{43}$")
    receipt: str = Field(pattern=r"^[A-Za-z0-9_-]{43}$")


@app.post("/complete", dependencies=[Depends(local)])
async def complete(body: Return, request: Request):
    binding = request.cookies.get(COOKIE)
    if not binding:
        raise HTTPException(410, "Checkout expired. Start again in this window.")
    return await gateway("exchange", {**body.model_dump(), "binding": binding})
