"""Registered accounts for the single-process gateway. Sessions expire on restart."""
import secrets
import sqlite3
import uuid
from collections import deque
from contextlib import closing
from threading import Lock
from typing import Literal

from cryptography.exceptions import InvalidKey
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
from fastapi import APIRouter, Depends, Request, Response
from pydantic import BaseModel, ConfigDict, Field, SecretStr, field_validator

from api.common.errors import ApiError

COOKIE = "ephemere_session"
LIFETIME = 8 * 3600


class Credentials(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(pattern=r"^[a-z][a-z0-9_]{2,29}$")
    password: SecretStr = Field(min_length=15, max_length=128)

    @field_validator("name", mode="before")
    @classmethod
    def normalize(cls, value):
        return value.strip().lower() if isinstance(value, str) else value


class Registration(Credentials):
    role: Literal["user", "org"]


def password_hash(raw):
    return Argon2id(salt=secrets.token_bytes(16), length=32, iterations=2,
                    lanes=1, memory_cost=19456).derive_phc_encoded(raw)


def browser(request: Request, response: Response):
    # All browser calls use a non-simple header. Do not enable cross-origin credentials.
    response.headers["Cache-Control"] = "no-store"
    if request.headers.get("X-Ephemere") != "1":
        raise ApiError(403, "FORBIDDEN", "Use the EPHEMERE app.")


class Accounts:
    def __init__(self, db_path, clock):
        self.db = db_path
        self.clock = clock
        self.sessions = {}
        self.attempts = {}
        self.lock = Lock()
        self.dummy = password_hash(secrets.token_bytes(32))

    def throttle(self, request):
        now = self.clock()
        key = request.client.host if request.client else "local"
        with self.lock:
            for host, times in list(self.attempts.items()):
                if times[-1] <= now - 60:
                    del self.attempts[host]
            times = self.attempts.setdefault(key, deque())
            while times and times[0] <= now - 60:
                times.popleft()
            if len(times) >= 20:
                raise ApiError(429, "RATE_LIMIT", "Too many attempts. Try again in a minute.")
            times.append(now)

    def issue(self, request, response, account):
        token = secrets.token_urlsafe(32)
        now = self.clock()
        with self.lock:
            self.sessions.pop(request.cookies.get(COOKIE), None)
            for key, (_, end) in list(self.sessions.items()):
                if end <= now:
                    del self.sessions[key]
            self.sessions[token] = (account, now + LIFETIME)
        response.set_cookie(COOKIE, token, httponly=True, samesite="strict", path="/api",
                            max_age=LIFETIME, secure=request.url.scheme == "https")
        return {"account": account}

    def current(self, request, *, check_identity=True):
        token = request.cookies.get(COOKIE)
        with self.lock:
            account, end = self.sessions.get(token, (None, 0))
            if end <= self.clock():
                self.sessions.pop(token, None)
                account = None
        if not account:
            raise ApiError(401, "UNAUTHENTICATED", "Please sign in again.")
        # A tab left open under another identity must not read or change the new account.
        if check_identity and request.headers.get("X-Account-Id") != account["id"]:
            raise ApiError(401, "ACCOUNT_CHANGED", "Your account changed. Reload the page.")
        return account

    def routes(self, reserved):
        router = APIRouter(prefix="/api/auth", dependencies=[Depends(browser)])

        @router.post("/register", status_code=201)
        def register(body: Registration, request: Request, response: Response):
            self.throttle(request)
            unavailable = ApiError(409, "UNAVAILABLE", "Choose another username.")
            if body.name in reserved:
                raise unavailable
            raw = body.password.get_secret_value()
            if not raw.strip():
                raise ApiError(422, "BAD_REQUEST", "Choose a passphrase with more than spaces.")
            account = dict(id=str(uuid.uuid4()), name=body.name, role=body.role,
                           code=secrets.token_urlsafe(16) if body.role == "user" else None)
            encoded = password_hash(raw.encode())
            try:
                with closing(sqlite3.connect(self.db)) as conn, conn:
                    conn.execute("BEGIN IMMEDIATE")
                    if conn.execute("SELECT 1 FROM administrators WHERE name=?", (body.name,)).fetchone():
                        raise unavailable
                    conn.execute("INSERT INTO accounts(id,name,role,code,password_hash) "
                                 "VALUES(:id,:name,:role,:code,:hash)", {**account, "hash": encoded})
            except sqlite3.IntegrityError:
                raise unavailable from None
            return self.issue(request, response, account)

        @router.post("/login")
        def login(body: Credentials, request: Request, response: Response):
            self.throttle(request)
            with closing(sqlite3.connect(self.db)) as conn:
                conn.row_factory = sqlite3.Row
                row = conn.execute("SELECT id,name,role,code,password_hash FROM accounts WHERE name=? "
                                   "UNION ALL SELECT id,name,'admin',NULL,password_hash FROM administrators WHERE name=?",
                                   (body.name, body.name)).fetchone()
            try:
                Argon2id.verify_phc_encoded(body.password.get_secret_value().encode(),
                                            row["password_hash"] if row else self.dummy)
            except InvalidKey:
                raise ApiError(401, "INVALID_LOGIN", "Incorrect username or password.") from None
            if not row:
                raise ApiError(401, "INVALID_LOGIN", "Incorrect username or password.")
            return self.issue(request, response, {k: row[k] for k in ("id", "name", "role", "code")})

        @router.get("/me")
        def me(request: Request):
            return {"account": self.current(request, check_identity=False)}

        @router.post("/logout")
        def logout(request: Request, response: Response):
            self.current(request)
            with self.lock:
                self.sessions.pop(request.cookies.get(COOKIE), None)
            response.delete_cookie(COOKIE, path="/api")
            return {"ok": True}

        return router
