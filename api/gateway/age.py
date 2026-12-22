"""M5. Only public proof inputs go to the verifier. Never accept client keys."""
import json
import secrets
import subprocess
from datetime import date, datetime, timezone
from typing import Annotated

from pydantic import BaseModel, ConfigDict, Field

from api.common.config import REPO_ROOT
from api.common.errors import ApiError

CIRCUITS = REPO_ROOT / "circuits"
DecimalString = Annotated[str, Field(pattern=r"^(0|[1-9][0-9]{0,76})$")]


class Bundle(BaseModel):
    model_config = ConfigDict(extra="forbid")
    requestId: str = Field(max_length=36)
    publicSignals: list[DecimalString] = Field(min_length=4, max_length=4)
    proof: dict


def cutoff_day(timestamp):
    today = datetime.fromtimestamp(timestamp, timezone.utc).date()
    try:
        cutoff = today.replace(year=today.year - 18)
    except ValueError:  # Feb 29 when the target year is not a leap year
        cutoff = date(today.year - 18, 2, 28)
    return (cutoff - date(1970, 1, 1)).days


def issue(timestamp):
    return str(secrets.randbits(192)), cutoff_day(timestamp)


def issuer():
    try:
        key = json.loads((CIRCUITS / "keys" / "issuer_public.json").read_text(encoding="utf8"))
        if all(isinstance(key[k], str) and key[k].isascii() and key[k].isdigit()
               and 1 <= len(key[k]) <= 77 for k in ("Ax", "Ay")):
            return {k: key[k] for k in ("Ax", "Ay")}
    except (OSError, ValueError, TypeError, KeyError):
        pass
    return None


def challenge(row):
    return {"requestId": row["id"], "nonce": row["nonce"], "cutoffDay": row["cutoff_day"],
            "issuerPub": issuer()}


def verify(row, bundle):
    if bundle is None:
        raise ApiError(403, "PROOF_REQUIRED", "An 18+ proof is required.")
    mismatch = ApiError(403, "SIGNALS_MISMATCH", "Proof does not match this request.")
    if bundle.requestId != row["id"] or bundle.publicSignals[2:] != [str(row["cutoff_day"]), row["nonce"]]:
        raise mismatch
    unavailable = ApiError(503, "PROOF_UNAVAILABLE", "Check Node and run npm run zk:prepare in circuits.")
    key = issuer()
    if key is None:
        raise unavailable
    if bundle.publicSignals[:2] != [key["Ax"], key["Ay"]]:
        raise mismatch
    invalid = ApiError(403, "PROOF_INVALID", "The age proof was not accepted.")
    try:
        payload = bundle.model_dump_json().encode()
    except ValueError:
        raise invalid
    if len(payload) > 8192:
        raise invalid
    try:
        result = subprocess.run(["node", "verify_age.mjs"], cwd=CIRCUITS, input=payload,
                                capture_output=True, timeout=15, check=False)
    except (OSError, subprocess.TimeoutExpired):
        raise unavailable
    if result.returncode == 2:
        raise invalid
    if result.returncode != 0 or result.stdout.strip() != b"VERIFIED":
        raise unavailable
