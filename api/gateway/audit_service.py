"""The gateway's audit log: every decision is written here, and a decision whose record cannot be written is not carried out.
The log holds IDs and codes only. A small index in the database remembers WHICH PERSON an event concerns, so people can
see their own history and nobody else's."""
import base64
import json
import os
import sqlite3
from contextlib import closing
import threading
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from api.common.errors import ApiError
from audit.auditlog import AuditLog


def load_or_create_signing_key(path: Path) -> Ed25519PrivateKey:
    if path.exists():
        return Ed25519PrivateKey.from_private_bytes(base64.b64decode(json.loads(path.read_text())["privateKey"]))
    path.parent.mkdir(parents=True, exist_ok=True)
    key = Ed25519PrivateKey.generate()
    raw = key.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())
    path.write_text(json.dumps({"privateKey": base64.b64encode(raw).decode()}))
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    return key


class Audit:
    def __init__(self, data_dir: Path, db_path: Path, clock):
        key = load_or_create_signing_key(data_dir / "audit_key.json")
        self.log = AuditLog(data_dir / "audit.jsonl", signing_key=key, clock=clock)   # raises if the file was tampered with
        self.db_path = db_path
        self._lock = threading.Lock()
        raw = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        self.public_key_b64 = base64.b64encode(raw).decode()

    def record(self, *, type, org_id, decision, reason, subject_id, request_id, grant_id=None, asset_id=None) -> dict:
        try:
            with self._lock:
                event = self.log.append(type=type, org_id=org_id, decision=decision, reason=reason, grant_id=grant_id, asset_id=asset_id)
                with closing(sqlite3.connect(self.db_path)) as conn, conn:
                    conn.execute("INSERT INTO audit_index (seq, subject_id, org_id, request_id) VALUES (?,?,?,?)",
                                 (event["seq"], subject_id, org_id, request_id))
            return event
        except Exception:
            raise ApiError(500, "AUDIT_FAILED", "The decision could not be recorded, so it was not carried out.")

    @property
    def size(self) -> int:
        with self._lock:
            return self.log.size

    def signed_checkpoint(self) -> dict:
        with self._lock:
            return self.log.signed_checkpoint()

    def consistency_proof(self, old_size: int) -> dict:
        with self._lock:
            if not 0 <= old_size <= self.log.size:
                raise ApiError(422, "BAD_REQUEST", "oldSize must be between 0 and the current size of the log.")
            return self.log.consistency_proof(old_size)

    def events_with_proofs(self, seqs: list[int]) -> tuple[dict, list[dict]]:
        """The current checkpoint, plus each requested event with a proof that it is in the log."""
        with self._lock:
            checkpoint = self.log.signed_checkpoint()
            out = []
            for seq in seqs:
                event = self.log.event(seq)
                event["proof"] = self.log.inclusion_proof(seq, checkpoint["size"])
                out.append(event)
        return checkpoint, out
