"""SQLite database.

SCHEMA_VERSION 6 (M11). Uploaded files (assets) are never thrown away by an upgrade. Tables that were
never used before a milestone may be replaced; anything holding real data needs a proper migration.
"""
import sqlite3
from contextlib import closing
from pathlib import Path

SCHEMA_VERSION = 6

SCHEMA = """
CREATE TABLE IF NOT EXISTS administrators (
  id TEXT PRIMARY KEY, name TEXT UNIQUE NOT NULL, password_hash TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS companies (
  org_id TEXT PRIMARY KEY, business TEXT NOT NULL, reference TEXT NOT NULL, purpose TEXT NOT NULL,
  status TEXT NOT NULL CHECK(status IN ('pending','verified','rejected','suspended')),
  revision INTEGER NOT NULL, updated INTEGER NOT NULL, note TEXT NOT NULL DEFAULT '',
  key_hash TEXT UNIQUE, key_hint TEXT);
CREATE UNIQUE INDEX IF NOT EXISTS verified_reference ON companies(reference) WHERE status='verified';
CREATE TABLE IF NOT EXISTS reviews (
  org_id TEXT NOT NULL, operator_id TEXT NOT NULL, revision INTEGER NOT NULL, decision TEXT NOT NULL,
  note TEXT NOT NULL, reviewed INTEGER NOT NULL, PRIMARY KEY(org_id,revision));
CREATE TABLE IF NOT EXISTS accounts (
  id TEXT PRIMARY KEY, name TEXT UNIQUE NOT NULL, role TEXT NOT NULL CHECK(role IN ('user','org')),
  code TEXT UNIQUE, password_hash TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS assets (
  id TEXT PRIMARY KEY, owner_id TEXT NOT NULL, label TEXT NOT NULL, cid TEXT NOT NULL,
  size_bytes INTEGER NOT NULL, iv TEXT NOT NULL, capsule TEXT NOT NULL, wrapped_dek TEXT NOT NULL,
  owner_pk TEXT NOT NULL, verifying_pk TEXT NOT NULL, created_at TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS assets_owner ON assets (owner_id);
CREATE TABLE IF NOT EXISTS requests (
  id TEXT PRIMARY KEY, org_id TEXT NOT NULL, subject_id TEXT NOT NULL, asset_id TEXT,
  field TEXT NOT NULL, purpose TEXT NOT NULL, duration_sec INTEGER NOT NULL,
  needs_age_proof INTEGER NOT NULL DEFAULT 0, status TEXT NOT NULL,
  nonce TEXT, cutoff_day INTEGER, created_at TEXT NOT NULL, decided_at TEXT);
CREATE INDEX IF NOT EXISTS requests_org ON requests (org_id);
CREATE INDEX IF NOT EXISTS requests_subject ON requests (subject_id);
CREATE TABLE IF NOT EXISTS grants (
  id TEXT PRIMARY KEY, request_id TEXT NOT NULL UNIQUE, asset_id TEXT NOT NULL, status TEXT NOT NULL,
  expires_epoch INTEGER NOT NULL, created_at TEXT NOT NULL, revoked_at TEXT,
  proxy_revoked INTEGER NOT NULL DEFAULT 1, expired_logged INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS audit_index (
  seq INTEGER PRIMARY KEY, subject_id TEXT NOT NULL, org_id TEXT NOT NULL, request_id TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS audit_subject ON audit_index (subject_id);
"""


def init_db(path: Path) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path)
    try:
        version = conn.execute("PRAGMA user_version").fetchone()[0]
        if version < 2:        # the M1 sketch: nothing worth keeping
            conn.executescript("DROP TABLE IF EXISTS assets; DROP TABLE IF EXISTS requests; DROP TABLE IF EXISTS grants;")
        elif version < 3:      # M2 -> M3: uploaded files (assets) are KEPT; requests and grants were never used before M3
            conn.executescript("DROP TABLE IF EXISTS requests; DROP TABLE IF EXISTS grants;")
        conn.executescript(SCHEMA)
        if "via_shop" not in {r[1] for r in conn.execute("PRAGMA table_info(requests)")}:
            conn.execute("ALTER TABLE requests ADD COLUMN via_shop INTEGER NOT NULL DEFAULT 0")
        # M3 -> M4: requests, grants and files are KEPT; two bookkeeping columns are added to grants
        have = [r[1] for r in conn.execute("PRAGMA table_info(grants)")]
        if "proxy_revoked" not in have:
            conn.execute("ALTER TABLE grants ADD COLUMN proxy_revoked INTEGER NOT NULL DEFAULT 1")
        if "expired_logged" not in have:
            conn.execute("ALTER TABLE grants ADD COLUMN expired_logged INTEGER NOT NULL DEFAULT 0")
        conn.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
        conn.commit()
    finally:
        conn.close()


def table_names(path: Path) -> list[str]:
    with closing(sqlite3.connect(path)) as conn:
        rows = conn.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'").fetchall()
    return sorted(r[0] for r in rows)
