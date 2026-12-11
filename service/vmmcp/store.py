"""SQLite state: mailboxes, OAuth clients, grants, tokens, pending sends.

Tokens and codes are stored only as SHA-256 hashes. A database leak therefore
does not hand out working tokens.
"""

from __future__ import annotations

import json
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any

SCHEMA = """
CREATE TABLE IF NOT EXISTS mailboxes (
    login        TEXT PRIMARY KEY,          -- Dovecot login name
    email        TEXT NOT NULL UNIQUE,      -- address the person types on the login page
    pw_hash      TEXT,                      -- MCP login password (separate from mail password)
    totp_secret  TEXT,
    totp_last    INTEGER,                   -- last accepted TOTP counter (replay protection)
    enabled      INTEGER NOT NULL DEFAULT 1,
    allow_write  INTEGER NOT NULL DEFAULT 1, -- flags, move, trash, drafts
    send_mode    TEXT NOT NULL DEFAULT 'off', -- off | confirm | direct
    created      INTEGER NOT NULL,
    updated      INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS clients (
    client_id    TEXT PRIMARY KEY,
    info         TEXT NOT NULL,
    created      INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS auth_requests (
    id           TEXT PRIMARY KEY,
    client_id    TEXT NOT NULL,
    params       TEXT NOT NULL,
    expires      INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS codes (
    code_hash    TEXT PRIMARY KEY,
    data         TEXT NOT NULL,
    expires      INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS grants (
    id           TEXT PRIMARY KEY,
    login        TEXT NOT NULL,
    client_id    TEXT NOT NULL,
    client_name  TEXT,
    created      INTEGER NOT NULL,
    last_used    INTEGER NOT NULL,
    last_ip      TEXT,
    revoked      INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS tokens (
    token_hash   TEXT PRIMARY KEY,
    kind         TEXT NOT NULL,             -- access | refresh
    grant_id     TEXT NOT NULL,
    scopes       TEXT NOT NULL,
    expires      INTEGER NOT NULL,
    used         INTEGER NOT NULL DEFAULT 0  -- refresh tokens: 1 after rotation
);
CREATE INDEX IF NOT EXISTS tokens_grant ON tokens(grant_id);
CREATE TABLE IF NOT EXISTS pending_sends (
    id           TEXT PRIMARY KEY,          -- hash of the confirmation token
    login        TEXT NOT NULL,
    draft_uid    INTEGER NOT NULL,
    summary      TEXT NOT NULL,
    created      INTEGER NOT NULL,
    expires      INTEGER NOT NULL,
    status       TEXT NOT NULL DEFAULT 'pending'  -- pending | sent | rejected | expired
);
"""


class Store:
    def __init__(self, path: str):
        if path != ":memory:":
            Path(path).parent.mkdir(parents=True, exist_ok=True)
        self._db = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
        self._db.row_factory = sqlite3.Row
        self._lock = threading.RLock()
        with self._lock:
            self._db.execute("PRAGMA journal_mode=WAL")
            self._db.executescript(SCHEMA)

    def x(self, sql: str, args: tuple = ()) -> sqlite3.Cursor:
        with self._lock:
            return self._db.execute(sql, args)

    def one(self, sql: str, args: tuple = ()) -> dict[str, Any] | None:
        row = self.x(sql, args).fetchone()
        return dict(row) if row else None

    def all(self, sql: str, args: tuple = ()) -> list[dict[str, Any]]:
        return [dict(r) for r in self.x(sql, args).fetchall()]

    # --- mailboxes --------------------------------------------------------
    def get_mailbox(self, login: str) -> dict | None:
        return self.one("SELECT * FROM mailboxes WHERE login=?", (login,))

    def find_mailbox(self, name: str) -> dict | None:
        name = (name or "").strip().lower()
        return self.one("SELECT * FROM mailboxes WHERE lower(email)=? OR lower(login)=?", (name, name))

    def upsert_mailbox(self, login: str, email: str, **fields: Any) -> None:
        now = int(time.time())
        if self.get_mailbox(login) is None:
            self.x("INSERT INTO mailboxes(login, email, created, updated) VALUES(?,?,?,?)", (login, email, now, now))
        else:
            self.x("UPDATE mailboxes SET email=?, updated=? WHERE login=?", (email, now, login))
        for k, v in fields.items():
            if k not in {"pw_hash", "totp_secret", "totp_last", "enabled", "allow_write", "send_mode"}:
                raise ValueError(k)
            self.x(f"UPDATE mailboxes SET {k}=?, updated=? WHERE login=?", (v, now, login))

    def delete_mailbox(self, login: str) -> None:
        self.revoke_grants(login=login)
        self.x("DELETE FROM mailboxes WHERE login=?", (login,))

    # --- clients ----------------------------------------------------------
    def save_client(self, client_id: str, info: dict) -> None:
        self.x("INSERT OR REPLACE INTO clients VALUES(?,?,?)", (client_id, json.dumps(info), int(time.time())))

    def load_client(self, client_id: str) -> dict | None:
        row = self.one("SELECT info FROM clients WHERE client_id=?", (client_id,))
        return json.loads(row["info"]) if row else None

    # --- grants and tokens ------------------------------------------------
    def create_grant(self, gid: str, login: str, client_id: str, client_name: str | None, ip: str | None) -> None:
        now = int(time.time())
        self.x("INSERT INTO grants VALUES(?,?,?,?,?,?,?,0)", (gid, login, client_id, client_name, now, now, ip))

    def get_grant(self, gid: str) -> dict | None:
        return self.one("SELECT * FROM grants WHERE id=?", (gid,))

    def touch_grant(self, gid: str, ip: str | None = None) -> None:
        self.x("UPDATE grants SET last_used=?, last_ip=COALESCE(?, last_ip) WHERE id=?", (int(time.time()), ip, gid))

    def revoke_grants(self, gid: str | None = None, login: str | None = None) -> int:
        if gid:
            ids = [gid]
        elif login:
            ids = [r["id"] for r in self.all("SELECT id FROM grants WHERE login=?", (login,))]
        else:
            ids = [r["id"] for r in self.all("SELECT id FROM grants")]
        for i in ids:
            self.x("UPDATE grants SET revoked=1 WHERE id=?", (i,))
            self.x("DELETE FROM tokens WHERE grant_id=?", (i,))
        return len(ids)

    def list_grants(self, login: str | None = None) -> list[dict]:
        if login:
            return self.all("SELECT * FROM grants WHERE login=? AND revoked=0 ORDER BY last_used DESC", (login,))
        return self.all("SELECT * FROM grants WHERE revoked=0 ORDER BY last_used DESC")

    def add_token(self, thash: str, kind: str, gid: str, scopes: list[str], expires: int) -> None:
        self.x("INSERT INTO tokens VALUES(?,?,?,?,?,0)", (thash, kind, gid, " ".join(scopes), expires))

    def get_token(self, thash: str, kind: str) -> dict | None:
        return self.one("SELECT * FROM tokens WHERE token_hash=? AND kind=?", (thash, kind))

    def mark_token_used(self, thash: str) -> bool:
        """Atomically mark a refresh token as used. False if it already was."""
        cur = self.x("UPDATE tokens SET used=1 WHERE token_hash=? AND used=0", (thash,))
        return cur.rowcount == 1

    def delete_token(self, thash: str) -> None:
        self.x("DELETE FROM tokens WHERE token_hash=?", (thash,))

    def cleanup(self) -> None:
        now = int(time.time())
        self.x("DELETE FROM tokens WHERE expires < ?", (now,))
        self.x("DELETE FROM codes WHERE expires < ?", (now,))
        self.x("DELETE FROM auth_requests WHERE expires < ?", (now,))
        self.x("UPDATE pending_sends SET status='expired' WHERE status='pending' AND expires < ?", (now,))
