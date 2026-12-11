"""Persistent state in a single SQLite database.

What is stored:

- ``mailboxes``: which mailboxes may be used, their MCP sign-in credentials
  (hashed) and per-mailbox permissions.
- ``clients``: OAuth clients that registered themselves (e.g. Claude).
- ``auth_requests`` / ``codes``: short-lived state of the OAuth sign-in flow.
- ``grants``: one row per connection a person approved. Revoking a grant kills
  every token that belongs to it.
- ``tokens``: access and refresh tokens, **stored as SHA-256 hashes only**.
- ``pending_sends``: "please confirm this email" requests.

SQLite is plenty for this workload (a handful of requests per minute) and
keeps the installation free of extra database servers. WAL mode lets the
service and the admin CLI use the file at the same time.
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
    login        TEXT PRIMARY KEY,           -- Dovecot login name
    email        TEXT NOT NULL UNIQUE,       -- address the owner types on the sign-in page
    pw_hash      TEXT,                       -- MCP password (scrypt), separate from the mail password
    totp_secret  TEXT,                       -- base32 TOTP secret
    totp_last    INTEGER,                    -- last accepted TOTP time step (replay protection)
    enabled      INTEGER NOT NULL DEFAULT 1,
    allow_write  INTEGER NOT NULL DEFAULT 1, -- flags, move, trash, drafts
    send_mode    TEXT NOT NULL DEFAULT 'off', -- off | confirm | direct
    created      INTEGER NOT NULL,
    updated      INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS clients (
    client_id    TEXT PRIMARY KEY,
    info         TEXT NOT NULL,              -- registration metadata as JSON
    created      INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS auth_requests (
    id           TEXT PRIMARY KEY,           -- hash of the request id in the sign-in URL
    client_id    TEXT NOT NULL,
    params       TEXT NOT NULL,              -- PKCE challenge, redirect URI, state, ... as JSON
    expires      INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS codes (
    code_hash    TEXT PRIMARY KEY,           -- hash of the one-time authorization code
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
    last_ip      TEXT,                       -- IP the owner signed in from
    revoked      INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS tokens (
    token_hash   TEXT PRIMARY KEY,
    kind         TEXT NOT NULL,              -- access | refresh
    grant_id     TEXT NOT NULL,
    scopes       TEXT NOT NULL,
    expires      INTEGER NOT NULL,
    used         INTEGER NOT NULL DEFAULT 0  -- refresh tokens: set to 1 once rotated
);
CREATE INDEX IF NOT EXISTS tokens_grant ON tokens(grant_id);
CREATE TABLE IF NOT EXISTS pending_sends (
    id           TEXT PRIMARY KEY,           -- hash of the token in the confirmation link
    login        TEXT NOT NULL,
    draft_uid    INTEGER NOT NULL,
    summary      TEXT NOT NULL,              -- recipients, subject and a fingerprint of the draft
    created      INTEGER NOT NULL,
    expires      INTEGER NOT NULL,
    status       TEXT NOT NULL DEFAULT 'pending'  -- pending | sent | rejected | expired
);
"""

# Columns of ``mailboxes`` that callers may change through ``upsert_mailbox``.
# Column names cannot be bound as SQL parameters, so they are checked against
# this fixed list before being put into the statement.
_MAILBOX_FIELDS = frozenset({"pw_hash", "totp_secret", "totp_last", "enabled", "allow_write", "send_mode"})


class Store:
    """Thin, thread-safe wrapper around the SQLite connection.

    The MCP server runs IMAP work in worker threads, so all access goes
    through one lock. ``isolation_level=None`` puts SQLite in autocommit mode:
    every statement is its own transaction, which is all this app needs.
    """

    def __init__(self, path: str):
        if path != ":memory:":
            Path(path).parent.mkdir(parents=True, exist_ok=True)
        self._db = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
        self._db.row_factory = sqlite3.Row
        self._lock = threading.RLock()
        with self._lock:
            self._db.execute("PRAGMA journal_mode=WAL")
            self._db.executescript(SCHEMA)

    # --- low-level helpers ---------------------------------------------------
    def x(self, sql: str, args: tuple = ()) -> sqlite3.Cursor:
        """Execute one statement and return the cursor (for ``rowcount``)."""
        with self._lock:
            return self._db.execute(sql, args)

    def one(self, sql: str, args: tuple = ()) -> dict[str, Any] | None:
        """Return the first row as a dict, or ``None``."""
        row = self.x(sql, args).fetchone()
        return dict(row) if row else None

    def all(self, sql: str, args: tuple = ()) -> list[dict[str, Any]]:
        """Return all rows as dicts."""
        return [dict(r) for r in self.x(sql, args).fetchall()]

    # --- mailboxes -----------------------------------------------------------
    def get_mailbox(self, login: str) -> dict | None:
        return self.one("SELECT * FROM mailboxes WHERE login=?", (login,))

    def find_mailbox(self, name: str) -> dict | None:
        """Look a mailbox up by email address or login, case-insensitively."""
        name = (name or "").strip().lower()
        return self.one("SELECT * FROM mailboxes WHERE lower(email)=? OR lower(login)=?", (name, name))

    def upsert_mailbox(self, login: str, email: str, **fields: Any) -> None:
        """Create the mailbox row if needed, then update the given fields."""
        now = int(time.time())
        if self.get_mailbox(login) is None:
            self.x("INSERT INTO mailboxes(login, email, created, updated) VALUES(?,?,?,?)", (login, email, now, now))
        else:
            self.x("UPDATE mailboxes SET email=?, updated=? WHERE login=?", (email, now, login))
        for column, value in fields.items():
            if column not in _MAILBOX_FIELDS:
                raise ValueError(f"unknown mailbox field: {column}")
            # Safe: `column` is one of the fixed names above, never user input.
            self.x(f"UPDATE mailboxes SET {column}=?, updated=? WHERE login=?", (value, now, login))  # noqa: S608

    def delete_mailbox(self, login: str) -> None:
        """Remove a mailbox and end all of its connections. Mail is not touched."""
        self.revoke_grants(login=login)
        self.x("DELETE FROM mailboxes WHERE login=?", (login,))

    # --- OAuth clients -------------------------------------------------------
    def save_client(self, client_id: str, info: dict) -> None:
        self.x("INSERT OR REPLACE INTO clients VALUES(?,?,?)", (client_id, json.dumps(info), int(time.time())))

    def load_client(self, client_id: str) -> dict | None:
        row = self.one("SELECT info FROM clients WHERE client_id=?", (client_id,))
        return json.loads(row["info"]) if row else None

    # --- grants (approved connections) ---------------------------------------
    def create_grant(self, gid: str, login: str, client_id: str, client_name: str | None, ip: str | None) -> None:
        now = int(time.time())
        self.x("INSERT INTO grants VALUES(?,?,?,?,?,?,?,0)", (gid, login, client_id, client_name, now, now, ip))

    def get_grant(self, gid: str) -> dict | None:
        return self.one("SELECT * FROM grants WHERE id=?", (gid,))

    def touch_grant(self, gid: str, ip: str | None = None) -> None:
        """Record that a connection was used (drives the idle timeout)."""
        self.x("UPDATE grants SET last_used=?, last_ip=COALESCE(?, last_ip) WHERE id=?", (int(time.time()), ip, gid))

    def revoke_grants(self, gid: str | None = None, login: str | None = None) -> int:
        """Revoke one grant, all grants of a mailbox, or - with no arguments - all grants.

        The tokens are deleted outright, so a revoked connection stops working
        on its very next request. Returns the number of grants revoked.
        """
        if gid:
            ids = [gid]
        elif login:
            ids = [r["id"] for r in self.all("SELECT id FROM grants WHERE login=?", (login,))]
        else:
            ids = [r["id"] for r in self.all("SELECT id FROM grants")]
        for grant_id in ids:
            self.x("UPDATE grants SET revoked=1 WHERE id=?", (grant_id,))
            self.x("DELETE FROM tokens WHERE grant_id=?", (grant_id,))
        return len(ids)

    def list_grants(self, login: str | None = None) -> list[dict]:
        """Active (not revoked) grants, most recently used first."""
        if login:
            return self.all("SELECT * FROM grants WHERE login=? AND revoked=0 ORDER BY last_used DESC", (login,))
        return self.all("SELECT * FROM grants WHERE revoked=0 ORDER BY last_used DESC")

    # --- tokens --------------------------------------------------------------
    def add_token(self, thash: str, kind: str, gid: str, scopes: list[str], expires: int) -> None:
        self.x("INSERT INTO tokens VALUES(?,?,?,?,?,0)", (thash, kind, gid, " ".join(scopes), expires))

    def get_token(self, thash: str, kind: str) -> dict | None:
        return self.one("SELECT * FROM tokens WHERE token_hash=? AND kind=?", (thash, kind))

    def mark_token_used(self, thash: str) -> bool:
        """Atomically flag a refresh token as used.

        Returns ``False`` if it was already used. Doing this in a single UPDATE
        means two parallel refresh requests with the same token cannot both win.
        """
        cur = self.x("UPDATE tokens SET used=1 WHERE token_hash=? AND used=0", (thash,))
        return cur.rowcount == 1

    def delete_token(self, thash: str) -> None:
        self.x("DELETE FROM tokens WHERE token_hash=?", (thash,))

    # --- housekeeping --------------------------------------------------------
    def cleanup(self) -> None:
        """Drop expired tokens, codes and sign-in requests; expire old send requests."""
        now = int(time.time())
        self.x("DELETE FROM tokens WHERE expires < ?", (now,))
        self.x("DELETE FROM codes WHERE expires < ?", (now,))
        self.x("DELETE FROM auth_requests WHERE expires < ?", (now,))
        self.x("UPDATE pending_sends SET status='expired' WHERE status='pending' AND expires < ?", (now,))
