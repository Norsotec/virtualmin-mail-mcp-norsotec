"""OAuth 2.1 authorization server for the MCP endpoint.

Security model (see SECURITY.md):
- Clients may register dynamically, but only with redirect URIs from an
  allowlist (default: Claude's callback URLs). Tokens can only ever be
  delivered to those URLs.
- Every grant needs a human: mailbox address + MCP password + TOTP code on our
  own login page. Codes are single-use (replay protection per mailbox).
- PKCE is mandatory (enforced by the MCP SDK).
- Tokens are random, stored only as SHA-256 hashes. Access tokens live 1 h.
- Refresh tokens rotate on every use. Presenting an already-used refresh token
  revokes the whole grant (theft detection).
- A grant expires after N days without use and after an absolute maximum.
"""

from __future__ import annotations

import collections
import json
import secrets
import threading
import time
from typing import Any

from mcp.server.auth.provider import (
    AccessToken,
    AuthorizationCode,
    AuthorizationParams,
    AuthorizeError,
    RefreshToken,
    RegistrationError,
    TokenError,
    construct_redirect_uri,
)
from mcp.shared.auth import OAuthClientInformationFull, OAuthToken

from . import audit
from .config import Config
from .crypto import new_token, token_hash, verify_password, verify_totp
from .store import Store

SCOPE = "mail"
CODE_TTL = 300
AUTH_REQUEST_TTL = 600


class RateLimiter:
    """Sliding-window failure counter per key (IP or account)."""

    def __init__(self, limit: int, window: int):
        self.limit, self.window = limit, window
        self._hits: dict[str, collections.deque] = collections.defaultdict(collections.deque)
        self._lock = threading.Lock()

    def _trim(self, key: str, now: float) -> collections.deque:
        dq = self._hits[key]
        while dq and dq[0] < now - self.window:
            dq.popleft()
        return dq

    def blocked(self, key: str) -> bool:
        with self._lock:
            return len(self._trim(key, time.time())) >= self.limit

    def fail(self, key: str) -> None:
        with self._lock:
            self._trim(key, time.time()).append(time.time())

    def reset(self, key: str) -> None:
        with self._lock:
            self._hits.pop(key, None)


class MailOAuthProvider:
    def __init__(self, cfg: Config, store: Store):
        self.cfg = cfg
        self.store = store
        self.resource = cfg.issuer + "/mcp"
        self.ip_limiter = RateLimiter(cfg.login_max_failures * 2, cfg.login_window)
        self.acct_limiter = RateLimiter(cfg.login_max_failures, cfg.login_window)

    # --- clients ------------------------------------------------------------
    async def get_client(self, client_id: str) -> OAuthClientInformationFull | None:
        info = self.store.load_client(client_id)
        return OAuthClientInformationFull.model_validate(info) if info else None

    async def register_client(self, client_info: OAuthClientInformationFull) -> None:
        uris = [str(u) for u in (client_info.redirect_uris or [])]
        allowed = set(self.cfg.allowed_redirect_uris)
        if not uris or any(u not in allowed for u in uris):
            audit.event("CLIENT-REJECT", reason="redirect_uri_not_allowed", uris=",".join(uris))
            raise RegistrationError("invalid_redirect_uri", "Redirect URI is not on this server's allowlist")
        self.store.save_client(client_info.client_id, client_info.model_dump(mode="json"))
        audit.event("CLIENT-REGISTER", client=client_info.client_id, name=client_info.client_name)

    # --- authorization -----------------------------------------------------
    async def authorize(self, client: OAuthClientInformationFull, params: AuthorizationParams) -> str:
        if params.resource and params.resource.rstrip("/") != self.resource:
            raise AuthorizeError("invalid_target", "Unknown resource")
        rid = new_token()
        data = {
            "state": params.state,
            "scopes": params.scopes or [SCOPE],
            "code_challenge": params.code_challenge,
            "redirect_uri": str(params.redirect_uri),
            "explicit": params.redirect_uri_provided_explicitly,
            "resource": params.resource or self.resource,
        }
        if any(s != SCOPE for s in data["scopes"]):
            raise AuthorizeError("invalid_scope", "Only the 'mail' scope exists")
        self.store.x("INSERT INTO auth_requests VALUES(?,?,?,?)",
                     (token_hash(rid), client.client_id, json.dumps(data), int(time.time()) + AUTH_REQUEST_TTL))
        return f"{self.cfg.issuer}/login?req={rid}"

    def load_auth_request(self, rid: str) -> tuple[dict, dict] | None:
        row = self.store.one("SELECT * FROM auth_requests WHERE id=?", (token_hash(rid or ""),))
        if not row or row["expires"] < time.time():
            return None
        client = self.store.load_client(row["client_id"]) or {}
        return json.loads(row["params"]) | {"client_id": row["client_id"]}, client

    def check_login(self, account: str, password: str, totp: str, ip: str) -> tuple[dict | None, str]:
        """Verify mailbox + password + TOTP. Returns (mailbox, error_key)."""
        account = (account or "").strip().lower()
        if self.ip_limiter.blocked(ip) or self.acct_limiter.blocked(account):
            audit.event("LOGIN-FAIL", ip=ip, account=account, reason="rate_limited")
            return None, "rate_limited"
        mb = self.store.find_mailbox(account)
        ok_pw = verify_password(password or "", mb["pw_hash"] if mb else None)
        counter = verify_totp(mb["totp_secret"], totp, mb["totp_last"]) if (mb and ok_pw) else None
        if not mb or not ok_pw or counter is None or not mb["enabled"]:
            self.ip_limiter.fail(ip)
            self.acct_limiter.fail(account)
            reason = "unknown" if not mb else ("password" if not ok_pw else ("totp" if counter is None else "disabled"))
            audit.event("LOGIN-FAIL", ip=ip, account=account, reason=reason)
            return None, "invalid"
        self.store.upsert_mailbox(mb["login"], mb["email"], totp_last=counter)
        self.acct_limiter.reset(account)
        return mb, ""

    def complete_authorization(self, rid: str, mailbox: dict, ip: str) -> str:
        loaded = self.load_auth_request(rid)
        if not loaded:
            raise AuthorizeError("invalid_request", "Authorization request expired")
        params, client = loaded
        self.store.x("DELETE FROM auth_requests WHERE id=?", (token_hash(rid),))
        code = new_token()
        data = {
            "code": "", "scopes": params["scopes"], "expires_at": time.time() + CODE_TTL,
            "client_id": params["client_id"], "code_challenge": params["code_challenge"],
            "redirect_uri": params["redirect_uri"], "redirect_uri_provided_explicitly": params["explicit"],
            "resource": params["resource"], "subject": mailbox["login"],
            "ip": ip, "client_name": client.get("client_name"),
        }
        self.store.x("INSERT INTO codes VALUES(?,?,?)", (token_hash(code), json.dumps(data), int(data["expires_at"])))
        audit.event("LOGIN-OK", ip=ip, account=mailbox["login"], client=params["client_id"])
        return construct_redirect_uri(params["redirect_uri"], code=code, state=params["state"])

    async def load_authorization_code(self, client: OAuthClientInformationFull, authorization_code: str) -> AuthorizationCode | None:
        row = self.store.one("SELECT data FROM codes WHERE code_hash=?", (token_hash(authorization_code),))
        if not row:
            return None
        d = json.loads(row["data"])
        if d["client_id"] != client.client_id or d["expires_at"] < time.time():
            return None
        d["code"] = authorization_code
        return AuthorizationCode.model_validate({k: v for k, v in d.items() if k not in ("ip", "client_name")})

    def _issue(self, gid: str, scopes: list[str], resource: str) -> OAuthToken:
        access, refresh = new_token(), new_token()
        now = int(time.time())
        grant = self.store.get_grant(gid)
        refresh_exp = min(now + self.cfg.refresh_idle_days * 86400, grant["created"] + self.cfg.refresh_max_days * 86400)
        self.store.add_token(token_hash(access), "access", gid, scopes, now + self.cfg.access_token_ttl)
        self.store.add_token(token_hash(refresh), "refresh", gid, scopes, refresh_exp)
        return OAuthToken(access_token=access, token_type="Bearer", expires_in=self.cfg.access_token_ttl,
                          refresh_token=refresh, scope=" ".join(scopes))

    async def exchange_authorization_code(self, client: OAuthClientInformationFull, authorization_code: AuthorizationCode) -> OAuthToken:
        h = token_hash(authorization_code.code)
        row = self.store.one("SELECT data FROM codes WHERE code_hash=?", (h,))
        cur = self.store.x("DELETE FROM codes WHERE code_hash=?", (h,))
        if not row or cur.rowcount != 1:
            raise TokenError("invalid_grant", "Authorization code already used")
        d = json.loads(row["data"])
        gid = new_token(16)
        self.store.create_grant(gid, authorization_code.subject, client.client_id, d.get("client_name"), d.get("ip"))
        audit.event("GRANT-NEW", account=authorization_code.subject, grant=gid[:8], client=client.client_id)
        return self._issue(gid, authorization_code.scopes, authorization_code.resource or self.resource)

    def _grant_valid(self, gid: str) -> dict | None:
        g = self.store.get_grant(gid)
        if not g or g["revoked"]:
            return None
        now = time.time()
        if now - g["last_used"] > self.cfg.refresh_idle_days * 86400 or now - g["created"] > self.cfg.refresh_max_days * 86400:
            return None
        mb = self.store.get_mailbox(g["login"])
        if not mb or not mb["enabled"]:
            return None
        return g

    async def load_refresh_token(self, client: OAuthClientInformationFull, refresh_token: str) -> RefreshToken | None:
        t = self.store.get_token(token_hash(refresh_token), "refresh")
        if not t:
            return None
        g = self.store.get_grant(t["grant_id"])
        if not g or g["client_id"] != client.client_id:
            return None
        if t["used"]:
            # Rotated token presented again: someone holds a stolen copy.
            self.store.revoke_grants(gid=g["id"])
            audit.event("GRANT-REVOKE", account=g["login"], grant=g["id"][:8], reason="refresh_token_reuse")
            return None
        if t["expires"] < time.time() or not self._grant_valid(g["id"]):
            return None
        return RefreshToken(token=refresh_token, client_id=client.client_id, scopes=t["scopes"].split(),
                            expires_at=t["expires"], resource=self.resource, subject=g["login"])

    async def exchange_refresh_token(self, client: OAuthClientInformationFull, refresh_token: RefreshToken, scopes: list[str]) -> OAuthToken:
        h = token_hash(refresh_token.token)
        t = self.store.get_token(h, "refresh")
        if not t or not self.store.mark_token_used(h):
            raise TokenError("invalid_grant", "Refresh token already used")
        # keep the used token row briefly for reuse detection, then it expires
        self.store.x("UPDATE tokens SET expires=? WHERE token_hash=?", (int(time.time()) + 7 * 86400, h))
        self.store.touch_grant(t["grant_id"])
        return self._issue(t["grant_id"], scopes or refresh_token.scopes, self.resource)

    async def load_access_token(self, token: str) -> AccessToken | None:
        t = self.store.get_token(token_hash(token), "access")
        if not t or t["expires"] < time.time():
            return None
        g = self._grant_valid(t["grant_id"])
        if not g:
            return None
        self.store.touch_grant(g["id"])
        return AccessToken(token=token, client_id=g["client_id"], scopes=t["scopes"].split(),
                           expires_at=t["expires"], resource=self.resource, subject=g["login"],
                           claims={"iss": self.cfg.issuer, "grant": g["id"]})

    async def revoke_token(self, token: Any) -> None:
        for kind in ("access", "refresh"):
            t = self.store.get_token(token_hash(token.token), kind)
            if t:
                self.store.revoke_grants(gid=t["grant_id"])
                audit.event("GRANT-REVOKE", grant=t["grant_id"][:8], reason="client_revoke")
                return

    async def exchange_identity_assertion(self, client, params):  # pragma: no cover - not offered
        raise TokenError("unsupported_grant_type", "Not supported")


def csrf_token() -> str:
    return secrets.token_urlsafe(24)
