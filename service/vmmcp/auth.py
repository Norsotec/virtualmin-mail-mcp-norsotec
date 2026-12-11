"""OAuth 2.1 authorization server for the MCP endpoint.

The MCP Python SDK provides the HTTP endpoints (``/register``, ``/authorize``,
``/token``, ``/revoke`` and the discovery documents). This module plugs in the
decisions behind them.

The flow, as Claude experiences it::

    1. POST /register      Claude registers itself (redirect URI must be on the allowlist)
    2. GET  /authorize     -> we park the request and redirect the browser to /login
    3. GET  /login         the mailbox owner sees who is asking and where the answer goes
    4. POST /login         address + MCP password + TOTP code  -> one-time code -> redirect to Claude
    5. POST /token         Claude swaps the code (+ PKCE verifier) for access + refresh token
    6. POST /token         later: refresh token -> new pair (old refresh token is now dead)

Security properties (also see SECURITY.md):

- Tokens can only be delivered to allowlisted redirect URIs.
- Every grant needs a human with the authenticator app. TOTP codes are single-use.
- PKCE is mandatory (enforced by the SDK).
- Tokens are random and stored only as SHA-256 hashes; access tokens live 1 h.
- Refresh tokens rotate on every use. Presenting an already-used refresh token
  revokes the whole grant: either the client misbehaves or someone copied the
  token, and in both cases the safe answer is "sign in again".
- A grant ends after N days without use and after an absolute maximum.
"""

from __future__ import annotations

import collections
import json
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

#: The only OAuth scope. Finer permissions (write, send) are per mailbox and
#: set by the admin, not requested by the client - a client cannot ask for more.
SCOPE = "mail"
#: Seconds an authorization code stays valid (it is exchanged within seconds).
CODE_TTL = 300
#: Seconds the owner has to finish the sign-in page.
AUTH_REQUEST_TTL = 600


class RateLimiter:
    """Count failures per key (IP address or account) in a sliding time window.

    This is the first line of defence and reacts instantly. Fail2ban is the
    second one: it reads the LOGIN-FAIL lines and blocks the IP in the firewall.
    The counters live in memory; a restart resets them, Fail2ban's do not.
    """

    def __init__(self, limit: int, window: int):
        self.limit, self.window = limit, window
        self._hits: dict[str, collections.deque] = collections.defaultdict(collections.deque)
        self._lock = threading.Lock()

    def _recent(self, key: str, now: float) -> collections.deque:
        hits = self._hits[key]
        while hits and hits[0] < now - self.window:
            hits.popleft()
        return hits

    def blocked(self, key: str) -> bool:
        with self._lock:
            return len(self._recent(key, time.time())) >= self.limit

    def fail(self, key: str) -> None:
        with self._lock:
            self._recent(key, time.time()).append(time.time())

    def reset(self, key: str) -> None:
        with self._lock:
            self._hits.pop(key, None)


class MailOAuthProvider:
    """Implements the SDK's ``OAuthAuthorizationServerProvider`` protocol."""

    def __init__(self, cfg: Config, store: Store):
        self.cfg = cfg
        self.store = store
        #: RFC 8707 resource indicator. Tokens are bound to this URL and the SDK
        #: refuses tokens that were issued for anything else.
        self.resource = cfg.issuer + "/mcp"
        # An IP gets twice the account budget, so one person mistyping on two
        # accounts is fine while a password-spraying IP still gets stopped.
        self.ip_limiter = RateLimiter(cfg.login_max_failures * 2, cfg.login_window)
        self.acct_limiter = RateLimiter(cfg.login_max_failures, cfg.login_window)

    # --- client registration ---------------------------------------------------
    async def get_client(self, client_id: str) -> OAuthClientInformationFull | None:
        info = self.store.load_client(client_id)
        return OAuthClientInformationFull.model_validate(info) if info else None

    async def register_client(self, client_info: OAuthClientInformationFull) -> None:
        """Accept a client only if *all* of its redirect URIs are allowlisted.

        Registration itself is open (Claude needs Dynamic Client Registration),
        but a client that wants codes delivered anywhere else is refused here.
        """
        uris = [str(u) for u in (client_info.redirect_uris or [])]
        allowed = set(self.cfg.allowed_redirect_uris)
        if not uris or any(u not in allowed for u in uris):
            audit.event("CLIENT-REJECT", reason="redirect_uri_not_allowed", uris=",".join(uris))
            raise RegistrationError("invalid_redirect_uri", "Redirect URI is not on this server's allowlist")
        self.store.save_client(client_info.client_id, client_info.model_dump(mode="json"))
        audit.event("CLIENT-REGISTER", client=client_info.client_id, name=client_info.client_name)

    # --- authorization (steps 2-4) ---------------------------------------------
    async def authorize(self, client: OAuthClientInformationFull, params: AuthorizationParams) -> str:
        """Park a validated authorization request and send the browser to /login.

        The SDK has already checked the client, the redirect URI and the PKCE
        challenge. The request id in the URL is random and only its hash is
        stored, so it doubles as a CSRF token for the sign-in form.
        """
        if params.resource and params.resource.rstrip("/") != self.resource:
            raise AuthorizeError("invalid_target", "Unknown resource")
        scopes = params.scopes or [SCOPE]
        if any(s != SCOPE for s in scopes):
            raise AuthorizeError("invalid_scope", "Only the 'mail' scope exists")
        request_id = new_token()
        data = {
            "state": params.state,
            "scopes": scopes,
            "code_challenge": params.code_challenge,
            "redirect_uri": str(params.redirect_uri),
            "explicit": params.redirect_uri_provided_explicitly,
            "resource": params.resource or self.resource,
        }
        self.store.x("INSERT INTO auth_requests VALUES(?,?,?,?)",
                     (token_hash(request_id), client.client_id, json.dumps(data), int(time.time()) + AUTH_REQUEST_TTL))
        return f"{self.cfg.issuer}/login?req={request_id}"

    def load_auth_request(self, request_id: str) -> tuple[dict, dict] | None:
        """Return ``(params, client_info)`` for a pending sign-in, or ``None`` if expired/unknown."""
        row = self.store.one("SELECT * FROM auth_requests WHERE id=?", (token_hash(request_id or ""),))
        if not row or row["expires"] < time.time():
            return None
        client = self.store.load_client(row["client_id"]) or {}
        return json.loads(row["params"]) | {"client_id": row["client_id"]}, client

    def check_login(self, account: str, password: str, totp: str, ip: str) -> tuple[dict | None, str]:
        """Verify address + MCP password + TOTP code.

        Returns ``(mailbox, "")`` on success or ``(None, error_key)``. The page
        shows the same message for every kind of failure, so it never reveals
        whether an address exists or which factor was wrong; the audit log
        records the real reason for the admin.
        """
        account = (account or "").strip().lower()
        if self.ip_limiter.blocked(ip) or self.acct_limiter.blocked(account):
            audit.event("LOGIN-FAIL", ip=ip, account=account, reason="rate_limited")
            return None, "rate_limited"

        mailbox = self.store.find_mailbox(account)
        password_ok = verify_password(password or "", mailbox["pw_hash"] if mailbox else None)
        # Only look at the TOTP code after the password matched, so the code
        # cannot be probed on its own.
        counter = verify_totp(mailbox["totp_secret"], totp, mailbox["totp_last"]) if (mailbox and password_ok) else None

        if not mailbox or not password_ok or counter is None or not mailbox["enabled"]:
            self.ip_limiter.fail(ip)
            self.acct_limiter.fail(account)
            if not mailbox:
                reason = "unknown"
            elif not password_ok:
                reason = "password"
            elif counter is None:
                reason = "totp"
            else:
                reason = "disabled"
            audit.event("LOGIN-FAIL", ip=ip, account=account, reason=reason)
            return None, "invalid"

        # Burn the TOTP time step so the same code cannot be used again.
        self.store.upsert_mailbox(mailbox["login"], mailbox["email"], totp_last=counter)
        self.acct_limiter.reset(account)
        return mailbox, ""

    def complete_authorization(self, request_id: str, mailbox: dict, ip: str) -> str:
        """Issue a one-time authorization code and return the redirect URL to the client."""
        loaded = self.load_auth_request(request_id)
        if not loaded:
            raise AuthorizeError("invalid_request", "Authorization request expired")
        params, client = loaded
        # The sign-in request is single-use as well.
        self.store.x("DELETE FROM auth_requests WHERE id=?", (token_hash(request_id),))
        code = new_token()
        data = {
            "code": "",  # never stored; filled in on load
            "scopes": params["scopes"],
            "expires_at": time.time() + CODE_TTL,
            "client_id": params["client_id"],
            "code_challenge": params["code_challenge"],
            "redirect_uri": params["redirect_uri"],
            "redirect_uri_provided_explicitly": params["explicit"],
            "resource": params["resource"],
            "subject": mailbox["login"],
            # Extra fields for the grant record (not part of the SDK model):
            "ip": ip,
            "client_name": client.get("client_name"),
        }
        self.store.x("INSERT INTO codes VALUES(?,?,?)", (token_hash(code), json.dumps(data), int(data["expires_at"])))
        audit.event("LOGIN-OK", ip=ip, account=mailbox["login"], client=params["client_id"])
        return construct_redirect_uri(params["redirect_uri"], code=code, state=params["state"])

    # --- token endpoint (steps 5-6) ---------------------------------------------
    async def load_authorization_code(self, client: OAuthClientInformationFull,
                                      authorization_code: str) -> AuthorizationCode | None:
        row = self.store.one("SELECT data FROM codes WHERE code_hash=?", (token_hash(authorization_code),))
        if not row:
            return None
        data = json.loads(row["data"])
        if data["client_id"] != client.client_id or data["expires_at"] < time.time():
            return None
        data["code"] = authorization_code
        return AuthorizationCode.model_validate({k: v for k, v in data.items() if k not in ("ip", "client_name")})

    def _issue_tokens(self, grant_id: str, scopes: list[str]) -> OAuthToken:
        """Create a fresh access/refresh token pair for a grant."""
        access, refresh = new_token(), new_token()
        now = int(time.time())
        grant = self.store.get_grant(grant_id)
        # The refresh token never outlives the grant's absolute maximum.
        refresh_expires = min(now + self.cfg.refresh_idle_days * 86400,
                              grant["created"] + self.cfg.refresh_max_days * 86400)
        self.store.add_token(token_hash(access), "access", grant_id, scopes, now + self.cfg.access_token_ttl)
        self.store.add_token(token_hash(refresh), "refresh", grant_id, scopes, refresh_expires)
        return OAuthToken(access_token=access, token_type="Bearer",  # noqa: S106 - token type, not a secret
                          expires_in=self.cfg.access_token_ttl, refresh_token=refresh, scope=" ".join(scopes))

    async def exchange_authorization_code(self, client: OAuthClientInformationFull,
                                          authorization_code: AuthorizationCode) -> OAuthToken:
        """Turn a code into tokens. The DELETE makes the code single-use, even under races."""
        code_hash = token_hash(authorization_code.code)
        row = self.store.one("SELECT data FROM codes WHERE code_hash=?", (code_hash,))
        deleted = self.store.x("DELETE FROM codes WHERE code_hash=?", (code_hash,))
        if not row or deleted.rowcount != 1:
            raise TokenError("invalid_grant", "Authorization code already used")
        data = json.loads(row["data"])
        grant_id = new_token(16)
        self.store.create_grant(grant_id, authorization_code.subject, client.client_id,
                                data.get("client_name"), data.get("ip"))
        audit.event("GRANT-NEW", account=authorization_code.subject, grant=grant_id[:8], client=client.client_id)
        return self._issue_tokens(grant_id, authorization_code.scopes)

    def _valid_grant(self, grant_id: str) -> dict | None:
        """The grant if it is still usable: not revoked, not idle/too old, mailbox still enabled."""
        grant = self.store.get_grant(grant_id)
        if not grant or grant["revoked"]:
            return None
        now = time.time()
        if now - grant["last_used"] > self.cfg.refresh_idle_days * 86400:
            return None
        if now - grant["created"] > self.cfg.refresh_max_days * 86400:
            return None
        mailbox = self.store.get_mailbox(grant["login"])
        if not mailbox or not mailbox["enabled"]:
            return None
        return grant

    async def load_refresh_token(self, client: OAuthClientInformationFull, refresh_token: str) -> RefreshToken | None:
        token = self.store.get_token(token_hash(refresh_token), "refresh")
        if not token:
            return None
        grant = self.store.get_grant(token["grant_id"])
        if not grant or grant["client_id"] != client.client_id:
            return None
        if token["used"]:
            # A rotated refresh token came back: someone holds a copy. End the connection.
            self.store.revoke_grants(gid=grant["id"])
            audit.event("GRANT-REVOKE", account=grant["login"], grant=grant["id"][:8], reason="refresh_token_reuse")
            return None
        if token["expires"] < time.time() or not self._valid_grant(grant["id"]):
            return None
        return RefreshToken(token=refresh_token, client_id=client.client_id, scopes=token["scopes"].split(),
                            expires_at=token["expires"], resource=self.resource, subject=grant["login"])

    async def exchange_refresh_token(self, client: OAuthClientInformationFull, refresh_token: RefreshToken,
                                     scopes: list[str]) -> OAuthToken:
        """Rotate: mark the old refresh token used and hand out a new pair."""
        thash = token_hash(refresh_token.token)
        token = self.store.get_token(thash, "refresh")
        if not token or not self.store.mark_token_used(thash):
            raise TokenError("invalid_grant", "Refresh token already used")
        # Keep the used token around for a week so a replay can still be
        # detected (see load_refresh_token); cleanup() removes it afterwards.
        self.store.x("UPDATE tokens SET expires=? WHERE token_hash=?", (int(time.time()) + 7 * 86400, thash))
        self.store.touch_grant(token["grant_id"])
        return self._issue_tokens(token["grant_id"], scopes or refresh_token.scopes)

    # --- resource server ----------------------------------------------------------
    async def load_access_token(self, token: str) -> AccessToken | None:
        """Called by the SDK's bearer middleware on every MCP request."""
        row = self.store.get_token(token_hash(token), "access")
        if not row or row["expires"] < time.time():
            return None
        grant = self._valid_grant(row["grant_id"])
        if not grant:
            return None
        self.store.touch_grant(grant["id"])
        # `subject` carries the mailbox login; the tools read it from here.
        return AccessToken(token=token, client_id=grant["client_id"], scopes=row["scopes"].split(),
                           expires_at=row["expires"], resource=self.resource, subject=grant["login"],
                           claims={"iss": self.cfg.issuer, "grant": grant["id"]})

    async def revoke_token(self, token: Any) -> None:
        """RFC 7009 revocation: revoking either token ends the whole grant."""
        for kind in ("access", "refresh"):
            row = self.store.get_token(token_hash(token.token), kind)
            if row:
                self.store.revoke_grants(gid=row["grant_id"])
                audit.event("GRANT-REVOKE", grant=row["grant_id"][:8], reason="client_revoke")
                return

    async def exchange_identity_assertion(self, client, params):  # pragma: no cover
        """Enterprise ID-JAG grants (SEP-990) are not offered."""
        raise TokenError("unsupported_grant_type", "Not supported")
