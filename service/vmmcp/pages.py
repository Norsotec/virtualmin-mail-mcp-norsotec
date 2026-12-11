"""The two pages a human sees: the OAuth sign-in and the send confirmation.

These are the only places where access is granted or an email is released, and
both need a fresh code from the owner's authenticator app. An AI agent holding
an MCP token cannot get past either page on its own - that is the point.

The pages are plain server-rendered HTML with no JavaScript, styled inline,
and served with a strict Content-Security-Policy. They are built for phones.
"""

from __future__ import annotations

import email.utils
import hashlib
import html
import json
import time
from email.message import EmailMessage
from urllib.parse import urlparse

import anyio
from starlette.requests import Request
from starlette.responses import HTMLResponse, RedirectResponse, Response

from . import audit
from .auth import MailOAuthProvider
from .config import Config
from .crypto import new_token, token_hash, verify_totp
from .mail import MailError, open_mailbox
from .store import Store

# UI strings. The language follows the browser's Accept-Language header.
TEXTS = {
    "de": {
        "title": "Mail-Zugriff für KI-Assistent",
        "intro": "<b>{client}</b> möchte Zugriff auf ein Postfach. Die Antwort geht an <b>{host}</b>.",
        "warn": "Nur bestätigen, wenn du gerade <b>selbst</b> den Connector verbindest. "
                "Diesen Link niemals von jemand anderem annehmen.",
        "account": "E-Mail-Adresse", "password": "MCP-Passwort", "totp": "Code aus der Authenticator-App",
        "submit": "Zugriff erlauben", "invalid": "Anmeldung fehlgeschlagen.",
        "rate_limited": "Zu viele Fehlversuche. Bitte später erneut versuchen.",
        "expired": "Diese Anfrage ist abgelaufen. Bitte im KI-Assistenten neu verbinden.",
        "c_title": "E-Mail freigeben", "c_intro": "Der KI-Assistent möchte diese E-Mail senden:",
        "to": "An", "cc": "Cc", "subject": "Betreff", "send": "Senden", "reject": "Ablehnen",
        "changed": "Der Entwurf wurde nach der Anfrage verändert. Nicht gesendet.",
        "sent": "Gesendet.", "partly": "Gesendet, aber diese Empfänger wurden abgelehnt:",
        "rejected": "Abgelehnt, nichts gesendet.", "gone": "Diese Freigabe ist nicht mehr gültig.",
    },
    "en": {
        "title": "Mail access for AI assistant",
        "intro": "<b>{client}</b> requests access to a mailbox. The answer goes to <b>{host}</b>.",
        "warn": "Only approve if <b>you</b> are connecting the connector right now. "
                "Never accept this link from someone else.",
        "account": "Email address", "password": "MCP password", "totp": "Authenticator app code",
        "submit": "Allow access", "invalid": "Sign-in failed.",
        "rate_limited": "Too many failed attempts. Please try again later.",
        "expired": "This request has expired. Please reconnect from the AI assistant.",
        "c_title": "Release email", "c_intro": "The AI assistant wants to send this email:",
        "to": "To", "cc": "Cc", "subject": "Subject", "send": "Send", "reject": "Reject",
        "changed": "The draft changed after the request. Not sent.",
        "sent": "Sent.", "partly": "Sent, but these recipients were refused:",
        "rejected": "Rejected, nothing was sent.", "gone": "This release is no longer valid.",
    },
}

CSS = """body{font-family:system-ui,sans-serif;max-width:34rem;margin:2rem auto;padding:0 1rem;color:#1b1b1b}
h1{font-size:1.3rem}label{display:block;margin:.8rem 0 .2rem;font-weight:600}
input{width:100%;box-sizing:border-box;padding:.7rem;font-size:1rem;border:1px solid #999;border-radius:6px}
button{margin-top:1rem;padding:.8rem 1.2rem;font-size:1rem;border:0;border-radius:6px;background:#1d4ed8;color:#fff}
button.sec{background:#6b7280}.warn{background:#fef3c7;padding:.7rem;border-radius:6px}
.err{background:#fee2e2;padding:.7rem;border-radius:6px}
pre{white-space:pre-wrap;background:#f3f4f6;padding:.7rem;border-radius:6px;max-height:50vh;overflow:auto}
dt{font-weight:600}dd{margin:0 0 .5rem 0}"""


def texts_for(request: Request) -> dict:
    """German if the browser prefers German, English otherwise."""
    return TEXTS["de"] if request.headers.get("accept-language", "").lower().startswith("de") else TEXTS["en"]


def client_ip(request: Request, cfg: Config) -> str:
    """The real client IP, taking the reverse proxy into account.

    ``X-Forwarded-For`` is only believed when the request comes from a trusted
    proxy (Apache on localhost). We take the *last* entry: that is the one our
    own proxy appended; earlier entries are whatever the client claimed.
    """
    peer = request.client.host if request.client else "unknown"
    if peer in cfg.trusted_proxies:
        forwarded = request.headers.get("x-forwarded-for")
        if forwarded:
            return forwarded.split(",")[-1].strip()
    return peer


def page(cfg: Config, title: str, body: str, status: int = 200) -> HTMLResponse:
    """Wrap a body in a full HTML document with hardened response headers."""
    # form-action must also allow the client's origin: the sign-in form posts
    # to us, and we answer with a redirect to Claude, which CSP checks too.
    origins = " ".join(sorted({f"{urlparse(u).scheme}://{urlparse(u).netloc}" for u in cfg.allowed_redirect_uris}))
    document = (
        "<!doctype html><html><head><meta charset=utf-8>"
        "<meta name=viewport content='width=device-width,initial-scale=1'>"
        f"<meta name=robots content=noindex><title>{html.escape(title)}</title><style>{CSS}</style></head>"
        f"<body>{body}</body></html>"
    )
    return HTMLResponse(document, status_code=status, headers={
        # No scripts at all; inline styles only; may not be framed (clickjacking).
        "Content-Security-Policy": (f"default-src 'none'; style-src 'unsafe-inline'; form-action 'self' {origins}; "
                                    "frame-ancestors 'none'; base-uri 'none'"),
        "X-Frame-Options": "DENY",
        "Referrer-Policy": "no-referrer",  # the request id in the URL must not leak
        "Cache-Control": "no-store",
        "X-Content-Type-Options": "nosniff",
    })


def esc(value: object) -> str:
    """HTML-escape anything (``None`` becomes an empty string)."""
    return html.escape(str(value or ""))


def parse_addresses(values: list[str]) -> list[str]:
    """Extract bare email addresses from header-style strings ("Name <a@b>")."""
    return [addr for _, addr in email.utils.getaddresses(values) if addr and "@" in addr]


class Pages:
    """Request handlers for ``/login`` and ``/confirm/<token>``."""

    def __init__(self, cfg: Config, store: Store, provider: MailOAuthProvider):
        self.cfg, self.store, self.provider = cfg, store, provider

    # --- OAuth sign-in -------------------------------------------------------------
    def _login_form(self, request: Request, request_id: str, error: str = "", account: str = "") -> HTMLResponse:
        t = texts_for(request)
        loaded = self.provider.load_auth_request(request_id)
        if not loaded:
            return page(self.cfg, t["title"], f"<h1>{t['title']}</h1><p class=err>{t['expired']}</p>", 400)
        params, client = loaded
        # Show where the answer will go, so a person can spot a request that
        # does not come from the AI assistant they are using.
        host = urlparse(params["redirect_uri"]).netloc
        name = client.get("client_name") or params["client_id"]
        error_html = f"<p class=err>{t[error]}</p>" if error else ""
        body = f"""<h1>{t['title']}</h1><p>{t['intro'].format(client=esc(name), host=esc(host))}</p>
<p class=warn>{t['warn']}</p>{error_html}
<form method=post action="/login"><input type=hidden name=req value="{esc(request_id)}">
<label for=a>{t['account']}</label><input id=a name=account type=email autocomplete=username required value="{esc(account)}">
<label for=p>{t['password']}</label><input id=p name=password type=password autocomplete=current-password required>
<label for=t>{t['totp']}</label><input id=t name=totp inputmode=numeric autocomplete=one-time-code pattern="[0-9 ]{{6,7}}" required>
<button type=submit>{t['submit']}</button></form>"""
        return page(self.cfg, t["title"], body, 401 if error else 200)

    async def login(self, request: Request) -> Response:
        """GET shows the form, POST checks it and redirects back to the client."""
        if request.method == "GET":
            return self._login_form(request, request.query_params.get("req", ""))
        form = await request.form()
        request_id = str(form.get("req", ""))
        if not self.provider.load_auth_request(request_id):
            return self._login_form(request, request_id)
        ip = client_ip(request, self.cfg)
        # scrypt takes ~100 ms; run it off the event loop.
        mailbox, error = await anyio.to_thread.run_sync(
            self.provider.check_login, str(form.get("account", "")), str(form.get("password", "")),
            str(form.get("totp", "")), ip)
        if not mailbox:
            return self._login_form(request, request_id, error, str(form.get("account", "")))
        return RedirectResponse(self.provider.complete_authorization(request_id, mailbox, ip), status_code=302)

    # --- send confirmation ---------------------------------------------------------
    @staticmethod
    def draft_fingerprint(msg: EmailMessage) -> str:
        """Hash of everything that matters in a draft: sender, recipients, subject, text.

        Taken when the AI asks to send and compared again when the owner
        confirms. If the draft was edited in between (by the AI or anyone else),
        the confirmation is refused - the owner only ever releases what they saw.
        """
        parts = [str(msg.get(h) or "") for h in ("From", "To", "Cc", "Bcc", "Subject")]
        body = msg.get_body(preferencelist=("plain",))
        parts.append(body.get_content() if body else "")
        return hashlib.sha256("\x00".join(parts).encode()).hexdigest()

    def create_pending(self, login: str, draft_uid: int, msg: EmailMessage) -> str:
        """Record a send request and return the secret token for its confirmation link."""
        token = new_token()
        summary = {"to": str(msg.get("To") or ""), "cc": str(msg.get("Cc") or ""),
                   "subject": str(msg.get("Subject") or ""), "fp": self.draft_fingerprint(msg)}
        now = int(time.time())
        self.store.x("INSERT INTO pending_sends VALUES(?,?,?,?,?,?, 'pending')",
                     (token_hash(token), login, draft_uid, json.dumps(summary), now, now + self.cfg.send_confirm_ttl))
        return token

    def _pending(self, token: str) -> dict | None:
        row = self.store.one("SELECT * FROM pending_sends WHERE id=?", (token_hash(token),))
        if not row or row["status"] != "pending" or row["expires"] < time.time():
            return None
        return row

    async def confirm(self, request: Request) -> Response:
        """Show a pending email in full and send it only after a fresh TOTP code.

        The link itself is not enough: whoever has it (including the AI that
        created it) still needs the owner's authenticator. That also makes a
        separate CSRF token unnecessary.
        """
        t = texts_for(request)
        token = request.path_params["token"]

        def fail(message: str, status: int) -> HTMLResponse:
            return page(self.cfg, t["c_title"], f"<h1>{t['c_title']}</h1><p class=err>{message}</p>", status)

        row = self._pending(token)
        if not row:
            return fail(t["gone"], 404)
        mailbox = self.store.get_mailbox(row["login"])
        if not mailbox or not mailbox["enabled"] or mailbox["send_mode"] != "confirm":
            return fail(t["gone"], 403)  # the admin changed the mode in the meantime
        summary = json.loads(row["summary"])

        def load_draft() -> EmailMessage:
            with open_mailbox(self.cfg, row["login"]) as box:
                return box.load_draft(row["draft_uid"])

        try:
            msg = await anyio.to_thread.run_sync(load_draft)
        except MailError:
            return fail(t["gone"], 404)  # draft deleted in the meantime
        if self.draft_fingerprint(msg) != summary["fp"]:
            self.store.x("UPDATE pending_sends SET status='rejected' WHERE id=?", (row["id"],))
            audit.event("SEND-BLOCKED", account=row["login"], reason="draft_changed")
            return fail(t["changed"], 409)

        error = ""
        if request.method == "POST":
            form = await request.form()
            ip = client_ip(request, self.cfg)
            if form.get("action") == "reject":
                self.store.x("UPDATE pending_sends SET status='rejected' WHERE id=?", (row["id"],))
                audit.event("SEND-REJECT", account=row["login"], ip=ip)
                return page(self.cfg, t["c_title"], f"<h1>{t['c_title']}</h1><p>{t['rejected']}</p>")

            limiter_key = "send:" + row["login"]
            counter = None
            if self.provider.acct_limiter.blocked(limiter_key):
                error = t["rate_limited"]
            else:
                counter = verify_totp(mailbox["totp_secret"], str(form.get("totp", "")), mailbox["totp_last"])
                if counter is None:
                    self.provider.acct_limiter.fail(limiter_key)
                    audit.event("LOGIN-FAIL", ip=ip, account=row["login"], reason="send_totp")
                    error = t["invalid"]

            if counter is not None:
                self.store.upsert_mailbox(mailbox["login"], mailbox["email"], totp_last=counter)
                # Claim the request atomically, so a double-tap cannot send twice.
                claimed = self.store.x("UPDATE pending_sends SET status='sent' WHERE id=? AND status='pending'",
                                       (row["id"],))
                if claimed.rowcount != 1:
                    return fail(t["gone"], 409)

                def send() -> dict:
                    with open_mailbox(self.cfg, row["login"]) as box:
                        return box.send_draft(row["draft_uid"], mailbox["email"])

                try:
                    result = await anyio.to_thread.run_sync(send)
                except MailError as ex:
                    # Nothing went out (send_draft only raises before delivery): allow a retry.
                    self.store.x("UPDATE pending_sends SET status='pending' WHERE id=?", (row["id"],))
                    return fail(esc(ex), 500)
                audit.event("SEND-OK", account=row["login"], ip=ip, rcpts=len(result["sent_to"]), mode="confirm")
                done = t["sent"]
                if result["refused"]:
                    done = f"{t['partly']} {esc(', '.join(result['refused']))}"
                return page(self.cfg, t["c_title"], f"<h1>{t['c_title']}</h1><p>{done}</p>")

        # Show exactly what will be sent, Bcc included.
        body_part = msg.get_body(preferencelist=("plain",))
        text = body_part.get_content() if body_part else ""
        rows = f"<dt>{t['to']}</dt><dd>{esc(msg.get('To'))}</dd>"
        if msg.get("Cc"):
            rows += f"<dt>{t['cc']}</dt><dd>{esc(msg.get('Cc'))}</dd>"
        if msg.get("Bcc"):
            rows += f"<dt>Bcc</dt><dd>{esc(msg.get('Bcc'))}</dd>"
        rows += f"<dt>{t['subject']}</dt><dd>{esc(msg.get('Subject'))}</dd>"
        error_html = f"<p class=err>{esc(error)}</p>" if error else ""
        body = f"""<h1>{t['c_title']}</h1><p>{t['c_intro']}</p><dl>{rows}</dl><pre>{esc(text)}</pre>{error_html}
<form method=post><label for=t>{t['totp']}</label>
<input id=t name=totp inputmode=numeric autocomplete=one-time-code pattern="[0-9 ]{{6,7}}">
<button type=submit name=action value=send>{t['send']}</button>
<button type=submit name=action value=reject class=sec formnovalidate>{t['reject']}</button></form>"""
        return page(self.cfg, t["c_title"], body, 401 if error else 200)
