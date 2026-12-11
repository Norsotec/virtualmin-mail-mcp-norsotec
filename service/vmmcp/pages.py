"""Human-facing pages: OAuth login and send confirmation.

These pages are the only place where access is granted or a mail is released,
and both require the TOTP code from the mailbox owner's authenticator app.
An AI agent holding an MCP token cannot complete them on its own.
"""

from __future__ import annotations

import email.utils
import hashlib
import html
import json
import time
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

T = {
    "de": {
        "title": "Mail-Zugriff für KI-Assistent",
        "intro": "<b>{client}</b> möchte Zugriff auf ein Postfach. Die Antwort geht an <b>{host}</b>.",
        "warn": "Nur bestätigen, wenn du gerade <b>selbst</b> den Connector verbindest. Diesen Link niemals von jemand anderem annehmen.",
        "account": "E-Mail-Adresse", "password": "MCP-Passwort", "totp": "Code aus der Authenticator-App",
        "submit": "Zugriff erlauben", "invalid": "Anmeldung fehlgeschlagen.",
        "rate_limited": "Zu viele Fehlversuche. Bitte später erneut versuchen.",
        "expired": "Diese Anfrage ist abgelaufen. Bitte im KI-Assistenten neu verbinden.",
        "c_title": "E-Mail freigeben", "c_intro": "Der KI-Assistent möchte diese E-Mail senden:",
        "to": "An", "cc": "Cc", "subject": "Betreff", "send": "Senden", "reject": "Ablehnen",
        "changed": "Der Entwurf wurde nach der Anfrage verändert. Nicht gesendet.",
        "sent": "Gesendet.", "rejected": "Abgelehnt, nichts gesendet.", "gone": "Diese Freigabe ist nicht mehr gültig.",
    },
    "en": {
        "title": "Mail access for AI assistant",
        "intro": "<b>{client}</b> requests access to a mailbox. The answer goes to <b>{host}</b>.",
        "warn": "Only approve if <b>you</b> are connecting the connector right now. Never accept this link from someone else.",
        "account": "Email address", "password": "MCP password", "totp": "Authenticator app code",
        "submit": "Allow access", "invalid": "Sign-in failed.",
        "rate_limited": "Too many failed attempts. Please try again later.",
        "expired": "This request has expired. Please reconnect from the AI assistant.",
        "c_title": "Release email", "c_intro": "The AI assistant wants to send this email:",
        "to": "To", "cc": "Cc", "subject": "Subject", "send": "Send", "reject": "Reject",
        "changed": "The draft changed after the request. Not sent.",
        "sent": "Sent.", "rejected": "Rejected, nothing was sent.", "gone": "This release is no longer valid.",
    },
}

CSS = """body{font-family:system-ui,sans-serif;max-width:34rem;margin:2rem auto;padding:0 1rem;color:#1b1b1b}
h1{font-size:1.3rem}label{display:block;margin:.8rem 0 .2rem;font-weight:600}
input{width:100%;box-sizing:border-box;padding:.7rem;font-size:1rem;border:1px solid #999;border-radius:6px}
button{margin-top:1rem;padding:.8rem 1.2rem;font-size:1rem;border:0;border-radius:6px;background:#1d4ed8;color:#fff}
button.sec{background:#6b7280}.warn{background:#fef3c7;padding:.7rem;border-radius:6px}
.err{background:#fee2e2;padding:.7rem;border-radius:6px}pre{white-space:pre-wrap;background:#f3f4f6;padding:.7rem;border-radius:6px;max-height:50vh;overflow:auto}
dt{font-weight:600}dd{margin:0 0 .5rem 0}"""


def lang(request: Request) -> dict:
    al = request.headers.get("accept-language", "")
    return T["de"] if al.lower().startswith("de") else T["en"]


def client_ip(request: Request, cfg: Config) -> str:
    peer = request.client.host if request.client else "unknown"
    if peer in cfg.trusted_proxies:
        xff = request.headers.get("x-forwarded-for")
        if xff:
            return xff.split(",")[-1].strip()
    return peer


def page(cfg: Config, title: str, body: str, status: int = 200) -> HTMLResponse:
    origins = " ".join(sorted({f"{urlparse(u).scheme}://{urlparse(u).netloc}" for u in cfg.allowed_redirect_uris}))
    doc = f"<!doctype html><html><head><meta charset=utf-8><meta name=viewport content='width=device-width,initial-scale=1'>" \
          f"<meta name=robots content=noindex><title>{html.escape(title)}</title><style>{CSS}</style></head><body>{body}</body></html>"
    return HTMLResponse(doc, status_code=status, headers={
        "Content-Security-Policy": f"default-src 'none'; style-src 'unsafe-inline'; form-action 'self' {origins}; frame-ancestors 'none'; base-uri 'none'",
        "X-Frame-Options": "DENY",
        "Referrer-Policy": "no-referrer",
        "Cache-Control": "no-store",
        "X-Content-Type-Options": "nosniff",
    })


def e(s: object) -> str:
    return html.escape(str(s or ""))


class Pages:
    def __init__(self, cfg: Config, store: Store, provider: MailOAuthProvider):
        self.cfg, self.store, self.provider = cfg, store, provider

    # --- OAuth login ------------------------------------------------------
    def _login_form(self, request: Request, rid: str, error: str = "", account: str = "") -> HTMLResponse:
        t = lang(request)
        loaded = self.provider.load_auth_request(rid)
        if not loaded:
            return page(self.cfg, t["title"], f"<h1>{t['title']}</h1><p class=err>{t['expired']}</p>", 400)
        params, client = loaded
        host = urlparse(params["redirect_uri"]).netloc
        name = client.get("client_name") or params["client_id"]
        err = f"<p class=err>{t[error]}</p>" if error else ""
        body = f"""<h1>{t['title']}</h1><p>{t['intro'].format(client=e(name), host=e(host))}</p>
<p class=warn>{t['warn']}</p>{err}
<form method=post action="/login"><input type=hidden name=req value="{e(rid)}">
<label for=a>{t['account']}</label><input id=a name=account type=email autocomplete=username required value="{e(account)}">
<label for=p>{t['password']}</label><input id=p name=password type=password autocomplete=current-password required>
<label for=t>{t['totp']}</label><input id=t name=totp inputmode=numeric autocomplete=one-time-code pattern="[0-9 ]{{6,7}}" required>
<button type=submit>{t['submit']}</button></form>"""
        return page(self.cfg, t["title"], body, 401 if error else 200)

    async def login(self, request: Request) -> Response:
        if request.method == "GET":
            return self._login_form(request, request.query_params.get("req", ""))
        form = await request.form()
        rid = str(form.get("req", ""))
        if not self.provider.load_auth_request(rid):
            return self._login_form(request, rid)
        ip = client_ip(request, self.cfg)
        mb, err = await anyio.to_thread.run_sync(
            self.provider.check_login, str(form.get("account", "")), str(form.get("password", "")), str(form.get("totp", "")), ip)
        if not mb:
            return self._login_form(request, rid, err, str(form.get("account", "")))
        return RedirectResponse(self.provider.complete_authorization(rid, mb, ip), status_code=302)

    # --- send confirmation ---------------------------------------------------
    @staticmethod
    def draft_fingerprint(msg) -> str:
        parts = [str(msg.get(h) or "") for h in ("From", "To", "Cc", "Bcc", "Subject")]
        body = msg.get_body(preferencelist=("plain",))
        parts.append(body.get_content() if body else "")
        return hashlib.sha256("\x00".join(parts).encode()).hexdigest()

    def create_pending(self, login: str, draft_uid: int, msg) -> str:
        tok = new_token()
        summary = {"to": str(msg.get("To") or ""), "cc": str(msg.get("Cc") or ""), "subject": str(msg.get("Subject") or ""),
                   "fp": self.draft_fingerprint(msg)}
        now = int(time.time())
        self.store.x("INSERT INTO pending_sends VALUES(?,?,?,?,?,?, 'pending')",
                     (token_hash(tok), login, draft_uid, json.dumps(summary), now, now + self.cfg.send_confirm_ttl))
        return tok

    def _pending(self, tok: str) -> dict | None:
        row = self.store.one("SELECT * FROM pending_sends WHERE id=?", (token_hash(tok),))
        if not row or row["status"] != "pending" or row["expires"] < time.time():
            return None
        return row

    async def confirm(self, request: Request) -> Response:
        t = lang(request)
        tok = request.path_params["token"]
        row = self._pending(tok)
        if not row:
            return page(self.cfg, t["c_title"], f"<h1>{t['c_title']}</h1><p class=err>{t['gone']}</p>", 404)
        mb = self.store.get_mailbox(row["login"])
        if not mb or not mb["enabled"] or mb["send_mode"] != "confirm":
            return page(self.cfg, t["c_title"], f"<h1>{t['c_title']}</h1><p class=err>{t['gone']}</p>", 403)
        summary = json.loads(row["summary"])

        def load():
            with open_mailbox(self.cfg, row["login"]) as box:
                return box.load_draft(row["draft_uid"])

        try:
            msg = await anyio.to_thread.run_sync(load)
        except MailError:
            return page(self.cfg, t["c_title"], f"<h1>{t['c_title']}</h1><p class=err>{t['gone']}</p>", 404)
        if self.draft_fingerprint(msg) != summary["fp"]:
            self.store.x("UPDATE pending_sends SET status='rejected' WHERE id=?", (row["id"],))
            audit.event("SEND-BLOCKED", account=row["login"], reason="draft_changed")
            return page(self.cfg, t["c_title"], f"<h1>{t['c_title']}</h1><p class=err>{t['changed']}</p>", 409)

        error = ""
        if request.method == "POST":
            form = await request.form()
            ip = client_ip(request, self.cfg)
            if form.get("action") == "reject":
                self.store.x("UPDATE pending_sends SET status='rejected' WHERE id=?", (row["id"],))
                audit.event("SEND-REJECT", account=row["login"], ip=ip)
                return page(self.cfg, t["c_title"], f"<h1>{t['c_title']}</h1><p>{t['rejected']}</p>")
            if self.provider.acct_limiter.blocked("send:" + row["login"]):
                error = t["rate_limited"]
            else:
                counter = verify_totp(mb["totp_secret"], str(form.get("totp", "")), mb["totp_last"])
                if counter is None:
                    self.provider.acct_limiter.fail("send:" + row["login"])
                    audit.event("LOGIN-FAIL", ip=ip, account=row["login"], reason="send_totp")
                    error = t["invalid"]
                else:
                    self.store.upsert_mailbox(mb["login"], mb["email"], totp_last=counter)
                    cur = self.store.x("UPDATE pending_sends SET status='sent' WHERE id=? AND status='pending'", (row["id"],))
                    if cur.rowcount != 1:
                        return page(self.cfg, t["c_title"], f"<p class=err>{t['gone']}</p>", 409)

                    def send():
                        with open_mailbox(self.cfg, row["login"]) as box:
                            return box.send_draft(row["draft_uid"], mb["email"])
                    try:
                        res = await anyio.to_thread.run_sync(send)
                    except MailError as ex:
                        self.store.x("UPDATE pending_sends SET status='pending' WHERE id=?", (row["id"],))
                        return page(self.cfg, t["c_title"], f"<p class=err>{e(ex)}</p>", 500)
                    audit.event("SEND-OK", account=row["login"], ip=ip, rcpts=len(res["sent_to"]), mode="confirm")
                    return page(self.cfg, t["c_title"], f"<h1>{t['c_title']}</h1><p>{t['sent']}</p>")

        body_part = msg.get_body(preferencelist=("plain",))
        text = body_part.get_content() if body_part else ""
        bcc = str(msg.get("Bcc") or "")
        rows = f"<dt>{t['to']}</dt><dd>{e(msg.get('To'))}</dd>"
        if msg.get("Cc"):
            rows += f"<dt>{t['cc']}</dt><dd>{e(msg.get('Cc'))}</dd>"
        if bcc:
            rows += f"<dt>Bcc</dt><dd>{e(bcc)}</dd>"
        rows += f"<dt>{t['subject']}</dt><dd>{e(msg.get('Subject'))}</dd>"
        err = f"<p class=err>{e(error)}</p>" if error else ""
        body = f"""<h1>{t['c_title']}</h1><p>{t['c_intro']}</p><dl>{rows}</dl><pre>{e(text)}</pre>{err}
<form method=post><label for=t>{t['totp']}</label>
<input id=t name=totp inputmode=numeric autocomplete=one-time-code pattern="[0-9 ]{{6,7}}">
<button type=submit name=action value=send>{t['send']}</button>
<button type=submit name=action value=reject class=sec formnovalidate>{t['reject']}</button></form>"""
        return page(self.cfg, t["c_title"], body, 401 if error else 200)


def parse_addresses(values: list[str]) -> list[str]:
    out = []
    for _, addr in email.utils.getaddresses(values):
        if addr and "@" in addr:
            out.append(addr)
    return out
