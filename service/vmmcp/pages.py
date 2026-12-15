"""The two pages a human sees: the OAuth sign-in and the send confirmation.

These are the only places where access is granted or an email is released, and
both need a fresh code from the owner's authenticator app. An AI agent holding
an MCP token cannot get past either page on its own - that is the point.

The pages are plain server-rendered HTML with no JavaScript, styled inline,
and served with a strict Content-Security-Policy. They are built for phones
first (large touch targets, one-time-code autofill, sticky send buttons,
dark mode) and need no external fonts, images or scripts.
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
        "title": "Mail-Zugriff erlauben", "brand": "Mail MCP",
        "intro": "<b>{client}</b> möchte auf ein Postfach zugreifen.",
        "goes_to": "Antwort geht an", "requester": "Anfragende App",
        "warn": "Nur bestätigen, wenn du gerade <b>selbst</b> den Connector verbindest. "
                "Diesen Link niemals von jemand anderem annehmen.",
        "account": "E-Mail-Adresse", "password": "MCP-Passwort", "totp": "Code aus der Authenticator-App",
        "totp_hint": "6 Ziffern", "submit": "Zugriff erlauben", "invalid": "Anmeldung fehlgeschlagen. Bitte prüfe deine Eingaben.",
        "rate_limited": "Zu viele Fehlversuche. Bitte später erneut versuchen.",
        "expired": "Diese Anfrage ist abgelaufen. Bitte im KI-Assistenten neu verbinden.",
        "c_title": "E-Mail freigeben", "c_intro": "Der KI-Assistent möchte diese E-Mail in deinem Namen senden.",
        "from": "Von", "to": "An", "cc": "Cc", "subject": "Betreff", "attachments": "Anhänge",
        "no_subject": "(kein Betreff)", "send": "Senden", "reject": "Ablehnen",
        "confirm_hint": "Zum Senden den aktuellen Code aus deiner Authenticator-App eingeben.",
        "changed": "Der Entwurf wurde nach der Anfrage verändert. Nichts wurde gesendet.",
        "sent": "Gesendet", "sent_text": "Die E-Mail ist unterwegs.",
        "partly": "Gesendet, aber diese Empfänger wurden abgelehnt:",
        "rejected": "Abgelehnt", "rejected_text": "Nichts wurde gesendet.",
        "gone": "Diese Freigabe ist nicht mehr gültig.", "error": "Nicht möglich",
        "close": "Du kannst dieses Fenster jetzt schließen.", "secured": "Geschützt durch Passwort und Authenticator-Code",
    },
    "en": {
        "title": "Allow mail access", "brand": "Mail MCP",
        "intro": "<b>{client}</b> wants to access a mailbox.",
        "goes_to": "Answer goes to", "requester": "Requesting app",
        "warn": "Only approve if <b>you</b> are connecting the connector right now. "
                "Never accept this link from someone else.",
        "account": "Email address", "password": "MCP password", "totp": "Authenticator app code",
        "totp_hint": "6 digits", "submit": "Allow access", "invalid": "Sign-in failed. Please check your input.",
        "rate_limited": "Too many failed attempts. Please try again later.",
        "expired": "This request has expired. Please reconnect from the AI assistant.",
        "c_title": "Release email", "c_intro": "The AI assistant wants to send this email on your behalf.",
        "from": "From", "to": "To", "cc": "Cc", "subject": "Subject", "attachments": "Attachments",
        "no_subject": "(no subject)", "send": "Send", "reject": "Reject",
        "confirm_hint": "Enter the current code from your authenticator app to send.",
        "changed": "The draft changed after the request. Nothing was sent.",
        "sent": "Sent", "sent_text": "The email is on its way.",
        "partly": "Sent, but these recipients were refused:",
        "rejected": "Rejected", "rejected_text": "Nothing was sent.",
        "gone": "This release is no longer valid.", "error": "Not possible",
        "close": "You can close this window now.", "secured": "Protected by password and authenticator code",
    },
}

# Inline SVG icons (no external requests; the CSP allows none).
ICONS = {
    "lock": '<path d="M7 11V8a5 5 0 0 1 10 0v3"/><rect x="4" y="11" width="16" height="10" rx="2.5"/>'
            '<circle cx="12" cy="16" r="1.4"/>',
    "mail": '<rect x="3" y="5" width="18" height="14" rx="2.5"/><path d="m4 7 8 6 8-6"/>',
    "check": '<circle cx="12" cy="12" r="9"/><path d="m8 12.5 2.7 2.7L16.5 9.5"/>',
    "x": '<circle cx="12" cy="12" r="9"/><path d="m9 9 6 6m0-6-6 6"/>',
    "alert": '<path d="M12 3 2.5 20h19L12 3z"/><path d="M12 10v4.5"/><circle cx="12" cy="17.3" r=".6"/>',
    "clip": '<path d="m20 11.5-8.2 8.2a5 5 0 0 1-7.1-7.1l8.5-8.5a3.3 3.3 0 0 1 4.7 4.7l-8.5 8.5a1.7 1.7 0 0 1-2.4-2.4l7.8-7.8"/>',
    "shield": '<path d="M12 3 4.5 6v5.5c0 4.6 3.2 8.4 7.5 9.5 4.3-1.1 7.5-4.9 7.5-9.5V6L12 3z"/>',
}


def icon(name: str, cls: str = "ic") -> str:
    return (f'<svg class="{cls}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" '
            f'stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">{ICONS[name]}</svg>')


CSS = """:root{--bg:#eef1f7;--card:#fff;--text:#121826;--muted:#5d6678;--line:#e3e7ef;--field:#f7f8fb;
--accent:#2453e6;--accent2:#5b3fe0;--ok:#11875d;--okbg:#e5f6ee;--bad:#c62f3a;--badbg:#fdecee;--warn:#8a5a00;
--warnbg:#fff5dc;--shadow:0 1px 2px rgba(16,24,40,.06),0 12px 32px rgba(16,24,40,.10)}
@media (prefers-color-scheme:dark){:root{--bg:#0d1017;--card:#161b25;--text:#e8ecf3;--muted:#9aa4b6;--line:#283041;
--field:#1d2330;--accent:#5b82ff;--accent2:#8b6cff;--ok:#3ccf91;--okbg:#14322a;--bad:#ff6b76;--badbg:#3a1c22;
--warn:#f5c35b;--warnbg:#33290f;--shadow:0 12px 32px rgba(0,0,0,.45)}}
*{box-sizing:border-box}html{-webkit-text-size-adjust:100%}.ic{width:20px;height:20px;flex:none}
body{margin:0;min-height:100vh;font:16px/1.5 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;color:var(--text);
background:radial-gradient(1200px 500px at 50% -200px,color-mix(in srgb,var(--accent) 22%,transparent),transparent),var(--bg);
padding:max(16px,env(safe-area-inset-top)) max(14px,env(safe-area-inset-right)) max(20px,env(safe-area-inset-bottom)) max(14px,env(safe-area-inset-left))}
.wrap{max-width:30rem;margin:0 auto}
.brand{display:flex;align-items:center;gap:.5rem;justify-content:center;color:var(--muted);font-weight:600;
font-size:.9rem;letter-spacing:.02em;margin:.4rem 0 1rem}.brand .ic{width:18px;height:18px}
.card{background:var(--card);border-radius:22px;box-shadow:var(--shadow);padding:1.5rem 1.25rem;border:1px solid var(--line)}
@media (min-width:480px){.card{padding:2rem 1.9rem}}
.hero{display:flex;flex-direction:column;align-items:center;text-align:center;gap:.6rem;margin-bottom:1.1rem}
.badge{width:58px;height:58px;border-radius:18px;display:grid;place-items:center;color:#fff;
background:linear-gradient(135deg,var(--accent),var(--accent2));box-shadow:0 8px 20px color-mix(in srgb,var(--accent) 35%,transparent)}
.badge .ic{width:30px;height:30px}.badge.ok{background:var(--ok);box-shadow:none}.badge.bad{background:var(--bad);box-shadow:none}
.badge.big{width:76px;height:76px;border-radius:50%}.badge.big .ic{width:42px;height:42px}
h1{font-size:1.4rem;line-height:1.25;margin:0;letter-spacing:-.01em}
.lead{color:var(--muted);margin:0}.lead b{color:var(--text)}
.meta{display:flex;flex-direction:column;gap:.15rem;background:var(--field);border:1px solid var(--line);
border-radius:14px;padding:.75rem .9rem;margin:0 0 1rem;font-size:.92rem}
.meta span{color:var(--muted);font-size:.8rem}.meta b{word-break:break-all}
.note{display:flex;gap:.6rem;align-items:flex-start;border-radius:14px;padding:.75rem .9rem;margin:0 0 1rem;font-size:.92rem}
.note .ic{flex:none;width:20px;height:20px;margin-top:1px}
.warn{background:var(--warnbg);color:var(--warn)}.warn b{color:inherit}
.err{background:var(--badbg);color:var(--bad)}
label{display:block;font-weight:600;font-size:.9rem;margin:1rem 0 .4rem}
input{width:100%;font:inherit;font-size:1.05rem;color:var(--text);background:var(--field);border:1.5px solid var(--line);
border-radius:14px;padding:.85rem .95rem;outline:none;transition:border-color .15s,box-shadow .15s}
input:focus{border-color:var(--accent);box-shadow:0 0 0 4px color-mix(in srgb,var(--accent) 20%,transparent)}
input.code{font:600 1.7rem/1.2 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;letter-spacing:.45em;
text-align:center;padding:.8rem .5rem .8rem 1rem}
.hint{color:var(--muted);font-size:.85rem;margin:.45rem 0 0;text-align:center}
.btn{display:flex;align-items:center;justify-content:center;gap:.5rem;width:100%;min-height:54px;margin-top:1.2rem;
border:0;border-radius:15px;font-family:inherit;font-size:1.05rem;font-weight:600;line-height:1;color:#fff;cursor:pointer;
background:linear-gradient(135deg,var(--accent),var(--accent2));box-shadow:0 8px 18px color-mix(in srgb,var(--accent) 30%,transparent)}
.btn:active{transform:translateY(1px)}
.btn.ghost{background:transparent;color:var(--bad);border:1.5px solid color-mix(in srgb,var(--bad) 45%,transparent);
box-shadow:none;margin-top:.7rem;min-height:50px}
.mailcard{border:1px solid var(--line);border-radius:16px;overflow:hidden;margin:0 0 1rem}
.mailhead{padding:.85rem .95rem;background:var(--field);border-bottom:1px solid var(--line)}
.row{display:grid;grid-template-columns:3.6rem 1fr;gap:.5rem;font-size:.9rem;padding:.15rem 0}
.row span{color:var(--muted)}.row div{word-break:break-word}
.subject{font-weight:700;font-size:1.08rem;margin:.45rem 0 0;word-break:break-word}
.mailbody{margin:0;padding:.95rem;white-space:pre-wrap;word-break:break-word;font:inherit;font-size:.95rem;
max-height:40vh;overflow:auto;-webkit-overflow-scrolling:touch}
.files{list-style:none;margin:0;padding:.6rem .95rem;border-top:1px solid var(--line);display:flex;flex-direction:column;gap:.35rem}
.files li{display:flex;gap:.45rem;align-items:center;font-size:.9rem}.files .ic{width:16px;height:16px;color:var(--muted)}
.files small{color:var(--muted);margin-left:auto;white-space:nowrap}
.foot{display:flex;align-items:center;gap:.4rem;justify-content:center;color:var(--muted);font-size:.8rem;margin:1.1rem 0 0;text-align:center}
.foot .ic{width:14px;height:14px}"""
def lang_for(request: Request) -> str:
    """German if the browser prefers German, English otherwise."""
    return "de" if request.headers.get("accept-language", "").lower().startswith("de") else "en"


def texts_for(request: Request) -> dict:
    return TEXTS[lang_for(request)]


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


def page(cfg: Config, title: str, body: str, status: int = 200, lang: str = "en") -> HTMLResponse:
    """Wrap a body in a full HTML document with hardened response headers."""
    # form-action must also allow the client's origin: the sign-in form posts
    # to us, and we answer with a redirect to Claude, which CSP checks too.
    origins = " ".join(sorted({f"{urlparse(u).scheme}://{urlparse(u).netloc}" for u in cfg.allowed_redirect_uris}))
    t = TEXTS.get(lang, TEXTS["en"])
    host = esc(urlparse(cfg.public_url).netloc)
    document = (
        f"<!doctype html><html lang={lang}><head><meta charset=utf-8>"
        "<meta name=viewport content='width=device-width,initial-scale=1,viewport-fit=cover'>"
        "<meta name=color-scheme content='light dark'>"
        "<meta name=theme-color content='#eef1f7' media='(prefers-color-scheme: light)'>"
        "<meta name=theme-color content='#0d1017' media='(prefers-color-scheme: dark)'>"
        f"<meta name=robots content=noindex><title>{html.escape(title)}</title><style>{CSS}</style></head>"
        f"<body><div class=wrap><div class=brand>{icon('mail')}{t['brand']} · {host}</div>"
        f"<main class=card>{body}</main>"
        f"<p class=foot>{icon('shield')}{t['secured']}</p></div></body></html>"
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


def hero(icon_name: str, title: str, lead: str = "", kind: str = "", big: bool = False) -> str:
    """Icon, heading and an optional lead line at the top of a card."""
    cls = " ".join(filter(None, ["badge", kind, "big" if big else ""]))
    lead_html = f"<p class=lead>{lead}</p>" if lead else ""
    return f"<div class=hero><div class='{cls}'>{icon(icon_name)}</div><h1>{esc(title)}</h1>{lead_html}</div>"


def result_page(cfg: Config, t: dict, lang: str, ok: bool, title: str, text: str, status: int = 200) -> HTMLResponse:
    """A final page: big check mark or cross, one message, "you can close this window"."""
    body = hero("check" if ok else "x", title, text, "ok" if ok else "bad", big=True)
    body += f"<p class=hint>{t['close']}</p>"
    return page(cfg, title, body, status, lang)


def human_size(n: int) -> str:
    if n >= 1048576:
        return f"{n / 1048576:.1f} MB"
    return f"{max(1, round(n / 1024))} KB"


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
        t, lang = texts_for(request), lang_for(request)
        loaded = self.provider.load_auth_request(request_id)
        if not loaded:
            return result_page(self.cfg, t, lang, False, t["title"], t["expired"], 400)
        params, client = loaded
        # Show where the answer will go, so a person can spot a request that
        # does not come from the AI assistant they are using.
        host = urlparse(params["redirect_uri"]).netloc
        name = client.get("client_name") or params["client_id"]
        error_html = f"<p class='note err'>{icon('x')}<span>{t[error]}</span></p>" if error else ""
        body = f"""{hero("lock", t["title"], t["intro"].format(client=esc(name)))}
<div class=meta><span>{t['goes_to']}</span><b>{esc(host)}</b></div>
<p class='note warn'>{icon('alert')}<span>{t['warn']}</span></p>{error_html}
<form method=post action="/login"><input type=hidden name=req value="{esc(request_id)}">
<label for=a>{t['account']}</label><input id=a name=account type=email autocomplete=username autocapitalize=off spellcheck=false required value="{esc(account)}"{"" if account else " autofocus"}>
<label for=p>{t['password']}</label><input id=p name=password type=password autocomplete=current-password required>
<label for=t>{t['totp']}</label><input id=t class=code name=totp inputmode=numeric autocomplete=one-time-code pattern="[0-9 ]{{6,7}}" maxlength=7 placeholder="••••••" required{" autofocus" if account else ""}>
<p class=hint>{t['totp_hint']}</p>
<button class=btn type=submit>{icon('lock')}{t['submit']}</button></form>"""
        return page(self.cfg, t["title"], body, 401 if error else 200, lang)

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
        # Attachments (forward drafts) count too. Drafts without attachments
        # hash exactly as before, so pending requests survive an upgrade.
        for part in msg.iter_attachments():
            data = part.get_payload(decode=True) or b""
            parts.append(f"{part.get_filename()}:{part.get_content_type()}:{hashlib.sha256(data).hexdigest()}")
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
        t, lang = texts_for(request), lang_for(request)
        token = request.path_params["token"]

        def fail(message: str, status: int) -> HTMLResponse:
            return result_page(self.cfg, t, lang, False, t["error"], message, status)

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
                return result_page(self.cfg, t, lang, False, t["rejected"], t["rejected_text"])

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
                done = t["sent_text"]
                if result["refused"]:
                    done = f"{t['partly']} {esc(', '.join(result['refused']))}"
                return result_page(self.cfg, t, lang, True, t["sent"], done)

        # Show exactly what will be sent, Bcc and attachments included.
        body_part = msg.get_body(preferencelist=("plain",))
        text = body_part.get_content() if body_part else ""
        rows = f"<div class=row><span>{t['from']}</span><div>{esc(msg.get('From'))}</div></div>"
        rows += f"<div class=row><span>{t['to']}</span><div>{esc(msg.get('To'))}</div></div>"
        if msg.get("Cc"):
            rows += f"<div class=row><span>{t['cc']}</span><div>{esc(msg.get('Cc'))}</div></div>"
        if msg.get("Bcc"):
            rows += f"<div class=row><span>Bcc</span><div>{esc(msg.get('Bcc'))}</div></div>"
        subject = esc(msg.get("Subject")) or t["no_subject"]
        files = [(p.get_filename() or "?", len(p.get_payload(decode=True) or b"")) for p in msg.iter_attachments()]
        files_html = ""
        if files:
            items = "".join(f"<li>{icon('clip')}<span>{esc(n)}</span><small>{human_size(size)}</small></li>"
                            for n, size in files)
            files_html = f"<ul class=files aria-label='{t['attachments']}'>{items}</ul>"
        error_html = f"<p class='note err'>{icon('x')}<span>{esc(error)}</span></p>" if error else ""
        body = f"""{hero("mail", t["c_title"], t["c_intro"])}
<div class=mailcard><div class=mailhead>{rows}<p class=subject>{subject}</p></div>
<pre class=mailbody>{esc(text)}</pre>{files_html}</div>{error_html}
<form method=post><label for=t>{t['totp']}</label>
<input id=t class=code name=totp inputmode=numeric autocomplete=one-time-code pattern="[0-9 ]{{6,7}}" maxlength=7 placeholder="••••••">
<p class=hint>{t['confirm_hint']}</p>
<button class=btn type=submit name=action value=send>{icon('check')}{t['send']}</button>
<button class="btn ghost" type=submit name=action value=reject formnovalidate>{t['reject']}</button></form>"""
        return page(self.cfg, t["c_title"], body, 401 if error else 200, lang)
