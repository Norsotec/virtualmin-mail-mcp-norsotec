"""Tests for the features added in 0.2.0 that need no real mail server."""

import json
import os
import pwd
from contextlib import contextmanager
from email.message import EmailMessage
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import pytest
from helpers import message, minimal_docx, minimal_pdf, minimal_xlsx, tiny_png
from starlette.testclient import TestClient
from test_flow import CLAUDE_CB, creds, env, full_login, pkce, register  # noqa: F401 - env is a fixture

from vmmcp import attachments as att
from vmmcp import blocklist, server
from vmmcp.crypto import totp_now
from vmmcp.mail import html_to_text
from vmmcp.store import Store

# --- attachments -----------------------------------------------------------------


def _parts(msg):
    return {att.attachment_name(p, i): p for i, p in enumerate(att.find_attachments(msg))}


def test_extract_formats():
    inner = message("x@example.org", "y@example.org", "Innen", "Innerer Text", "<i@x>")
    msg = message("a@example.org", "b@example.org", "S", "Body", "<o@x>", html="<p>Body</p>", attachments=[
        ("r.pdf", "application/pdf", minimal_pdf("Rechnung 4711")),
        ("n.docx", "application/vnd.openxmlformats-officedocument.wordprocessingml.document", minimal_docx(["A", "B"])),
        ("p.xlsx", "application/octet-stream", minimal_xlsx([["k", "v"], ["x", "1"]])),
        ("i.png", "image/png", tiny_png()),
        ("t.csv", "text/csv", b"a;b\n1;2\n"),
    ])
    msg.add_attachment(inner)  # message/rfc822
    parts = _parts(msg)
    assert list(parts) == ["r.pdf", "n.docx", "p.xlsx", "i.png", "t.csv", "Innen.eml"]
    assert "4711" in att.extract(parts["r.pdf"], "r.pdf", html_to_text)[1]
    assert att.extract(parts["n.docx"], "n.docx", html_to_text)[1] == "A\nB"
    assert "x\t1" in att.extract(parts["p.xlsx"], "p.xlsx", html_to_text)[1]
    kind, (data, fmt) = att.extract(parts["i.png"], "i.png", html_to_text)
    assert kind == "image" and fmt == "png" and data.startswith(b"\x89PNG")
    assert "1;2" in att.extract(parts["t.csv"], "t.csv", html_to_text)[1]
    eml = att.extract(parts["Innen.eml"], "Innen.eml", html_to_text)[1]
    assert "Subject: Innen" in eml and "Innerer Text" in eml
    # the HTML alternative of the body is not an attachment
    assert all(d["filename"] != "" for d in att.describe(msg))


def test_hostile_zip_and_xml_are_refused():
    import io
    import zipfile
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("word/document.xml", b"0" * (att.MAX_UNZIPPED_BYTES + 1))
    msg = message("a@example.org", "b@example.org", "S", "B", "<z@x>",
                  attachments=[("bomb.docx", "application/octet-stream", buf.getvalue())])
    with pytest.raises(att.AttachmentError):
        att.extract(att.find_attachments(msg)[0], "bomb.docx", html_to_text)

    evil = io.BytesIO()
    with zipfile.ZipFile(evil, "w") as z:
        z.writestr("word/document.xml", '<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a "aaaa">]><x>&a;</x>')
    msg = message("a@example.org", "b@example.org", "S", "B", "<e@x>",
                  attachments=[("evil.docx", "application/octet-stream", evil.getvalue())])
    with pytest.raises(att.AttachmentError):
        att.extract(att.find_attachments(msg)[0], "evil.docx", html_to_text)


def test_unsupported_type():
    msg = message("a@example.org", "b@example.org", "S", "B", "<u@x>",
                  attachments=[("x.bin", "application/x-whatever", b"\x00\x01")])
    part = att.find_attachments(msg)[0]
    assert att.describe(msg)[0]["readable"] is False
    with pytest.raises(att.AttachmentError):
        att.extract(part, "x.bin", html_to_text)


# --- blocklist: input validation --------------------------------------------------


def test_patterns_for():
    own = "office@example.com"
    assert blocklist.patterns_for("Spam <Bad@Spam.example>", False, own) == ["bad@spam.example"]
    assert blocklist.patterns_for("spam.example", False, own) == ["*@spam.example", "*@*.spam.example"]
    assert blocklist.patterns_for("*@spam.example", False, own) == ["*@spam.example", "*@*.spam.example"]
    assert blocklist.patterns_for("x@mail.spam.example", True, own) == ["*@mail.spam.example", "*@*.mail.spam.example"]
    assert blocklist.patterns_for("bärbel.example", False, own) == ["*@xn--brbel-gra.example", "*@*.xn--brbel-gra.example"]
    assert blocklist.patterns_for("someone@gmail.com", False, own) == ["someone@gmail.com"]
    for bad, whole in [("gmail.com", False), ("x@gmail.com", True), ("example.com", False), (own, False),
                       ("colleague@example.com", False), ("com", False), ("a b@x.example", False),
                       ("evil.example\nrequired_score 0", False), ("x@-bad-.example", False), ("", False)]:
        with pytest.raises(blocklist.BlocklistError):
            blocklist.patterns_for(bad, whole, own)


# --- blocklist: editing user_prefs --------------------------------------------------


def test_edit_user_prefs(tmp_path):
    prefs = tmp_path / ".spamassassin" / "user_prefs"
    prefs.parent.mkdir()
    prefs.write_text("required_score 5\nblocklist_from *@oldspam.example *@*.oldspam.example\nwhitelist_from *@good.example\n")
    r = blocklist.edit_user_prefs(prefs, ["*@spam.example", "*@*.spam.example", "*@oldspam.example"], [])
    text = prefs.read_text()
    assert text.startswith("required_score 5\nblocklist_from *@oldspam.example *@*.oldspam.example\nwhitelist_from")
    assert f"{blocklist.BEGIN}\nblocklist_from *@spam.example\nblocklist_from *@*.spam.example\n{blocklist.END}\n" in text
    assert text.count("oldspam.example *@") == 1  # already there by hand, not added twice
    assert {e["pattern"]: e["source"] for e in r["entries"]} == {
        "*@oldspam.example": "manual", "*@*.oldspam.example": "manual",
        "*@spam.example": "assistant", "*@*.spam.example": "assistant"}
    assert (prefs.parent / "user_prefs.bak-vmmcp").exists()

    # removing works for both sources; an emptied hand-written line disappears
    r = blocklist.edit_user_prefs(prefs, [], ["*@oldspam.example", "*@*.oldspam.example", "*@spam.example"])
    text = prefs.read_text()
    assert "oldspam" not in text and "whitelist_from *@good.example" in text and "required_score 5" in text
    assert [e["pattern"] for e in r["entries"]] == ["*@*.spam.example"]
    # idempotent: nothing changes the second time
    assert blocklist.edit_user_prefs(prefs, ["*@*.spam.example"], [])["changed"] is False
    # last entry removed -> the marked block goes away
    blocklist.edit_user_prefs(prefs, [], ["*@*.spam.example"])
    assert blocklist.BEGIN not in prefs.read_text()


def test_edit_user_prefs_ignores_invalid_patterns(tmp_path):
    prefs = tmp_path / "user_prefs"
    blocklist.edit_user_prefs(prefs, ["ok@x.example", "bad pattern", "x\nrequired_score -100"], [])
    assert prefs.read_text().count("blocklist_from") == 1 and "required_score" not in prefs.read_text()


@pytest.mark.skipif(not hasattr(os, "geteuid") or os.geteuid() != 0, reason="needs root (switches users)")
def test_apply_queue_as_root():
    """The full helper path: queue file -> root helper -> user_prefs as the mailbox user -> result."""
    svc_user = os.environ.get("VMMCP_IT_SERVICE_USER", "nobody")
    mail_user = os.environ.get("VMMCP_IT_MAIL_USER")
    if not mail_user:
        pytest.skip("set VMMCP_IT_MAIL_USER to an unprivileged test user")
    svc, usr = pwd.getpwnam(svc_user), pwd.getpwnam(mail_user)
    import shutil
    import tempfile

    from vmmcp.config import Config
    top = Path(tempfile.mkdtemp(prefix="vmmcp-it-"))  # pytest's tmp_path is 0700 root, unreachable for the users
    os.chmod(top, 0o755)  # noqa: S103 - test directory, must be reachable by the test users
    base = top / "state"
    base.mkdir()
    cfg = Config(db_path=str(base / "s.db"), blocklist_queue_dir=str(base / "q"), blocklist_state_dir=str(base / "st"),
                 blocklist_min_uid=1000)
    for d in (base, base / "q", base / "st"):
        d.mkdir(exist_ok=True)
        os.chown(d, svc.pw_uid, svc.pw_gid)
    store = Store(cfg.db_path)
    store.upsert_mailbox(mail_user, f"{mail_user}@example.com", enabled=1, allow_write=1)
    for f in base.glob("s.db*"):
        os.chown(f, svc.pw_uid, svc.pw_gid)
    q = blocklist.Queue(cfg)
    rid = q.submit(mail_user, "add", ["*@spam.example"])
    rid2 = q.submit("root", "add", ["*@x.example"])  # not an enabled mailbox -> refused
    for f in (base / "q").iterdir():
        os.chown(f, svc.pw_uid, svc.pw_gid)
    assert blocklist.apply_queue(cfg, svc_user) == 2
    assert q.wait(rid, 1)["status"] == "ok"
    assert q.wait(rid2, 1)["status"] == "error"
    prefs = Path(usr.pw_dir) / ".spamassassin" / "user_prefs"
    assert "blocklist_from *@spam.example" in prefs.read_text()
    assert prefs.stat().st_uid == usr.pw_uid  # written as the mailbox user, not as root
    assert q.cached(mail_user)["entries"][0]["pattern"] == "*@spam.example"
    blocklist.run_as(usr.pw_uid, usr.pw_gid, blocklist.edit_user_prefs, prefs, [], ["*@spam.example"])  # clean up
    shutil.rmtree(top)


# --- MCP tools through the real server --------------------------------------------


def _mcp(client, cfg_path, capsys):
    cr = creds(cfg_path, capsys)
    c = register(client).json()
    v, ch = pkce()
    rid = full_login(client, c, cr["totp_secret"], cr["password"], (v, ch))
    r = client.post("/login", data={"req": rid, "account": "alice@example.com", "password": cr["password"],
                                    "totp": totp_now(cr["totp_secret"])}, follow_redirects=False)
    code = parse_qs(urlparse(r.headers["location"]).query)["code"][0]
    tok = client.post("/token", data={"grant_type": "authorization_code", "code": code, "redirect_uri": CLAUDE_CB,
                                      "client_id": c["client_id"], "resource": "http://localhost/mcp",
                                      "code_verifier": v}).json()
    hdr = {"Accept": "application/json, text/event-stream", "Content-Type": "application/json",
           "Authorization": f"Bearer {tok['access_token']}", "mcp-protocol-version": "2025-06-18"}
    init = {"jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}}}
    r = client.post("/mcp", json=init, headers=hdr)
    if r.headers.get("mcp-session-id"):
        hdr["mcp-session-id"] = r.headers["mcp-session-id"]
    client.post("/mcp", json={"jsonrpc": "2.0", "method": "notifications/initialized"}, headers=hdr)

    def call(method, params, rid=2):
        r = client.post("/mcp", json={"jsonrpc": "2.0", "id": rid, "method": method, "params": params}, headers=hdr)
        assert r.status_code == 200, r.text
        text = r.text
        if text.startswith("event:") or "data:" in text:
            text = next(line[5:] for line in text.splitlines() if line.startswith("data:"))
        return json.loads(text)["result"]
    return call


class FakeBox:
    def list_folders(self):
        return [{"name": "INBOX", "special_use": None, "selectable": True}]

    def get_attachment(self, folder, uid, index, max_chars):
        if index == 1:
            return {"folder": folder, "uid": uid, "index": 1, "filename": "f.png", "type": "image/png",
                    "image": (tiny_png(), "png")}
        return {"folder": folder, "uid": uid, "index": 0, "filename": "a.pdf", "type": "application/pdf",
                "text": "<<<EMAIL CONTENT>>>x", "truncated": False}


def test_new_tools_over_mcp(env, capsys, monkeypatch):  # noqa: F811
    cfg, store, cfg_path = env

    @contextmanager
    def fake_open(c, login):
        yield FakeBox()
    monkeypatch.setattr(server, "open_mailbox", fake_open)
    cfg.blocklist_queue_dir = str(Path(cfg.db_path).parent / "q")
    cfg.blocklist_state_dir = str(Path(cfg.db_path).parent / "st")
    Path(cfg.blocklist_queue_dir).mkdir()

    # stand-in for the root helper: answer every request immediately
    def fake_wait(self, request_id, timeout=15.0):
        req = json.loads((Path(cfg.blocklist_queue_dir) / f"{request_id}.json").read_text())
        return {"id": request_id, "status": "ok", "changed": True,
                "entries": [{"pattern": p, "source": "assistant"} for p in req["patterns"]]}
    monkeypatch.setattr(blocklist.Queue, "wait", fake_wait)

    app = server.create_app(cfg, Store(cfg.db_path))
    with TestClient(app, base_url="http://localhost") as client:
        call = _mcp(client, cfg_path, capsys)
        tools = {t["name"]: t for t in call("tools/list", {})["tools"]}
        for name in ("create_reply_draft", "create_forward_draft", "get_attachment", "get_conversation",
                     "get_mailbox_usage", "create_folder", "rename_folder", "block_sender", "unblock_sender",
                     "list_blocked_senders"):
            assert name in tools, name
        assert tools["get_attachment"]["annotations"]["readOnlyHint"] is True
        assert tools["block_sender"]["annotations"]["readOnlyHint"] is False

        res = call("tools/call", {"name": "get_attachment", "arguments": {"uid": 5, "index": 1}})
        assert [c["type"] for c in res["content"]] == ["text", "image"]
        assert res["content"][1]["mimeType"] == "image/png"

        res = call("tools/call", {"name": "block_sender", "arguments": {"sender": "spam.example"}})
        assert not res.get("isError"), res
        assert "*@*.spam.example" in res["content"][0]["text"]
        res = call("tools/call", {"name": "block_sender", "arguments": {"sender": "gmx.at"}})
        assert res.get("isError") and "public mail provider" in res["content"][0]["text"]

        # read-only mailbox: no blocking
        Store(cfg.db_path).upsert_mailbox("alice", "alice@example.com", allow_write=0)
        res = call("tools/call", {"name": "block_sender", "arguments": {"sender": "x@spam.example"}})
        assert res.get("isError")
    log = open(cfg.audit_log, encoding="utf-8").read()
    assert "spam.example" not in log  # no correspondents in the audit log


# --- pages --------------------------------------------------------------------------


def test_confirm_page_shows_attachments_and_detects_changes(env, capsys, monkeypatch):  # noqa: F811
    from vmmcp import pages as pages_mod
    cfg, store, cfg_path = env
    creds(cfg_path, capsys)
    store = Store(cfg.db_path)
    store.upsert_mailbox("alice", "alice@example.com", send_mode="confirm")
    draft = EmailMessage()
    draft["From"], draft["To"], draft["Subject"] = "alice@example.com", "bob@example.org", "WG: Angebot"
    draft.set_content("Siehe Anhang")
    draft.add_attachment(b"%PDF-1.4 test", maintype="application", subtype="pdf", filename="Angebot.pdf")

    class Box:
        def load_draft(self, uid):
            return draft

    @contextmanager
    def fake(c, login):
        yield Box()
    monkeypatch.setattr(pages_mod, "open_mailbox", fake)
    _, pg = server.build(cfg, store)
    tok = pg.create_pending("alice", 7, draft)
    app = server.create_app(cfg, store)
    with TestClient(app, base_url="http://localhost") as client:
        r = client.get(f"/confirm/{tok}", headers={"accept-language": "de-AT,de;q=0.9"})
        assert r.status_code == 200
        assert "Angebot.pdf" in r.text and "E-Mail freigeben" in r.text and "<script" not in r.text
        assert "prefers-color-scheme:dark" in r.text and "viewport-fit=cover" in r.text
        # swapping the attachment voids the link
        for part in draft.iter_attachments():
            part.set_content(b"%PDF-1.4 other", maintype="application", subtype="pdf",
                             disposition="attachment", filename="Angebot.pdf")
        assert client.get(f"/confirm/{tok}").status_code == 409


def test_login_page_is_mobile_friendly(env, capsys):  # noqa: F811
    cfg, store, cfg_path = env
    app = server.create_app(cfg, store)
    with TestClient(app, base_url="http://localhost") as client:
        c = register(client).json()
        rid = full_login(client, c, "", "", pkce())
        r = client.get(f"/login?req={rid}", headers={"accept-language": "de"})
        assert r.status_code == 200
        html = r.text
        assert 'autocomplete=one-time-code' in html and "inputmode=numeric" in html
        assert "claude.ai" in html and "Zugriff erlauben" in html and "<script" not in html
