"""End-to-end test of the OAuth flow and MCP tools against a fake mailbox."""

import base64
import hashlib
import json
import secrets
from contextlib import contextmanager
from urllib.parse import parse_qs, urlparse

import pytest
from starlette.testclient import TestClient

from vmmcp import admin, audit, server
from vmmcp.config import Config
from vmmcp.crypto import totp_now
from vmmcp.store import Store

CLAUDE_CB = "https://claude.ai/api/mcp/auth_callback"


class FakeBox:
    def list_folders(self):
        return [{"name": "INBOX", "special_use": None, "selectable": True}]


@pytest.fixture
def env(tmp_path, monkeypatch):
    cfg = Config(public_url="http://localhost", db_path=str(tmp_path / "s.db"), audit_log=str(tmp_path / "a.log"))
    audit.setup(cfg.audit_log)
    store = Store(cfg.db_path)

    @contextmanager
    def fake_open(c, login):
        yield FakeBox()
    monkeypatch.setattr(server, "open_mailbox", fake_open)
    # The test mailbox "alice" is not a real system user on the test machine.
    monkeypatch.setattr(admin, "_system_user_exists", lambda login: True)
    cfg_path = tmp_path / "c.toml"
    cfg_path.write_text(f'[server]\npublic_url="http://localhost"\n[paths]\ndb="{cfg.db_path.replace(chr(92), "/")}"\naudit_log="{cfg.audit_log.replace(chr(92), "/")}"\n')
    monkeypatch.setenv("VMMCP_ALLOW_HTTP", "1")
    return cfg, store, str(cfg_path)


def creds(cfg_path, capsys):
    assert admin.main(["--config", cfg_path, "--json", "enable", "alice", "--email", "alice@example.com"]) == 0
    return json.loads(capsys.readouterr().out)


def pkce():
    v = secrets.token_urlsafe(48)
    c = base64.urlsafe_b64encode(hashlib.sha256(v.encode()).digest()).rstrip(b"=").decode()
    return v, c


def register(client, uri=CLAUDE_CB):
    return client.post("/register", json={"redirect_uris": [uri], "client_name": "Claude",
                                          "token_endpoint_auth_method": "none",
                                          "grant_types": ["authorization_code", "refresh_token"], "response_types": ["code"]})


def full_login(client, c, totp_secret, password, verifier_challenge, at_offset=0):
    v, ch = verifier_challenge
    r = client.get("/authorize", params={"client_id": c["client_id"], "redirect_uri": CLAUDE_CB, "response_type": "code",
                                         "code_challenge": ch, "code_challenge_method": "S256", "state": "xyz",
                                         "resource": "http://localhost/mcp"}, follow_redirects=False)
    assert r.status_code == 302, r.text
    rid = parse_qs(urlparse(r.headers["location"]).query)["req"][0]
    return rid


def test_end_to_end(env, capsys):
    cfg, store, cfg_path = env
    cr = creds(cfg_path, capsys)
    store = Store(cfg.db_path)
    app = server.create_app(cfg, store)
    with TestClient(app, base_url="http://localhost") as client:
        # foreign redirect URI is refused
        assert register(client, "https://evil.example/cb").status_code == 400
        c = register(client).json()
        v, ch = pkce()
        rid = full_login(client, c, cr["totp_secret"], cr["password"], (v, ch))

        # wrong TOTP
        r = client.post("/login", data={"req": rid, "account": "alice@example.com", "password": cr["password"], "totp": "000000"})
        assert r.status_code == 401
        # wrong password
        r = client.post("/login", data={"req": rid, "account": "alice@example.com", "password": "nope", "totp": totp_now(cr["totp_secret"])})
        assert r.status_code == 401
        # correct
        r = client.post("/login", data={"req": rid, "account": "alice@example.com", "password": cr["password"],
                                        "totp": totp_now(cr["totp_secret"])}, follow_redirects=False)
        assert r.status_code == 302
        loc = urlparse(r.headers["location"])
        assert f"{loc.scheme}://{loc.netloc}{loc.path}" == CLAUDE_CB
        q = parse_qs(loc.query)
        assert q["state"] == ["xyz"]
        code = q["code"][0]

        # same TOTP code cannot be reused for a second login
        rid2 = full_login(client, c, cr["totp_secret"], cr["password"], pkce())
        r = client.post("/login", data={"req": rid2, "account": "alice@example.com", "password": cr["password"],
                                        "totp": totp_now(cr["totp_secret"])})
        assert r.status_code == 401

        # token exchange, wrong verifier fails
        tok_req = {"grant_type": "authorization_code", "code": code, "redirect_uri": CLAUDE_CB, "client_id": c["client_id"],
                   "resource": "http://localhost/mcp"}
        assert client.post("/token", data=tok_req | {"code_verifier": "x" * 50}).status_code == 400
        t = client.post("/token", data=tok_req | {"code_verifier": v})
        # code was consumed by the failed attempt? SDK checks verifier before exchange, so it must still work
        assert t.status_code == 200, t.text
        tok = t.json()
        # code is single-use
        assert client.post("/token", data=tok_req | {"code_verifier": v}).status_code == 400

        # MCP call without token -> 401
        hdr = {"Accept": "application/json, text/event-stream", "Content-Type": "application/json"}
        init = {"jsonrpc": "2.0", "id": 1, "method": "initialize",
                "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}}}
        assert client.post("/mcp", json=init, headers=hdr).status_code == 401
        auth = hdr | {"Authorization": f"Bearer {tok['access_token']}"}
        r = client.post("/mcp", json=init, headers=auth)
        assert r.status_code == 200, r.text
        sid = r.headers.get("mcp-session-id")
        h2 = auth | ({"mcp-session-id": sid} if sid else {})
        h2["mcp-protocol-version"] = "2025-06-18"
        client.post("/mcp", json={"jsonrpc": "2.0", "method": "notifications/initialized"}, headers=h2)
        r = client.post("/mcp", json={"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                                      "params": {"name": "list_folders", "arguments": {}}}, headers=h2)
        assert r.status_code == 200, r.text
        assert "INBOX" in r.text and "alice@example.com" in r.text

        # refresh rotation
        rf = {"grant_type": "refresh_token", "refresh_token": tok["refresh_token"], "client_id": c["client_id"]}
        t2 = client.post("/token", data=rf)
        assert t2.status_code == 200, t2.text
        # reuse of the old refresh token revokes the grant
        assert client.post("/token", data=rf).status_code == 400
        new_auth = hdr | {"Authorization": f"Bearer {t2.json()['access_token']}"}
        assert client.post("/mcp", json=init, headers=new_auth).status_code == 401

    log = open(cfg.audit_log, encoding="utf-8").read()
    assert "LOGIN-FAIL" in log and "GRANT-REVOKE" in log and "refresh_token_reuse" in log
    assert cr["password"] not in log


def test_rate_limit(env, capsys):
    cfg, store, cfg_path = env
    cr = creds(cfg_path, capsys)
    app = server.create_app(cfg, Store(cfg.db_path))
    with TestClient(app, base_url="http://localhost") as client:
        c = register(client).json()
        rid = full_login(client, c, cr["totp_secret"], cr["password"], pkce())
        for _ in range(cfg.login_max_failures):
            client.post("/login", data={"req": rid, "account": "alice@example.com", "password": "bad", "totp": "123456"})
        r = client.post("/login", data={"req": rid, "account": "alice@example.com", "password": cr["password"],
                                        "totp": totp_now(cr["totp_secret"])})
        assert r.status_code == 401
        assert "rate_limited" in open(cfg.audit_log, encoding="utf-8").read()


def test_pages_have_security_headers(env, capsys):
    cfg, store, cfg_path = env
    app = server.create_app(cfg, store)
    with TestClient(app, base_url="http://localhost") as client:
        r = client.get("/login?req=bogus")
        assert r.status_code == 400
        assert "frame-ancestors 'none'" in r.headers["content-security-policy"]
        assert r.headers["x-frame-options"] == "DENY"


def test_send_confirm_flow(env, capsys, monkeypatch):
    """confirm mode: link, wrong TOTP refused, changed draft refused, right TOTP sends once."""
    from email.message import EmailMessage

    from vmmcp import pages as pages_mod
    cfg, store, cfg_path = env
    cr = creds(cfg_path, capsys)
    store = Store(cfg.db_path)
    store.upsert_mailbox("alice", "alice@example.com", send_mode="confirm")
    draft = EmailMessage()
    draft["From"], draft["To"], draft["Subject"] = "alice@example.com", "bob@example.org", "Hallo"
    draft.set_content("Text")
    sent = []

    class Box:
        def load_draft(self, uid):
            return draft
        def send_draft(self, uid, frm):
            sent.append(uid)
            return {"sent_to": ["bob@example.org"], "refused": [], "subject": "Hallo"}

    @contextmanager
    def fake(c, login):
        yield Box()
    monkeypatch.setattr(pages_mod, "open_mailbox", fake)
    _, pg = server.build(cfg, store)
    tok = pg.create_pending("alice", 7, draft)
    app = server.create_app(cfg, store)
    with TestClient(app, base_url="http://localhost") as client:
        # create_app built its own Pages, but both share the store
        r = client.get(f"/confirm/{tok}")
        assert r.status_code == 200 and "bob@example.org" in r.text
        assert client.post(f"/confirm/{tok}", data={"action": "send", "totp": "000000"}).status_code == 401
        assert not sent
        r = client.post(f"/confirm/{tok}", data={"action": "send", "totp": totp_now(cr["totp_secret"])})
        assert r.status_code == 200 and sent == [7]
        # link is now spent
        assert client.get(f"/confirm/{tok}").status_code == 404
        # a changed draft voids a new link
        tok2 = pg.create_pending("alice", 8, draft)
        draft.replace_header("To", "evil@example.net")
        assert client.get(f"/confirm/{tok2}").status_code == 409
        assert sent == [7]
