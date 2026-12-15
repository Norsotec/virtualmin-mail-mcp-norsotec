"""Integration tests against a real Dovecot.

Skipped unless VMMCP_IT_IMAP is set to "host:port" of a Dovecot that has a
master user (password in VMMCP_IT_MASTER_FILE) and a test mailbox
VMMCP_IT_LOGIN whose content may be wiped. See CONTRIBUTING.md for a
throw-away Dovecot setup.
"""

import imaplib
import os
from datetime import datetime

import pytest
from helpers import message, minimal_docx, minimal_pdf, minimal_xlsx, tiny_png

from vmmcp.config import Config
from vmmcp.mail import MailError, open_mailbox

IT = os.environ.get("VMMCP_IT_IMAP")
pytestmark = pytest.mark.skipif(not IT, reason="set VMMCP_IT_IMAP to run against a real Dovecot")

LOGIN = os.environ.get("VMMCP_IT_LOGIN", "alice")
ME = "alice@example.com"


@pytest.fixture
def cfg():
    host, port = (IT or "127.0.0.1:143").rsplit(":", 1)
    return Config(imap_host=host, imap_port=int(port),
                  imap_master_password_file=os.environ.get("VMMCP_IT_MASTER_FILE", "master.secret"))


def _wipe_and_fill(cfg):
    """Empty the test mailbox and store a known set of messages."""
    with open_mailbox(cfg, LOGIN) as box:
        c = box.c
        for f in box.list_folders():
            if f["name"] not in ("INBOX", "Drafts", "Sent", "Trash", "Junk"):
                c.delete('"' + f["name"] + '"')
        for name in ("INBOX", "Drafts", "Sent", "Trash", "Junk"):
            typ, data = c.select(name)
            if int(data[0]) > 0:
                c.store("1:*", "+FLAGS", "(\\Deleted)")
                c.expunge()
        when = imaplib.Time2Internaldate(datetime.now().astimezone())

        def put(folder, msg):
            c.append(folder, "", when, msg.as_bytes())

        put("INBOX", message("Bob Builder <bob@customer.example>", ME, "Angebot PV-Anlage",
                             "Hallo Alice,\nanbei das Angebot.\nLG Bob", "<m1@customer.example>",
                             date="Mon, 14 Dec 2026 09:00:00 +0100", cc="carol@customer.example",
                             attachments=[("Angebot.pdf", "application/pdf", minimal_pdf("Angebot 4711 Summe 9999 EUR")),
                                          ("Notiz.docx", "application/octet-stream", minimal_docx(["Erste Zeile", "Zweite Zeile"])),
                                          ("Preise.xlsx", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                                           minimal_xlsx([["Modul", "Preis"], ["Panel", "199.90"]])),
                                          ("foto.png", "image/png", tiny_png())]))
        put("Sent", message(ME, "Bob Builder <bob@customer.example>", "Re: Angebot PV-Anlage",
                            "Danke Bob, passt.", "<m2@example.com>", date="Mon, 14 Dec 2026 11:00:00 +0100",
                            in_reply_to="<m1@customer.example>", references="<m1@customer.example>"))
        put("INBOX", message("Bob Builder <bob@customer.example>", ME, "Re: Re: Angebot PV-Anlage",
                             "Super, dann bestellen wir.", "<m3@customer.example>",
                             date="Mon, 14 Dec 2026 12:00:00 +0100", in_reply_to="<m2@example.com>",
                             references="<m1@customer.example> <m2@example.com>"))
        put("INBOX", message("Newsletter <news@shop.example>", ME, "Angebote", "Werbung", "<m4@shop.example>",
                             html="<p>Werbung <a href='https://shop.example/x'>hier</a></p>"))


def _uid(box, folder, subject):
    return box.search(folder, subject=subject)["messages"][-1]["uid"]


def test_attachments(cfg):
    _wipe_and_fill(cfg)
    with open_mailbox(cfg, LOGIN) as box:
        uid = box.search("INBOX", subject="Angebot PV-Anlage", limit=5)["messages"][-1]["uid"]
        msg = box.get_message("INBOX", uid)
        names = [a["filename"] for a in msg["attachments"]]
        assert names == ["Angebot.pdf", "Notiz.docx", "Preise.xlsx", "foto.png"]
        assert all(a["readable"] for a in msg["attachments"])
        assert "4711" in box.get_attachment("INBOX", uid, 0)["text"]
        assert "Zweite Zeile" in box.get_attachment("INBOX", uid, 1)["text"]  # octet-stream, type from name
        xlsx = box.get_attachment("INBOX", uid, 2)["text"]
        assert "Preise" in xlsx and "Panel\t199.90" in xlsx
        image = box.get_attachment("INBOX", uid, 3)
        assert image["image"][1] == "png"
        with pytest.raises(MailError):
            box.get_attachment("INBOX", uid, 9)


def test_reply_and_forward(cfg):
    _wipe_and_fill(cfg)
    with open_mailbox(cfg, LOGIN) as box:
        uid = box.search("INBOX", subject="Angebot PV-Anlage", limit=5)["messages"][-1]["uid"]
        r = box.create_reply_draft(ME, "INBOX", uid, "Danke!", reply_all=True, quote=True, language="de")
        assert "bob@customer.example" in r["to"] and "carol@customer.example" in r["cc"]
        assert ME not in r["cc"] and r["subject"] == "Re: Angebot PV-Anlage"
        draft = box.load_draft(r["uid"])
        assert draft["In-Reply-To"] == "<m1@customer.example>"
        text = draft.get_body(preferencelist=("plain",)).get_content()
        assert text.startswith("Danke!") and "schrieb Bob Builder:" in text and "> anbei das Angebot." in text

        # Replying to our own mail in Sent goes to its original recipient.
        sent_uid = _uid(box, "Sent", "Re: Angebot")
        r2 = box.create_reply_draft(ME, "Sent", sent_uid, "Nachtrag", language="de")
        assert "bob@customer.example" in r2["to"] and r2["subject"] == "Re: Angebot PV-Anlage"

        f = box.create_forward_draft(ME, "INBOX", uid, ["dave@partner.example"], "FYI", language="de")
        assert f["subject"] == "WG: Angebot PV-Anlage"
        assert f["attachments"] == ["Angebot.pdf", "Notiz.docx", "Preise.xlsx", "foto.png"]
        fwd = box.load_draft(f["uid"])
        body = fwd.get_body(preferencelist=("plain",)).get_content()
        assert "Weitergeleitete Nachricht" in body and "Von: Bob Builder" in body
        f2 = box.create_forward_draft(ME, "INBOX", uid, ["dave@partner.example"], "", include_attachments=False,
                                      language="en")
        assert f2["attachments"] == [] and f2["subject"] == "Fwd: Angebot PV-Anlage"


def test_conversation(cfg):
    _wipe_and_fill(cfg)
    with open_mailbox(cfg, LOGIN) as box:
        uid = _uid(box, "INBOX", "Re: Re: Angebot")
        conv = box.conversation("INBOX", uid)
        assert [m["subject"] for m in conv["messages"]] == [
            "Angebot PV-Anlage", "Re: Angebot PV-Anlage", "Re: Re: Angebot PV-Anlage"]
        assert [m["folder"] for m in conv["messages"]] == ["INBOX", "Sent", "INBOX"]
        # From the first mail, the later replies are found as well.
        first = box.search("INBOX", subject="Angebot PV-Anlage", limit=5)["messages"][-1]["uid"]
        assert box.conversation("INBOX", first, include_bodies=False)["count"] == 3
        # A mail without thread headers is its own conversation.
        news = _uid(box, "INBOX", "Angebote")
        assert box.conversation("INBOX", news)["count"] == 1


def test_folders(cfg):
    _wipe_and_fill(cfg)
    with open_mailbox(cfg, LOGIN) as box:
        assert box.create_folder("Customers/Example Ltd")["created"] == "Customers/Example Ltd"
        names = {f["name"] for f in box.list_folders()}
        assert {"Customers", "Customers/Example Ltd"} <= names
        with pytest.raises(MailError):
            box.create_folder("Customers/Example Ltd")
        box.create_folder("Ärger")
        assert box.rename_folder("Ärger", "Erledigt")["to"] == "Erledigt"
        for bad in ("INBOX", "Sent", "Trash"):
            with pytest.raises(MailError):
                box.rename_folder(bad, "x")
        for bad in ("", "a*b", "Customers//x", "a%"):
            with pytest.raises(MailError):
                box.create_folder(bad)
        uid = _uid(box, "INBOX", "Angebote")
        assert box.move("INBOX", [uid], "Customers/Example Ltd") == 1


def test_usage(cfg):
    _wipe_and_fill(cfg)
    with open_mailbox(cfg, LOGIN) as box:
        u = box.usage(largest=2)
        assert u["total_messages"] == 4
        assert u["folders"][0]["folder"] == "INBOX"
        assert len(u["largest_messages"]) == 2
        assert u["largest_messages"][0]["subject"] == "Angebot PV-Anlage"
        if u["quota"] is not None:
            assert u["quota"]["limit_bytes"] > 0
