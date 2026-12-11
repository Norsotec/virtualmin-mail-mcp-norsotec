import time

from vmmcp.crypto import _hotp, hash_password, new_totp_secret, totp_now, verify_password, verify_totp
from vmmcp.mail import html_to_text, utf7_decode, utf7_encode


def test_hotp_rfc4226_vectors():
    import base64
    secret = base64.b32encode(b"12345678901234567890").decode()
    expected = ["755224", "287082", "359152", "969429", "338314"]
    assert [_hotp(secret, i) for i in range(5)] == expected


def test_totp_replay_and_window():
    s = new_totp_secret()
    now = time.time()
    code = totp_now(s, now)
    c = verify_totp(s, code, None, at=now)
    assert c is not None
    assert verify_totp(s, code, c, at=now) is None  # replay rejected
    assert verify_totp(s, "abc", None) is None


def test_password_hash():
    h = hash_password("geheim")
    assert verify_password("geheim", h)
    assert not verify_password("falsch", h)
    assert not verify_password("x", None)


def test_utf7_roundtrip():
    for name in ["INBOX", "Entwürfe", "A&B", "日本語", "Gelöschte Elemente"]:
        assert utf7_decode(utf7_encode(name)) == name
    assert utf7_encode("Entwürfe") == "Entw&APw-rfe"


def test_html_to_text_keeps_links_drops_scripts():
    t = html_to_text("<p>Hallo <a href='https://x.example/a'>klick</a></p><script>evil()</script>")
    assert "https://x.example/a" in t and "evil" not in t


def test_qr_and_secret_format():
    import base64

    from vmmcp.crypto import format_secret, totp_qr_svg
    svg = base64.b64decode(totp_qr_svg("otpauth://totp/x?secret=ABCDEFGH"))
    assert svg.lstrip().startswith(b"<?xml") or b"<svg" in svg
    assert format_secret("ABCDEFGHIJ") == "ABCD EFGH IJ"
