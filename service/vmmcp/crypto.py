"""Small, dependency-free security primitives.

Everything here uses only the Python standard library, so there is no extra
package to audit or keep patched:

- **Passwords** are hashed with scrypt (memory-hard, per-password random salt).
- **TOTP** follows RFC 6238 (SHA-1, 30-second steps, 6 digits). That is the
  variant every authenticator app supports.
- **Tokens** are 256-bit random values. The database only ever stores their
  SHA-256 hash, so a leaked database contains no usable tokens.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import struct
import time
from urllib.parse import quote

# scrypt cost parameters: N=2^15, r=8, p=1 takes roughly 50-100 ms and 32 MiB
# per hash on a typical VPS. That is unnoticeable for a human signing in and
# expensive for anyone brute-forcing a stolen hash.
_SCRYPT_N, _SCRYPT_R, _SCRYPT_P = 2**15, 8, 1
_SCRYPT_MAXMEM = 64 * 1024 * 1024


def hash_password(password: str) -> str:
    """Hash a password for storage.

    The result is self-describing (``scrypt$N$r$p$salt$hash``), so the cost
    parameters can be raised later without breaking existing hashes.
    """
    salt = secrets.token_bytes(16)
    dk = hashlib.scrypt(password.encode(), salt=salt, n=_SCRYPT_N, r=_SCRYPT_R, p=_SCRYPT_P, maxmem=_SCRYPT_MAXMEM)
    salt_b64 = base64.b64encode(salt).decode()
    dk_b64 = base64.b64encode(dk).decode()
    return f"scrypt${_SCRYPT_N}${_SCRYPT_R}${_SCRYPT_P}${salt_b64}${dk_b64}"


def verify_password(password: str, stored: str | None) -> bool:
    """Check a password against a stored hash in constant time.

    When there is no stored hash (unknown account) we still compute one, so an
    attacker cannot tell from the response time whether an account exists.
    """
    if not stored:
        hash_password(password)
        return False
    try:
        algo, n, r, p, salt_b64, dk_b64 = stored.split("$")
        if algo != "scrypt":
            return False
        salt = base64.b64decode(salt_b64)
        expected = base64.b64decode(dk_b64)
        dk = hashlib.scrypt(password.encode(), salt=salt, n=int(n), r=int(r), p=int(p), maxmem=_SCRYPT_MAXMEM)
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(dk, expected)


def new_token(nbytes: int = 32) -> str:
    """Return a URL-safe random token (32 bytes = 256 bits by default)."""
    return secrets.token_urlsafe(nbytes)


def token_hash(token: str) -> str:
    """Hash a token for storage and lookup.

    A plain SHA-256 is enough here (no salt, no stretching) because the tokens
    themselves are long random values, not human-chosen secrets.
    """
    return hashlib.sha256(token.encode()).hexdigest()


def generate_password(length: int = 24) -> str:
    """Generate a random password without look-alike characters (0/O, 1/l/I).

    24 characters from a 57-character alphabet give about 140 bits of entropy,
    while staying easy to type on a phone.
    """
    alphabet = "abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"
    return "".join(secrets.choice(alphabet) for _ in range(length))


# --- TOTP (RFC 6238) ----------------------------------------------------------

def new_totp_secret() -> str:
    """Return a new 160-bit TOTP secret in base32 (the format apps expect)."""
    return base64.b32encode(secrets.token_bytes(20)).decode().rstrip("=")


def _hotp(secret_b32: str, counter: int, digits: int = 6) -> str:
    """HOTP value for one counter (RFC 4226, section 5.3)."""
    padding = "=" * (-len(secret_b32) % 8)
    key = base64.b32decode(secret_b32.upper() + padding)
    mac = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    # "Dynamic truncation": the last nibble picks 4 bytes out of the MAC.
    offset = mac[-1] & 0x0F
    code = (struct.unpack(">I", mac[offset:offset + 4])[0] & 0x7FFFFFFF) % (10**digits)
    return str(code).zfill(digits)


def totp_now(secret_b32: str, at: float | None = None, step: int = 30) -> str:
    """Current TOTP code (mainly used by tests)."""
    return _hotp(secret_b32, int((at if at is not None else time.time()) // step))


def verify_totp(secret_b32: str | None, code: str, last_counter: int | None = None,
                at: float | None = None, step: int = 30, window: int = 1) -> int | None:
    """Verify a TOTP code and return the time step it matched, or ``None``.

    Args:
        secret_b32: the mailbox's TOTP secret.
        code: what the person typed (spaces are ignored).
        last_counter: the last time step that was accepted for this mailbox.
            Any step at or before it is rejected, so each code works exactly
            once - a code seen over someone's shoulder cannot be replayed.
        window: how many 30-second steps of clock drift to tolerate either way.

    The caller must store the returned counter as the new ``last_counter``.
    """
    if not secret_b32:
        return None
    code = (code or "").strip().replace(" ", "")
    if not code.isdigit() or len(code) != 6:
        return None
    now_counter = int((at if at is not None else time.time()) // step)
    for counter in range(now_counter - window, now_counter + window + 1):
        if last_counter is not None and counter <= last_counter:
            continue
        if hmac.compare_digest(_hotp(secret_b32, counter), code):
            return counter
    return None


def totp_qr_svg(uri: str) -> str:
    """Render an ``otpauth://`` URI as an SVG QR code, base64-encoded for a data: URL.

    Scanning it is the easiest and least error-prone way to set up an
    authenticator app - no typing of a 32-character secret.
    """
    import io

    import segno

    buf = io.BytesIO()
    segno.make(uri, error="m").save(buf, kind="svg", scale=6, border=3, dark="#000", light="#fff")
    return base64.b64encode(buf.getvalue()).decode()


def format_secret(secret_b32: str) -> str:
    """Group a base32 secret in blocks of four for typing (``ABCD EFGH ...``).

    Base32 only uses A-Z and 2-7, so there is no 0, 1, 8 or 9: anything that
    looks like a zero is the letter O.
    """
    return " ".join(secret_b32[i:i + 4] for i in range(0, len(secret_b32), 4))


def totp_uri(secret_b32: str, account: str, issuer: str = "Mail MCP") -> str:
    """Build an ``otpauth://`` URI.

    On a phone, tapping this link opens the authenticator app and adds the
    account directly - no QR code or typing needed.
    """
    label = quote(f"{issuer}:{account}")
    return (f"otpauth://totp/{label}?secret={secret_b32}&issuer={quote(issuer)}"
            "&algorithm=SHA1&digits=6&period=30")
