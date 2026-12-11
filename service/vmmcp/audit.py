"""Append-only audit log.

One line per event::

    2026-12-11T07:30:00+0100 LOGIN-FAIL ip=203.0.113.7 account=alice@example.com reason=totp

Design rules:

- **No message content.** Subjects, bodies and addresses of correspondents are
  never logged - only which tool ran, on which folder, and how many messages
  it touched. The log can be read by an admin without reading anyone's mail.
- **Values are sanitised** to a safe character set, so nothing a client sends
  can inject fake log lines (which Fail2ban would otherwise act on).
- **Fail2ban** watches the ``LOGIN-FAIL`` lines (see ``packaging/fail2ban``).

Event types: LOGIN-OK, LOGIN-FAIL, CLIENT-REGISTER, CLIENT-REJECT, GRANT-NEW,
GRANT-REVOKE, TOOL, TOOL-ERROR, SEND-REQUEST, SEND-OK, SEND-REJECT,
SEND-BLOCKED and ADMIN-*.
"""

from __future__ import annotations

import logging
import re
import time
from logging.handlers import WatchedFileHandler
from pathlib import Path

_log = logging.getLogger("vmmcp.audit")

# Anything outside this set is replaced with "_". Spaces and "=" are excluded
# on purpose, so a value can never look like an extra key=value pair.
_UNSAFE = re.compile(r"[^A-Za-z0-9@._:+/\-*,]")


def setup(path: str) -> None:
    """Point the audit logger at ``path``.

    ``WatchedFileHandler`` reopens the file when logrotate moves it away.
    """
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    handler = WatchedFileHandler(path, encoding="utf-8")
    handler.setFormatter(logging.Formatter("%(message)s"))
    _log.handlers[:] = [handler]
    _log.setLevel(logging.INFO)
    _log.propagate = False


def _clean(value: object) -> str:
    return _UNSAFE.sub("_", str(value))[:200]


def event(kind: str, **fields: object) -> None:
    """Write one event. Fields that are ``None`` are left out."""
    ts = time.strftime("%Y-%m-%dT%H:%M:%S%z")
    parts = " ".join(f"{k}={_clean(v)}" for k, v in fields.items() if v is not None)
    _log.info(f"{ts} {kind} {parts}")


def tail(path: str, lines: int = 200) -> list[str]:
    """Return the last ``lines`` lines of the log (used by the Webmin module)."""
    p = Path(path)
    if not p.exists():
        return []
    return p.read_text(encoding="utf-8", errors="replace").splitlines()[-lines:]
