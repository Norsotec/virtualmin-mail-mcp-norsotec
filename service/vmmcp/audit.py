"""Append-only audit log.

One line per event, `key=value` pairs. Message contents and subjects are never
logged, only which tool ran on which folder and how many messages it touched.
Fail2ban reads the `LOGIN-FAIL` lines (see packaging/fail2ban).
"""

from __future__ import annotations

import logging
import re
import time
from logging.handlers import WatchedFileHandler
from pathlib import Path

_log = logging.getLogger("vmmcp.audit")
_SAFE = re.compile(r"[^A-Za-z0-9@._:+/\-*,]")


def setup(path: str) -> None:
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    h = WatchedFileHandler(path, encoding="utf-8")
    h.setFormatter(logging.Formatter("%(message)s"))
    _log.handlers[:] = [h]
    _log.setLevel(logging.INFO)
    _log.propagate = False


def _clean(v: object) -> str:
    return _SAFE.sub("_", str(v))[:200]


def event(kind: str, **fields: object) -> None:
    ts = time.strftime("%Y-%m-%dT%H:%M:%S%z")
    parts = " ".join(f"{k}={_clean(v)}" for k, v in fields.items() if v is not None)
    _log.info(f"{ts} {kind} {parts}")


def tail(path: str, lines: int = 200) -> list[str]:
    p = Path(path)
    if not p.exists():
        return []
    return p.read_text(encoding="utf-8", errors="replace").splitlines()[-lines:]
